//! Bounds accepted IPC transports before Tonic creates connection tasks.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};
use tokio_stream::Stream;
use tonic::transport::server::Connected;

type AcceptFuture = Pin<Box<dyn Future<Output = io::Result<LimitedStream>> + Send>>;

pub(crate) struct LimitedIncoming {
    listener: Arc<UnixListener>,
    capacity: Arc<Semaphore>,
    idle_timeout: Duration,
    accept: Option<AcceptFuture>,
    registry: Arc<Mutex<TransportRegistry>>,
}

#[derive(Default)]
struct TransportRegistry {
    closed: bool,
    streams: Vec<Weak<Mutex<StreamState>>>,
}

struct StreamState {
    stream: Option<UnixStream>,
    active_streams: usize,
    idle_timeout: Duration,
    read_expiry: Pin<Box<Sleep>>,
    write_expiry: Pin<Box<Sleep>>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

#[derive(Clone)]
pub(crate) struct Connection(Arc<Mutex<StreamState>>);

pub(crate) struct ActiveStream(Arc<Mutex<StreamState>>);

/// One timer for the whole incomplete request, allocated only if decoding stalls.
pub(crate) struct RequestBody {
    body: tonic::body::Body,
    timeout: Duration,
    timer: Option<Pin<Box<Sleep>>>,
}

impl RequestBody {
    pub(crate) fn new(body: tonic::body::Body, timeout: Duration) -> Self {
        Self {
            body,
            timeout,
            timer: None,
        }
    }
}

impl http_body::Body for RequestBody {
    type Data = <tonic::body::Body as http_body::Body>::Data;
    type Error = tonic::Status;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let expired =
            || Some(Err(tonic::Status::deadline_exceeded("Timed out reading IPC request body")));
        if let Some(timer) = &mut this.timer {
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(expired());
            }
            return Pin::new(&mut this.body).poll_frame(cx);
        }
        if let Poll::Ready(frame) = Pin::new(&mut this.body).poll_frame(cx) {
            return Poll::Ready(frame);
        }
        let timer = this
            .timer
            .insert(Box::pin(tokio::time::sleep(this.timeout)));
        timer.as_mut().poll(cx).map(|()| expired())
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// Keep the RPC active through response streaming, including a quiet health watch.
pub(crate) struct ActiveBody {
    body: tonic::body::Body,
    _active: ActiveStream,
}

impl ActiveStream {
    pub(crate) fn response(self, body: tonic::body::Body) -> ActiveBody {
        ActiveBody {
            body,
            _active: self,
        }
    }
}

impl http_body::Body for ActiveBody {
    type Data = <tonic::body::Body as http_body::Body>::Data;
    type Error = tonic::Status;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

impl Connection {
    pub(crate) fn start_stream(&self) -> ActiveStream {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active_streams += 1;
        ActiveStream(self.0.clone())
    }
}

impl Drop for ActiveStream {
    fn drop(&mut self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_streams -= 1;
        if state.active_streams == 0 {
            let expires = Instant::now() + state.idle_timeout;
            state.read_expiry.as_mut().reset(expires);
            state.write_expiry.as_mut().reset(expires);
            // Transport polls skip the timers while an RPC is active.
            let read = state.read_waker.take();
            let write = state.write_waker.take();
            drop(state);
            if let Some(waker) = read {
                waker.wake();
            }
            if let Some(waker) = write {
                waker.wake();
            }
        }
    }
}

pub(crate) struct TransportGuard(Arc<Mutex<TransportRegistry>>);

impl Drop for TransportGuard {
    fn drop(&mut self) {
        let streams = {
            let mut registry = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            registry.closed = true;
            std::mem::take(&mut registry.streams)
        };
        for stream in streams.into_iter().filter_map(|stream| stream.upgrade()) {
            let (read, write) = {
                let mut state = stream
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.stream.take();
                (state.read_waker.take(), state.write_waker.take())
            };
            if let Some(waker) = read {
                waker.wake();
            }
            if let Some(waker) = write {
                waker.wake();
            }
        }
    }
}

impl LimitedIncoming {
    pub(crate) fn new(listener: UnixListener, limit: usize, idle_timeout: Duration) -> Self {
        Self {
            listener: Arc::new(listener),
            capacity: Arc::new(Semaphore::new(limit)),
            idle_timeout,
            accept: None,
            registry: Arc::default(),
        }
    }

    pub(crate) fn close_guard(&self) -> TransportGuard {
        TransportGuard(self.registry.clone())
    }
}

impl Stream for LimitedIncoming {
    type Item = io::Result<LimitedStream>;

    fn poll_next(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let accept = this.accept.get_or_insert_with(|| {
            let listener = Arc::clone(&this.listener);
            let capacity = Arc::clone(&this.capacity);
            let idle_timeout = this.idle_timeout;
            let registry = this.registry.clone();
            Box::pin(async move {
                let permit = capacity.acquire_owned().await.map_err(io::Error::other)?;
                let (stream, _) = listener.accept().await?;
                let expires = Instant::now() + idle_timeout;
                let stream = Arc::new(Mutex::new(StreamState {
                    stream: Some(stream),
                    active_streams: 0,
                    idle_timeout,
                    read_expiry: Box::pin(tokio::time::sleep_until(expires)),
                    write_expiry: Box::pin(tokio::time::sleep_until(expires)),
                    read_waker: None,
                    write_waker: None,
                }));
                {
                    let mut registry = registry
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if registry.closed {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "The IPC listener is closed",
                        ));
                    }
                    registry.streams.retain(|stream| stream.strong_count() > 0);
                    registry.streams.push(Arc::downgrade(&stream));
                }
                Ok(LimitedStream {
                    stream,
                    _permit: permit,
                })
            })
        });
        match accept.as_mut().poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                this.accept = None;
                Poll::Ready(Some(result))
            }
        }
    }
}

pub(crate) struct LimitedStream {
    stream: Arc<Mutex<StreamState>>,
    _permit: OwnedSemaphorePermit,
}

fn check_expiry(timer: &mut Pin<Box<Sleep>>, context: &mut Context<'_>) -> io::Result<()> {
    if timer.as_mut().poll(context).is_ready() {
        Err(io::Error::new(io::ErrorKind::TimedOut, "The IPC connection was idle"))
    } else {
        Ok(())
    }
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = this
            .stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active_streams == 0 {
            check_expiry(&mut state.read_expiry, context)?;
        }
        state.read_waker = Some(context.waker().clone());
        let stream = state.stream.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionAborted, "The IPC listener is closed")
        })?;
        Pin::new(stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut state = this
            .stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active_streams == 0 {
            check_expiry(&mut state.write_expiry, context)?;
        }
        state.write_waker = Some(context.waker().clone());
        let stream = state.stream.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionAborted, "The IPC listener is closed")
        })?;
        Pin::new(stream).poll_write(context, buffer)
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = this
            .stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active_streams == 0 {
            check_expiry(&mut state.write_expiry, context)?;
        }
        state.write_waker = Some(context.waker().clone());
        let stream = state.stream.as_mut().ok_or_else(|| {
            io::Error::new(io::ErrorKind::ConnectionAborted, "The IPC listener is closed")
        })?;
        Pin::new(stream).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self
            .stream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match state.stream.as_mut() {
            Some(stream) => Pin::new(stream).poll_shutdown(context),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl Connected for LimitedStream {
    type ConnectInfo = Connection;

    fn connect_info(&self) -> Self::ConnectInfo {
        Connection(self.stream.clone())
    }
}

#[cfg(test)]
mod tests {
    use http_body::Body;

    use super::*;

    struct DelayedEnd(bool);

    impl Body for DelayedEnd {
        type Data = <tonic::body::Body as Body>::Data;
        type Error = tonic::Status;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            if self.0 {
                return Poll::Ready(None);
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ready_end_of_stream_cannot_overtake_an_armed_request_timeout() {
        let mut request =
            RequestBody::new(tonic::body::Body::new(DelayedEnd(false)), Duration::from_secs(1));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut request).poll_frame(&mut cx).is_pending());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(
            Pin::new(&mut request).poll_frame(&mut cx),
            Poll::Ready(Some(Err(status))) if status.code() == tonic::Code::DeadlineExceeded
        ));
    }
}
