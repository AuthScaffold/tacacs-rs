use async_trait::async_trait;

use crate::retry::{
    Attempt, AttemptDisposition, FailoverAttempt, FailoverOutcome, FailoverPlan, run_with_failover,
};
use crate::routed::{NativeConnector, RoutedRequest};
use super::*;

struct Exchange {
    request: RoutedRequest<NativeConnector>,
    failure: Event,
    misclassify: bool,
    packets: [usize; 2],
}

#[async_trait]
impl FailoverAttempt for Exchange {
    type Value = ();
    type Error = TransmissionState;

    fn can_retry(&self) -> bool {
        self.request.has_untried()
    }

    async fn attempt(&mut self, index: usize) -> Attempt<(), TransmissionState> {
        let bound = self.request.bind(HOLD).await.unwrap();
        assert_eq!(bound.index(), index);
        let mut dials = peer::install(bound.cached_connection());
        let deadline = RequestDeadline::after(HOLD).unwrap();
        let exchange = operation().exchange().unwrap();
        let (result, ()) = tokio::join!(
            bound.run_exchange_deadlines(
                deadline,
                deadline,
                FixedExchangeError::exchange_failure,
                |dl| bound.attempt().execute_classified_until(&exchange, dl)
            ),
            async {
                if index == 0 && self.failure == FailDial {
                    let dial = dials.recv().await.unwrap();
                    assert!(dial
                        .send(Err(anyhow::anyhow!("refused before submission")))
                        .is_ok());
                    return;
                }
                let mut stream = peer::accept(&mut dials, 256).await;
                let packet = peer::read(&mut stream).await;
                self.packets[index] += 1;
                if index == 1 {
                    peer::respond(&mut stream, &packet, true).await;
                }
            }
        );
        match result.unwrap() {
            Ok(_) => {
                bound.note_success().await;
                Attempt::Accepted(())
            }
            Err(error) => {
                let state = error.transmission_state();
                assert_eq!(index, 0);
                assert!(self.request.has_untried(), "backup must remain eligible");
                let disposition = if self.misclassify {
                    AttemptDisposition::NotSent
                } else {
                    state.into()
                };
                Attempt::Failed {
                    error: state,
                    disposition,
                }
            }
        }
    }
}

pub(super) async fn check(failure: Event, misclassify: bool) -> bool {
    let endpoints = ["primary", "backup"]
        .map(|name| Endpoint::new(name, peer::endpoint(1, 4), OperationKind::ALL));
    let client = RoutedClient::new(endpoints.into());
    let mut exchange = Exchange {
        request: client.request(OperationKind::Accounting),
        failure,
        misclassify,
        packets: [0; 2],
    };
    let result = run_with_failover(FailoverPlan::new(2), &mut exchange).await;
    peer::check_join(
        client
            .close_and_join(RequestDeadline::after(HOLD).unwrap())
            .await,
    );
    match failure {
        FailDial => exchange.packets == [0, 1] && matches!(result, FailoverOutcome::Accepted(())),
        LoseReply => {
            exchange.packets == [1, 0]
                && matches!(result, FailoverOutcome::Failed(TransmissionState::OutcomeUnknown))
        }
        _ => unreachable!(),
    }
}
