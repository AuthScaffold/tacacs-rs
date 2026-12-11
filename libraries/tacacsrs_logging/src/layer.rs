//! Custom `tracing_subscriber::Layer` emitting flat `v: 1` compact NDJSON lines.

use std::cell::RefCell;
use std::fmt::{self, Write as _};
use std::time::SystemTime;

use tracing_core::field::{Field, Visit};
use tracing_core::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

use crate::fields::{CaptureGuard, take_raw_json_handoff};
use crate::timestamp::format_rfc3339_millis;
use crate::writer::{LogSink, OverflowEnvelope};

thread_local! {
    static LINE_BUFFER: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(512));
}

#[derive(Clone)]
enum FieldNode {
    RawJson(Vec<u8>),
    Object(Vec<(String, FieldNode)>),
}

impl FieldNode {
    fn write_json(&self, out: &mut Vec<u8>) {
        match self {
            Self::RawJson(raw) => out.extend_from_slice(raw),
            Self::Object(entries) => {
                out.push(b'{');
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        out.push(b',');
                    }
                    let _ = serde_json::to_writer(&mut *out, key);
                    out.push(b':');
                    value.write_json(out);
                }
                out.push(b'}');
            }
        }
    }
}

fn insert_path(entries: &mut Vec<(String, FieldNode)>, path: &str, leaf: FieldNode) {
    if let Some((head, tail)) = path.split_once('.') {
        if !head.is_empty() && !tail.is_empty() {
            if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == head) {
                if !matches!(existing, FieldNode::Object(_)) {
                    *existing = FieldNode::Object(Vec::with_capacity(4));
                }
                if let FieldNode::Object(children) = existing {
                    insert_path(children, tail, leaf);
                }
                return;
            }
            let mut children = Vec::with_capacity(4);
            insert_path(&mut children, tail, leaf);
            entries.push((head.to_owned(), FieldNode::Object(children)));
            return;
        }
    }
    if let Some((_, existing)) = entries.iter_mut().find(|(k, _)| k == path) {
        *existing = leaf;
    } else {
        entries.push((path.to_owned(), leaf));
    }
}

#[derive(Default, Clone)]
struct StoredSpanFields {
    entries: Vec<(String, FieldNode)>,
}

#[derive(Default)]
struct EventVisitor {
    event_name: Option<String>,
    code: Option<String>,
    message: Option<String>,
    bridged_target: Option<String>,
    entries: Vec<(String, FieldNode)>,
}

impl EventVisitor {
    fn record_json_bytes(&mut self, name: &str, raw_json: Vec<u8>) {
        if matches!(name, "log.module_path" | "log.file" | "log.line") {
            return;
        }
        insert_path(&mut self.entries, name, FieldNode::RawJson(raw_json));
    }
}

impl Visit for EventVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = Some(value.to_owned()),
            "event" => self.event_name = Some(value.to_owned()),
            "code" => self.code = Some(value.to_owned()),
            "log.target" => self.bridged_target = Some(value.to_owned()),
            "log.module_path" | "log.file" => {}
            name => {
                let mut raw = Vec::with_capacity(value.len() + 2);
                let _ = serde_json::to_writer(&mut raw, value);
                self.record_json_bytes(name, raw);
            }
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if field.name() == "log.line" {
            return;
        }
        let mut buf = itoa::Buffer::new();
        self.record_json_bytes(field.name(), buf.format(value).as_bytes().to_vec());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "log.line" {
            return;
        }
        let mut buf = itoa::Buffer::new();
        self.record_json_bytes(field.name(), buf.format(value).as_bytes().to_vec());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        let mut buf = itoa::Buffer::new();
        self.record_json_bytes(field.name(), buf.format(value).as_bytes().to_vec());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        let mut buf = itoa::Buffer::new();
        self.record_json_bytes(field.name(), buf.format(value).as_bytes().to_vec());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        let raw = if value {
            b"true".to_vec()
        } else {
            b"false".to_vec()
        };
        self.record_json_bytes(field.name(), raw);
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        let mut raw = Vec::with_capacity(16);
        if serde_json::to_writer(&mut raw, &value).is_err() {
            raw.extend_from_slice(b"null");
        }
        self.record_json_bytes(field.name(), raw);
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let mut text = String::with_capacity(64);
        let _ = write!(&mut text, "{value}");
        let mut cur = value.source();
        while let Some(cause) = cur {
            let _ = write!(&mut text, ": {cause}");
            cur = cause.source();
        }
        self.record_str(field, &text);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let name = field.name();
        if matches!(name, "log.module_path" | "log.file" | "log.line") {
            return;
        }
        if name == "message" {
            let mut text = String::with_capacity(64);
            let _ = write!(&mut text, "{value:?}");
            self.message = Some(text);
            return;
        }

        let guard = CaptureGuard::enter();
        let mut text = String::new();
        let _ = write!(&mut text, "{value:?}");
        let raw_handoff = take_raw_json_handoff();
        drop(guard);

        if let Some(raw_bytes) = raw_handoff {
            self.record_json_bytes(name, raw_bytes);
            return;
        }
        match name {
            "event" => self.event_name = Some(text),
            "code" => self.code = Some(text),
            "log.target" => self.bridged_target = Some(text),
            _ => {
                let mut raw = Vec::with_capacity(text.len() + 2);
                let _ = serde_json::to_writer(&mut raw, &text);
                self.record_json_bytes(name, raw);
            }
        }
    }
}

const fn level_str(level: Level) -> &'static str {
    match level {
        Level::ERROR => "ERROR",
        Level::WARN => "WARN",
        Level::INFO => "INFO",
        Level::DEBUG => "DEBUG",
        Level::TRACE => "TRACE",
    }
}

/// `tracing_subscriber` layer rendering events as single-line `v: 1` compact JSON.
pub struct CompactJsonLayer<W> {
    sink: W,
    envelope: OverflowEnvelope,
}

impl<W> CompactJsonLayer<W> {
    /// Creates a compact JSON layer writing to `sink` with `envelope`.
    #[must_use]
    pub const fn new(sink: W, envelope: OverflowEnvelope) -> Self {
        Self { sink, envelope }
    }
}

impl<S, W> Layer<S> for CompactJsonLayer<W>
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    W: LogSink,
{
    fn on_new_span(
        &self,
        attrs: &tracing_core::span::Attributes<'_>,
        id: &tracing_core::span::Id,
        ctx: Context<'_, S>,
    ) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = EventVisitor::default();
        attrs.record(&mut visitor);
        if !visitor.entries.is_empty() {
            span.extensions_mut().insert(StoredSpanFields {
                entries: visitor.entries,
            });
        }
    }

    fn on_record(
        &self,
        id: &tracing_core::span::Id,
        values: &tracing_core::span::Record<'_>,
        ctx: Context<'_, S>,
    ) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = EventVisitor::default();
        values.record(&mut visitor);
        if visitor.entries.is_empty() {
            return;
        }
        let mut extensions = span.extensions_mut();
        if let Some(existing) = extensions.get_mut::<StoredSpanFields>() {
            for (key, node) in visitor.entries {
                insert_path(&mut existing.entries, &key, node);
            }
        } else {
            extensions.insert(StoredSpanFields {
                entries: visitor.entries,
            });
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut visitor = EventVisitor::default();
        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(stored) = span.extensions().get::<StoredSpanFields>() {
                    for (key, node) in &stored.entries {
                        insert_path(&mut visitor.entries, key, node.clone());
                    }
                }
            }
        }
        event.record(&mut visitor);

        let ts = format_rfc3339_millis(SystemTime::now());
        let metadata = event.metadata();
        let level = level_str(*metadata.level());
        let device = self.envelope.device_slot().snapshot();

        LINE_BUFFER.with(|cell| {
            let mut out = cell.borrow_mut();
            out.clear();
            out.extend_from_slice(b"{\"v\":1,\"ts\":\"");
            out.extend_from_slice(&ts);
            out.extend_from_slice(b"\",\"level\":\"");
            out.extend_from_slice(level.as_bytes());
            out.push(b'"');

            if let Some(event_name) = &visitor.event_name {
                out.extend_from_slice(b",\"event\":");
                let _ = serde_json::to_writer(&mut *out, event_name);
            }
            if let Some(code) = &visitor.code {
                out.extend_from_slice(b",\"code\":");
                let _ = serde_json::to_writer(&mut *out, code);
            }
            if let Some(message) = &visitor.message {
                out.extend_from_slice(b",\"msg\":");
                let _ = serde_json::to_writer(&mut *out, message);
            }

            out.push(b',');
            out.extend_from_slice(self.envelope.preformatted_identity());
            out.push(b',');
            out.extend_from_slice(&device.json_property);

            if visitor.event_name.is_none() {
                let target = visitor
                    .bridged_target
                    .as_deref()
                    .unwrap_or_else(|| metadata.target());
                out.extend_from_slice(b",\"target\":");
                let _ = serde_json::to_writer(&mut *out, target);
            }

            for (key, node) in &visitor.entries {
                out.push(b',');
                let _ = serde_json::to_writer(&mut *out, key);
                out.push(b':');
                node.write_json(&mut out);
            }

            out.extend_from_slice(b"}\n");
            self.sink.write_record(&out);
        });
    }
}
