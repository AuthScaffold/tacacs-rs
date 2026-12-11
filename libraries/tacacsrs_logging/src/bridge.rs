//! Metadata-aware `log::Log` bridge forwarding third-party `log` records into `tracing`.
//!
//! Each distinct `(Level, target)` pair up to [`MAX_INTERNED_CALLSITES`] is assigned
//! a static [`BridgedCallsite`] so `tracing_subscriber::EnvFilter` evaluates the
//! original crate/module target (for example `warn,redis=debug` or `info,redis=off`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{OnceLock, PoisonError, RwLock};

use log::{Level, Metadata, Record};
use tracing_core::callsite::{Callsite, Identifier};
use tracing_core::field::{FieldSet, Value};
use tracing_core::metadata::Kind;
use tracing_core::{Event, Interest};

const MAX_INTERNED_CALLSITES: usize = 128;
const MESSAGE_FIELDS: &[&str] = &["message"];
const FALLBACK_FIELDS: &[&str] = &["message", "log.target"];

struct BridgedCallsite {
    interest: AtomicU8,
    metadata: OnceLock<tracing_core::Metadata<'static>>,
}

impl BridgedCallsite {
    const fn new() -> Self {
        Self {
            interest: AtomicU8::new(0),
            metadata: OnceLock::new(),
        }
    }

    fn is_never(&self) -> bool {
        self.interest.load(Ordering::Relaxed) == 1
    }
}

impl Callsite for BridgedCallsite {
    fn set_interest(&self, interest: Interest) {
        let code = if interest.is_never() {
            1
        } else if interest.is_always() {
            2
        } else {
            3
        };
        self.interest.store(code, Ordering::Relaxed);
    }

    fn metadata(&self) -> &tracing_core::Metadata<'_> {
        self.metadata
            .get()
            .expect("bridged callsite metadata initialized before registration")
    }
}

static TARGET_STRINGS: [OnceLock<Box<str>>; MAX_INTERNED_CALLSITES] =
    [const { OnceLock::new() }; MAX_INTERNED_CALLSITES];
static CALLSITE_SLOTS: [OnceLock<BridgedCallsite>; MAX_INTERNED_CALLSITES] =
    [const { OnceLock::new() }; MAX_INTERNED_CALLSITES];
static FALLBACK_SLOTS: [OnceLock<BridgedCallsite>; 5] = [const { OnceLock::new() }; 5];
static FALLBACK_READY: [OnceLock<&'static BridgedCallsite>; 5] = [const { OnceLock::new() }; 5];
static CALLSITE_INDEX: OnceLock<RwLock<HashMap<(tracing_core::Level, String), usize>>> =
    OnceLock::new();

const fn to_tracing_level(level: Level) -> tracing_core::Level {
    match level {
        Level::Error => tracing_core::Level::ERROR,
        Level::Warn => tracing_core::Level::WARN,
        Level::Info => tracing_core::Level::INFO,
        Level::Debug => tracing_core::Level::DEBUG,
        Level::Trace => tracing_core::Level::TRACE,
    }
}

const fn level_slot(level: tracing_core::Level) -> usize {
    match level {
        tracing_core::Level::ERROR => 0,
        tracing_core::Level::WARN => 1,
        tracing_core::Level::INFO => 2,
        tracing_core::Level::DEBUG => 3,
        tracing_core::Level::TRACE => 4,
    }
}

fn fallback_callsite(level: tracing_core::Level) -> &'static BridgedCallsite {
    let idx = level_slot(level);
    FALLBACK_READY[idx].get_or_init(|| {
        let site = FALLBACK_SLOTS[idx].get_or_init(BridgedCallsite::new);
        let _ = site.metadata.set(tracing_core::Metadata::new(
            "log event",
            "log",
            level,
            None,
            None,
            None,
            FieldSet::new(FALLBACK_FIELDS, Identifier(site)),
            Kind::EVENT,
        ));
        tracing_core::callsite::register(site);
        site
    })
}

fn resolve_callsite(
    level: tracing_core::Level,
    target: &str,
) -> Result<&'static BridgedCallsite, &'static BridgedCallsite> {
    let map_lock = CALLSITE_INDEX.get_or_init(|| RwLock::new(HashMap::new()));
    {
        let read = map_lock.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(&idx) = read
            .iter()
            .find_map(|((lvl, tgt), idx)| (*lvl == level && tgt == target).then_some(idx))
        {
            return Ok(CALLSITE_SLOTS[idx]
                .get()
                .expect("indexed callsite slot initialized"));
        }
    }

    let mut write = map_lock.write().unwrap_or_else(PoisonError::into_inner);
    if let Some(&idx) = write
        .iter()
        .find_map(|((lvl, tgt), idx)| (*lvl == level && tgt == target).then_some(idx))
    {
        return Ok(CALLSITE_SLOTS[idx]
            .get()
            .expect("indexed callsite slot initialized"));
    }
    let idx = write.len();
    if idx >= MAX_INTERNED_CALLSITES {
        drop(write);
        return Err(fallback_callsite(level));
    }
    let static_target: &'static str = TARGET_STRINGS[idx].get_or_init(|| target.into());
    let site = CALLSITE_SLOTS[idx].get_or_init(BridgedCallsite::new);
    let _ = site.metadata.set(tracing_core::Metadata::new(
        "log event",
        static_target,
        level,
        None,
        None,
        None,
        FieldSet::new(MESSAGE_FIELDS, Identifier(site)),
        Kind::EVENT,
    ));
    write.insert((level, target.to_owned()), idx);
    drop(write);
    tracing_core::callsite::register(site);
    Ok(site)
}

struct LogBridge;

static BRIDGE: LogBridge = LogBridge;

/// Installs the global `log` -> `tracing` forwarder if no `log` logger is set yet.
///
/// Ignores `SetLoggerError` if tests or another component already installed one.
pub fn install_log_bridge(max_level: log::LevelFilter) {
    if log::set_logger(&BRIDGE).is_ok() {
        log::set_max_level(max_level);
    }
}

impl log::Log for LogBridge {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let level = to_tracing_level(metadata.level());
        let site = match resolve_callsite(level, metadata.target()) {
            Ok(site) | Err(site) => site,
        };
        if site.is_never() {
            return false;
        }
        let meta = site.metadata();
        tracing_core::dispatcher::get_default(|dispatch| dispatch.enabled(meta))
    }

    fn log(&self, record: &Record<'_>) {
        let level = to_tracing_level(record.level());
        let target = record.target();
        match resolve_callsite(level, target) {
            Ok(site) => {
                if site.is_never() {
                    return;
                }
                let meta = site.metadata();
                tracing_core::dispatcher::get_default(|dispatch| {
                    if dispatch.enabled(meta) {
                        let fields = meta.fields();
                        let msg_field = fields.field("message").expect("message field");
                        let values = [(&msg_field, Some(record.args() as &dyn Value))];
                        let value_set = fields.value_set(&values);
                        dispatch.event(&Event::new(meta, &value_set));
                    }
                });
            }
            Err(site) => dispatch_fallback_site(site, target, record.args()),
        }
    }

    fn flush(&self) {}
}

fn dispatch_fallback_site(
    site: &'static BridgedCallsite,
    target: &str,
    args: &std::fmt::Arguments<'_>,
) {
    if site.is_never() {
        return;
    }
    let meta = site.metadata();
    tracing_core::dispatcher::get_default(|dispatch| {
        if dispatch.enabled(meta) {
            let fields = meta.fields();
            let msg_field = fields.field("message").expect("message field");
            let tgt_field = fields.field("log.target").expect("log.target field");
            let values = [
                (&msg_field, Some(args as &dyn Value)),
                (&tgt_field, Some(&target as &dyn Value)),
            ];
            let value_set = fields.value_set(&values);
            dispatch.event(&Event::new(meta, &value_set));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceMetadataSlot, MemoryJsonCapture, build_subscriber};

    #[test]
    fn bridge_preserves_original_log_target_for_env_filter_directives() {
        install_log_bridge(log::LevelFilter::Trace);

        // 1. `warn,redis=debug` must admit `redis` DEBUG records and drop `other` INFO records.
        let capture_allow = MemoryJsonCapture::new();
        let sub_allow = build_subscriber(
            "tacacsrs-agentd",
            None,
            "warn,redis=debug",
            DeviceMetadataSlot::default(),
            capture_allow.clone(),
        )
        .unwrap();
        tracing::subscriber::with_default(sub_allow, || {
            log::debug!(target: "redis", "redis debug frame");
            log::info!(target: "other_crate", "other info noise");
        });
        let allowed = capture_allow.records();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0]["target"], "redis");
        assert_eq!(allowed[0]["level"], "DEBUG");
        assert_eq!(allowed[0]["msg"], "redis debug frame");

        // 2. `info,redis=off` must suppress `redis` INFO records while admitting `other_crate` INFO.
        let capture_deny = MemoryJsonCapture::new();
        let sub_deny = build_subscriber(
            "tacacsrs-agentd",
            None,
            "info,redis=off",
            DeviceMetadataSlot::default(),
            capture_deny.clone(),
        )
        .unwrap();
        tracing::subscriber::with_default(sub_deny, || {
            log::info!(target: "redis", "suppressed redis info");
            log::info!(target: "other_crate", "kept other info");
        });
        let kept = capture_deny.records();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["target"], "other_crate");
        assert_eq!(kept[0]["msg"], "kept other info");
    }

    #[test]
    fn concurrent_fallback_callsite_initializes_metadata_without_race() {
        use std::sync::{Arc, Barrier};

        // Exercise `fallback_callsite` directly across concurrent threads without filling the
        // process-wide `CALLSITE_INDEX` table, so parallel target-filtering tests stay isolated.
        let capture = MemoryJsonCapture::new();
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::with_capacity(4);
        for thread_id in 0..4 {
            let b = Arc::clone(&barrier);
            let cap = capture.clone();
            handles.push(std::thread::spawn(move || {
                let sub = build_subscriber(
                    "tacacsrs-agentd",
                    None,
                    "trace",
                    DeviceMetadataSlot::default(),
                    cap,
                )
                .unwrap();
                tracing::subscriber::with_default(sub, || {
                    b.wait();
                    let overflow_target = format!("overflow_target_{thread_id}");
                    dispatch_fallback_site(
                        fallback_callsite(tracing_core::Level::ERROR),
                        &overflow_target,
                        &format_args!("concurrent fallback error"),
                    );
                    dispatch_fallback_site(
                        fallback_callsite(tracing_core::Level::TRACE),
                        &overflow_target,
                        &format_args!("concurrent fallback trace"),
                    );
                });
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let records = capture.records();
        assert_eq!(records.len(), 8);
        assert!(records.iter().all(|r| r["target"]
            .as_str()
            .unwrap()
            .starts_with("overflow_target_")));
    }
}
