//! Device identity detection and live SONiC `DEVICE_METADATA|localhost` enrichment.
//!
//! Pre-serializes the `"device":{...}` JSON fragment whenever device metadata
//! changes so log emission copies an immutable byte slice without per-event
//! serialization overhead.

use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use serde::Serialize;

/// Device identity included on structured log events for fleet correlation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DeviceIdentity {
    /// Hostname from the operating system or ConfigDB `DEVICE_METADATA|localhost`.
    pub host: String,
    /// Optional hardware SKU (`DEVICE_METADATA|localhost.hwsku`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwsku: Option<String>,
    /// Optional device role (`DEVICE_METADATA|localhost.type`, e.g. `ToRRouter`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Optional SONiC deployment identifier (`DEVICE_METADATA|localhost.deployment_id`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    /// Optional SONiC device subtype (`DEVICE_METADATA|localhost.subtype`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtype: Option<String>,
}

/// Optional inventory fields read from SONiC or KubeSONiC ConfigDB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceIdentityPatch {
    /// Configured `DEVICE_METADATA|localhost.hostname`, overriding OS hostname when non-empty.
    pub hostname: Option<String>,
    /// Configured `DEVICE_METADATA|localhost.hwsku`.
    pub hwsku: Option<String>,
    /// Configured `DEVICE_METADATA|localhost.type`.
    pub role: Option<String>,
    /// Configured `DEVICE_METADATA|localhost.deployment_id`.
    pub deployment_id: Option<String>,
    /// Configured `DEVICE_METADATA|localhost.subtype`.
    pub subtype: Option<String>,
}

impl DeviceIdentity {
    /// Detects the initial OS hostname without unsafe FFI calls.
    #[must_use]
    pub fn detect() -> Self {
        Self {
            host: detect_os_hostname(),
            hwsku: None,
            role: None,
            deployment_id: None,
            subtype: None,
        }
    }

    /// Applies a ConfigDB metadata patch while preserving the OS hostname fallback.
    #[must_use]
    pub fn with_patch(&self, os_host: &str, patch: DeviceIdentityPatch) -> Self {
        let host = clean_field(patch.hostname).unwrap_or_else(|| os_host.to_owned());
        Self {
            host,
            hwsku: clean_field(patch.hwsku),
            role: clean_field(patch.role),
            deployment_id: clean_field(patch.deployment_id),
            subtype: clean_field(patch.subtype),
        }
    }
}

fn clean_field(value: Option<String>) -> Option<String> {
    let trimmed = value?;
    let trimmed = trimmed.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn detect_os_hostname() -> String {
    for path in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "unknown".to_owned()
}

/// Shared slot holding the current [`DeviceIdentity`] and its pre-serialized JSON fragment.
#[derive(Clone)]
pub struct DeviceMetadataSlot {
    inner: Arc<SlotInner>,
}

struct SlotInner {
    os_host: String,
    state: RwLock<Arc<SerializedDevice>>,
}

pub(crate) struct SerializedDevice {
    pub(crate) identity: DeviceIdentity,
    /// Pre-serialized `"device":{...}` fragment (including leading key, no leading comma).
    pub(crate) json_property: Box<[u8]>,
}

impl SerializedDevice {
    fn new(identity: DeviceIdentity) -> Self {
        let mut buf = Vec::with_capacity(96);
        buf.extend_from_slice(b"\"device\":");
        let _ = serde_json::to_writer(&mut buf, &identity);
        Self {
            identity,
            json_property: buf.into_boxed_slice(),
        }
    }
}

impl Default for DeviceMetadataSlot {
    fn default() -> Self {
        Self::new(DeviceIdentity::detect())
    }
}

impl std::fmt::Debug for DeviceMetadataSlot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceMetadataSlot")
            .field("identity", &self.current())
            .finish()
    }
}

impl DeviceMetadataSlot {
    /// Creates a metadata slot initialized with `initial`.
    #[must_use]
    pub fn new(initial: DeviceIdentity) -> Self {
        let os_host = initial.host.clone();
        Self {
            inner: Arc::new(SlotInner {
                os_host,
                state: RwLock::new(Arc::new(SerializedDevice::new(initial))),
            }),
        }
    }

    /// Returns a clone of the current [`DeviceIdentity`].
    #[must_use]
    pub fn current(&self) -> DeviceIdentity {
        self.snapshot().identity.clone()
    }

    pub(crate) fn snapshot(&self) -> Arc<SerializedDevice> {
        Arc::clone(
            &self
                .inner
                .state
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Replaces the inventory metadata if any field changed.
    pub fn apply_patch(&self, patch: DeviceIdentityPatch) {
        let current = self.snapshot();
        let next = current.identity.with_patch(&self.inner.os_host, patch);
        if next == current.identity {
            return;
        }
        let prepared = Arc::new(SerializedDevice::new(next));
        *self
            .inner
            .state
            .write()
            .unwrap_or_else(PoisonError::into_inner) = prepared;
    }
}

static GLOBAL_DEVICE_SLOT: OnceLock<DeviceMetadataSlot> = OnceLock::new();

/// Returns the process-wide [`DeviceMetadataSlot`].
#[must_use]
pub fn global_device_slot() -> &'static DeviceMetadataSlot {
    GLOBAL_DEVICE_SLOT.get_or_init(DeviceMetadataSlot::default)
}

/// Updates the process-wide [`DeviceMetadataSlot`] from ConfigDB `DEVICE_METADATA|localhost`.
pub fn update_device_metadata(patch: DeviceIdentityPatch) {
    global_device_slot().apply_patch(patch);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_enriches_and_falls_back_to_os_hostname() {
        let slot = DeviceMetadataSlot::new(DeviceIdentity {
            host: "os-switch-01".to_owned(),
            ..DeviceIdentity::default()
        });
        slot.apply_patch(DeviceIdentityPatch {
            hostname: Some("sonic-tor-42".to_owned()),
            hwsku: Some("Arista-7050CX3-32S-C32".to_owned()),
            role: Some("ToRRouter".to_owned()),
            deployment_id: Some("1".to_owned()),
            subtype: Some("DualToR".to_owned()),
        });
        let updated = slot.current();
        assert_eq!(updated.host, "sonic-tor-42");
        assert_eq!(updated.hwsku.as_deref(), Some("Arista-7050CX3-32S-C32"));
        assert_eq!(updated.role.as_deref(), Some("ToRRouter"));

        slot.apply_patch(DeviceIdentityPatch::default());
        let cleared = slot.current();
        assert_eq!(cleared.host, "os-switch-01");
        assert!(cleared.hwsku.is_none());
    }
}
