use std::num::NonZeroU16;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::routed::OperationKind;

/// Default scheduler weights `[Authentication, Authorization, Accounting]` (`4 : 2 : 1`).
pub const DEFAULT_OPERATION_WEIGHTS: [u16; 3] = [4, 2, 1];

/// Validated work-conserving scheduler weights for `[Authentication, Authorization, Accounting]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationWeights([NonZeroU16; 3]);

impl Default for OperationWeights {
    fn default() -> Self {
        Self(
            DEFAULT_OPERATION_WEIGHTS.map(|w| NonZeroU16::new(w).expect("non-zero default weight")),
        )
    }
}

impl OperationWeights {
    /// Creates validated weights for `[Authentication, Authorization, Accounting]`.
    ///
    /// # Errors
    /// Returns an error if any weight is `0` or exceeds `1024`.
    pub fn new(authentication: u16, authorization: u16, accounting: u16) -> anyhow::Result<Self> {
        let check = |name: &str, value: u16| -> anyhow::Result<NonZeroU16> {
            NonZeroU16::new(value)
                .filter(|n| n.get() <= 1024)
                .ok_or_else(|| {
                    anyhow::anyhow!("{name} scheduler weight must be in 1..=1024 (got {value})")
                })
        };
        Ok(Self([
            check("authentication", authentication)?,
            check("authorization", authorization)?,
            check("accounting", accounting)?,
        ]))
    }

    /// Returns the weight for `operation`.
    #[must_use]
    pub const fn get(self, operation: OperationKind) -> NonZeroU16 {
        self.0[operation.index()]
    }

    fn pack(self) -> u64 {
        let a = u64::from(self.0[0].get());
        let b = u64::from(self.0[1].get());
        let c = u64::from(self.0[2].get());
        a | (b << 16) | (c << 32)
    }

    fn unpack(bits: u64) -> Self {
        let one = NonZeroU16::MIN;
        #[allow(clippy::cast_possible_truncation)]
        let a = NonZeroU16::new((bits & 0xFFFF) as u16).unwrap_or(one);
        #[allow(clippy::cast_possible_truncation)]
        let b = NonZeroU16::new(((bits >> 16) & 0xFFFF) as u16).unwrap_or(one);
        #[allow(clippy::cast_possible_truncation)]
        let c = NonZeroU16::new(((bits >> 32) & 0xFFFF) as u16).unwrap_or(one);
        Self([a, b, c])
    }
}

/// Lock-free atomically updatable [`OperationWeights`] shared across active endpoints.
#[derive(Debug)]
pub struct SharedOperationWeights(AtomicU64);

impl Default for SharedOperationWeights {
    fn default() -> Self {
        Self::new(OperationWeights::default())
    }
}

impl SharedOperationWeights {
    /// Creates shared weights initialized to `weights`.
    #[must_use]
    pub fn new(weights: OperationWeights) -> Self {
        Self(AtomicU64::new(weights.pack()))
    }

    /// Atomically updates the live operation weights in place.
    pub fn update(&self, weights: OperationWeights) {
        self.0.store(weights.pack(), Ordering::Release);
    }

    /// Loads a coherent snapshot of all three operation weights in a single atomic load.
    #[must_use]
    pub fn load(&self) -> OperationWeights {
        OperationWeights::unpack(self.0.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_operation_weights_pack_and_unpack_losslessly() {
        let shared = SharedOperationWeights::default();
        assert_eq!(shared.load().get(OperationKind::Authentication).get(), 4);
        assert_eq!(shared.load().get(OperationKind::Authorization).get(), 2);
        assert_eq!(shared.load().get(OperationKind::Accounting).get(), 1);

        let updated = OperationWeights::new(16, 8, 3).unwrap();
        shared.update(updated);
        assert_eq!(shared.load(), updated);
        assert!(OperationWeights::new(0, 1, 1).is_err());
        assert!(OperationWeights::new(1025, 1, 1).is_err());
    }
}
