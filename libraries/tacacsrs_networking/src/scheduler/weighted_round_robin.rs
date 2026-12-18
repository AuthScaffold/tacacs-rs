use crate::routed::OperationKind;

use super::OperationWeights;

/// Deterministic Nginx-style Smooth Weighted Round-Robin selector over 3 lanes.
#[derive(Debug, Default, Clone, Copy)]
pub struct SmoothWrr {
    current: [i32; 3],
}

impl SmoothWrr {
    /// Selects the next lane index (`0..3`) among lanes where `non_empty[i]` is `true`.
    ///
    /// Empty lanes have their running weight reset to `0` so idle operations
    /// cannot hoard credits. Returns `None` when all three lanes are empty.
    pub fn select(
        &mut self,
        non_empty: [bool; 3],
        weights: OperationWeights,
    ) -> Option<OperationKind> {
        self.select_ready(non_empty, non_empty, weights)
    }

    /// Temporarily blocked lanes neither earn nor lose credit. Only an empty
    /// lane relinquishes its history when another operation runs.
    pub(crate) fn select_ready(
        &mut self,
        non_empty: [bool; 3],
        ready: [bool; 3],
        weights: OperationWeights,
    ) -> Option<OperationKind> {
        let mut total: i32 = 0;
        let mut best_index: Option<usize> = None;
        let mut best_weight = i32::MIN;

        for (index, &pending) in non_empty.iter().enumerate() {
            if !pending {
                self.current[index] = 0;
                continue;
            }
            if !ready[index] {
                continue;
            }
            let weight = i32::from(weights.get(OperationKind::ALL[index]).get());
            self.current[index] = self.current[index].saturating_add(weight);
            total = total.saturating_add(weight);
            if self.current[index] > best_weight {
                best_weight = self.current[index];
                best_index = Some(index);
            }
        }

        let chosen = best_index?;
        self.current[chosen] = self.current[chosen].saturating_sub(total);
        Some(OperationKind::ALL[chosen])
    }
}
