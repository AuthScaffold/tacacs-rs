//! Manual release-profile measurements. Structural tests enforce bounds without timing thresholds.

use std::time::Instant;

pub(crate) const DEPTHS: [usize; 5] = [1, 16, 256, 1_024, 16_384];

pub(crate) fn measure(name: &str, depth: usize, operations: usize, run: impl FnOnce()) {
    let start = Instant::now();
    let allocations = allocation_counter::measure(run);
    let elapsed = start.elapsed().as_nanos();
    println!(
        "{name} depth={depth} total_ns={elapsed} ns_per_op={} allocations={} bytes={}",
        elapsed / operations as u128,
        allocations.count_total,
        allocations.bytes_total,
    );
}
