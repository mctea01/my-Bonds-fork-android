//! How many threads one proof uses.
use std::sync::atomic::{AtomicU32, Ordering};

/// More threads than this were not measured (docs/research/native-dependencies/x86-avx2-benchmark.md).
const MAX: u32 = 8;
/// Phones: a proof runs for minutes there, and more threads cost heat and battery.
const PHONE: u32 = 2;

static CHOSEN: AtomicU32 = AtomicU32::new(0);

/// One thread per CPU this process may use, up to [MAX]; [PHONE] on Android and iOS. On Linux the CPU quota of a
/// container counts, which Barretenberg's own default does not see.
pub fn count() -> u32 {
    let chosen = CHOSEN.load(Ordering::Relaxed);
    if chosen != 0 {
        return chosen;
    }
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return PHONE;
    }
    std::thread::available_parallelism().map_or(PHONE, |n| (n.get().min(MAX as usize)) as u32)
}

/// Measurements only: replaces [count]. It has no effect once a proof or verification has run in this process.
pub fn choose(count: u32) {
    CHOSEN.store(count, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_within_the_bounds() {
        assert!((1..=MAX).contains(&count()));
    }
}
