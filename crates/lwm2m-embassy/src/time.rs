use core::time::Duration;

use embassy_time::{Instant, TICK_HZ};

const NANOS: u64 = 1_000_000_000;

/// The time since boot, which is what the client is given.
pub(crate) fn now() -> Duration {
    let ticks = Instant::now().as_ticks();
    // Both are below a second, so neither overflows.
    let nanos = (ticks % TICK_HZ) * NANOS / TICK_HZ;
    Duration::from_secs(ticks / TICK_HZ) + Duration::from_nanos(nanos)
}

/// When a time in an [`Event`](lwm2m_client::Event) is. It is the first tick that is not before
/// it.
pub fn instant(time: Duration) -> Instant {
    let part = (u64::from(time.subsec_nanos()) * TICK_HZ).div_ceil(NANOS);
    let ticks = time.as_secs().saturating_mul(TICK_HZ).saturating_add(part);
    Instant::from_ticks(ticks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_timer_does_not_end_before_the_time_it_is_for() {
        let tick = NANOS.div_ceil(TICK_HZ);
        assert_eq!(instant(Duration::from_nanos(tick)).as_ticks(), 1);
        assert_eq!(instant(Duration::from_nanos(tick + 1)).as_ticks(), 2);
        assert_eq!(instant(Duration::new(3, 0)).as_ticks(), 3 * TICK_HZ);
        assert_eq!(instant(Duration::MAX).as_ticks(), u64::MAX);
    }
}
