use std::time::Duration;

use tokio::time::Instant;

/// Waiting starts when the last poll completed (or when the service started).
/// The next scheduled start has one interval of grace. A running poll uses
/// its own absolute deadline instead of a completion-age threshold.
pub fn is_stale(
    now: Instant,
    idle_since: Instant,
    interval: Duration,
    in_flight_deadline: Option<Instant>,
) -> bool {
    match in_flight_deadline {
        Some(deadline) => now >= deadline,
        None => now.saturating_duration_since(idle_since) >= interval * 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_in_budget_poll_is_not_stale_but_a_late_start_or_finish_is() {
        let start = Instant::now();
        let interval = Duration::from_secs(5);
        let at = |seconds| start + Duration::from_secs(seconds);
        assert!(!is_stale(at(9), start, interval, None));
        assert!(is_stale(at(10), start, interval, None));
        assert!(!is_stale(at(20), start, interval, Some(at(25))));
        assert!(is_stale(at(25), start, interval, Some(at(25))));
        assert!(!is_stale(at(26), at(25), interval, None));
    }
}
