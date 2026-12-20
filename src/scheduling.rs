use std::future::Future;

use futures_util::{StreamExt, stream};
use tokio::time::Instant;

/// Round-local work is bounded by the validated domain/manifest target limits.
/// Never-started work goes before interrupted work, then completed attempts.
#[derive(Default)]
pub struct Schedule {
    order: Vec<usize>,
}

impl Schedule {
    pub async fn run<T, R, F: Future<Output = R>>(
        &mut self,
        items: Vec<T>,
        concurrency: usize,
        deadline: Instant,
        mut observe: impl FnMut(T) -> F,
    ) -> Vec<R> {
        assert!(concurrency > 0);
        if self.order.len() != items.len() {
            self.order = (0..items.len()).collect();
        }
        let mut rank = vec![0; items.len()];
        for (position, &index) in self.order.iter().enumerate() {
            rank[index] = position;
        }
        let mut items: Vec<_> = items.into_iter().enumerate().collect();
        items.sort_unstable_by_key(|(index, _)| rank[*index]);
        let mut priority = vec![0; items.len()];
        let mut results = Vec::with_capacity(items.len());
        let mut work = stream::iter(items.into_iter().map(|(index, item)| {
            let observing = observe(item);
            async move {
                let started = Instant::now() < deadline;
                let result = observing.await;
                let priority = if !started {
                    0
                } else if Instant::now() >= deadline {
                    1
                } else {
                    2
                };
                (index, priority, result)
            }
        }))
        .buffer_unordered(concurrency);
        while let Some((index, next_priority, result)) = work.next().await {
            priority[index] = next_priority;
            results.push((index, result));
        }
        drop(work);
        self.order.sort_by_key(|&index| priority[index]);
        // Execution order must never become report/journal position.
        results.sort_unstable_by_key(|(index, _)| *index);
        results.into_iter().map(|(_, result)| result).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_permanently_slow_target_cannot_starve_skipped_work() {
        let mut order = Schedule::default();
        for round in 0..3 {
            let deadline = Instant::now() + std::time::Duration::from_secs(10);
            let results = order
                .run(vec![0, 1, 2], 1, deadline, |index| async move {
                    let covered = Instant::now() < deadline
                        && tokio::time::timeout_at(deadline, async {
                            if index == 0 {
                                std::future::pending::<()>().await;
                            }
                        })
                        .await
                        .is_ok();
                    (index, covered)
                })
                .await;
            assert_eq!(results[0], (0, false));
            if round == 1 {
                assert_eq!(results[1], (1, true));
                assert_eq!(results[2], (2, true));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn empty_and_changed_target_sets_reset_positions() {
        let mut order = Schedule::default();
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        assert!(
            order
                .run(Vec::<usize>::new(), 3, deadline, |i| async move { i })
                .await
                .is_empty()
        );
        let result = order
            .run(vec![8, 3], 3, deadline, |i| async move { i })
            .await;
        assert_eq!(result, [8, 3]);
        let result = order.run(vec![4], 3, deadline, |i| async move { i }).await;
        assert_eq!(result, [4]);
    }
}
