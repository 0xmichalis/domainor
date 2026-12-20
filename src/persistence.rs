use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::{Instant, timeout, timeout_at};

use crate::config::Check;
use crate::input::Result;
use crate::state::{Drift, StorageStatus, Store};

// Three in-flight domains per DNS, CT and security check, plus one edge writer.
// Each future submits at most one operation at a time; refresh needs no slot.
const QUEUE_LIMIT: usize = 10;
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const STATUS_MAX_AGE: Duration = Duration::from_secs(3);
const WRITE_WAIT: Duration = Duration::from_secs(30);

type Job = Box<dyn FnOnce(&Store, &Mutex<Status>) + Send>;

#[derive(Clone)]
pub struct Persistence {
    mode: Mode,
}

#[derive(Clone)]
enum Mode {
    Worker {
        jobs: SyncSender<Job>,
        status: Arc<Mutex<Status>>,
    },
    #[cfg(test)]
    Direct(Arc<Store>),
}

struct Status {
    enabled: bool,
    at: Option<Instant>,
    checks: [Result<StorageStatus>; Check::ALL.len()],
    last_known_pending: [Option<Drift>; Check::ALL.len()],
}

impl Status {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            at: None,
            checks: [Err("state_status_unavailable"); Check::ALL.len()],
            last_known_pending: [None; Check::ALL.len()],
        }
    }

    fn refresh_if_due(shared: &Mutex<Self>, store: &Store) {
        let due = shared.lock().is_ok_and(|status| {
            status.enabled
                && status
                    .at
                    .is_none_or(|last| last.elapsed() >= REFRESH_INTERVAL)
        });
        if due {
            Self::refresh(shared, store);
        }
    }

    fn refresh(shared: &Mutex<Self>, store: &Store) {
        if !shared.lock().is_ok_and(|status| status.enabled) {
            return;
        }
        let at = Instant::now();
        let checks = Check::ALL.map(|check| store.cached_status_sample(check));
        if let Ok(mut status) = shared.lock() {
            for (known, sample) in status.last_known_pending.iter_mut().zip(checks) {
                if let Ok(sample) = sample {
                    *known = sample.drift.filter(|drift| drift.pending);
                }
            }
            status.at = Some(at);
            status.checks = checks;
        }
    }
}

pub struct Worker {
    stop: Arc<AtomicBool>,
    stopped: oneshot::Receiver<()>,
}

impl Worker {
    pub async fn shutdown(self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        timeout(WRITE_WAIT, self.stopped)
            .await
            .map_err(|_| "state_worker_shutdown_timeout")?
            .map_err(|_| "state_worker_stopped")
    }
}

impl Persistence {
    pub fn start(store: Store, ownership: File, refresh_status: bool) -> Result<(Self, Worker)> {
        let (jobs, queue) = mpsc::sync_channel::<Job>(QUEUE_LIMIT);
        let status = Arc::new(Mutex::new(Status::new(refresh_status)));
        let in_worker = status.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let (done, stopped) = oneshot::channel();
        std::thread::Builder::new()
            .name("domainor-sqlite".to_owned())
            .spawn(move || {
                // In-flight writes keep exclusive ownership even if the async
                // shutdown wait expires.
                let _ownership = ownership;
                Status::refresh(&in_worker, &store);
                loop {
                    if stopping.load(Ordering::Acquire) {
                        while let Ok(job) = queue.try_recv() {
                            job(&store, &in_worker);
                        }
                        break;
                    }
                    match queue.recv_timeout(REFRESH_INTERVAL) {
                        Ok(job) => {
                            job(&store, &in_worker);
                            Status::refresh_if_due(&in_worker, &store);
                        }
                        Err(RecvTimeoutError::Timeout) => Status::refresh(&in_worker, &store),
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                drop(store);
                drop(_ownership);
                let _sent = done.send(());
            })
            .map_err(|_| "state_worker_start")?;
        Ok((
            Self {
                mode: Mode::Worker { jobs, status },
            },
            Worker { stop, stopped },
        ))
    }

    #[cfg(test)]
    pub fn direct(store: Arc<Store>) -> Self {
        Self {
            mode: Mode::Direct(store),
        }
    }

    pub fn status(&self, check: Check, now: Instant) -> Result<StorageStatus> {
        match &self.mode {
            Mode::Worker { status, .. } => {
                let status = status.lock().map_err(|_| "state_status_unavailable")?;
                let at = status.at.ok_or("state_status_unavailable")?;
                if now.saturating_duration_since(at) >= STATUS_MAX_AGE {
                    return Err("state_status_stale");
                }
                status
                    .checks
                    .get(Self::index(check))
                    .copied()
                    .ok_or("state_status_unavailable")?
            }
            #[cfg(test)]
            Mode::Direct(store) => store.cached_status_sample(check),
        }
    }

    pub fn last_known_pending(&self, check: Check) -> Option<Drift> {
        match &self.mode {
            Mode::Worker { status, .. } => status
                .lock()
                .ok()?
                .last_known_pending
                .get(Self::index(check))
                .copied()
                .flatten(),
            #[cfg(test)]
            Mode::Direct(_) => None,
        }
    }

    fn index(check: Check) -> usize {
        // Every Check variant appears exactly once in Check::ALL.
        Check::ALL
            .iter()
            .position(|item| *item == check)
            .unwrap_or(Check::ALL.len())
    }

    pub async fn read<T: Send + 'static>(
        &self,
        deadline: Instant,
        operation: impl FnOnce(&Store) -> T + Send + 'static,
    ) -> Result<T> {
        if Instant::now() >= deadline {
            return Err("state_worker_read_deadline");
        }
        let result = self.submit(operation, true)?;
        timeout_at(deadline, result)
            .await
            .map_err(|_| "state_worker_read_deadline")?
            .map_err(|_| "state_worker_stopped")
    }

    pub async fn write<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Store) -> T + Send + 'static,
    ) -> Result<T> {
        let result = self.submit(operation, false)?;
        // An accepted write stays queued even if its caller stops waiting.
        // Never retry on this status: the result is unknown, not rolled back.
        timeout(WRITE_WAIT, result)
            .await
            .map_err(|_| "state_worker_write_unknown")?
            .map_err(|_| "state_worker_stopped")
    }

    fn submit<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Store) -> T + Send + 'static,
        skip_cancelled: bool,
    ) -> Result<oneshot::Receiver<T>> {
        let (reply, result) = oneshot::channel();
        #[cfg(test)]
        if let Mode::Direct(store) = &self.mode {
            let _sent = reply.send(operation(store));
            return Ok(result);
        }
        let job = move |store: &Store, status: &Mutex<Status>| {
            if !skip_cancelled || !reply.is_closed() {
                let output = operation(store);
                if !skip_cancelled {
                    Status::refresh(status, store);
                }
                let _sent = reply.send(output);
            }
        };
        match &self.mode {
            Mode::Worker { jobs, .. } => {
                jobs.try_send(Box::new(job)).map_err(|error| match error {
                    TrySendError::Full(_) => "state_worker_queue_full",
                    TrySendError::Disconnected(_) => "state_worker_stopped",
                })?
            }
            #[cfg(test)]
            Mode::Direct(_) => return Err("state_worker_direct"),
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Finding;
    use crate::state::Update;

    #[tokio::test]
    async fn worker_without_status_consumers_persists_and_shuts_down()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let ownership = File::create(directory.path().join("serve.lock"))?;
        ownership.try_lock()?;
        let (persistence, worker) = Persistence::start(Store::open(&path)?, ownership, false)?;
        persistence
            .write(|store| {
                store
                    .record_poll(Update::<()> {
                        target: None,
                        check: Check::Dns,
                        host: Some("example.test"),
                        at: 1,
                        previous: None,
                        snapshot: None,
                        findings: &[Finding::new("dns_record_sets_changed", 1, true)],
                        errors: &[],
                    })
                    .recorded
            })
            .await??;
        assert_eq!(Store::findings(&path)?.len(), 1);
        assert!(matches!(
            persistence.status(Check::Dns, Instant::now()),
            Err("state_status_unavailable")
        ));
        tokio::time::sleep(REFRESH_INTERVAL + Duration::from_millis(100)).await;
        assert!(matches!(
            persistence.status(Check::Dns, Instant::now()),
            Err("state_status_unavailable")
        ));
        let drift = persistence
            .read(Instant::now() + Duration::from_secs(2), |store| {
                store.drift(Check::Dns)
            })
            .await??;
        assert!(drift.is_some_and(|drift| drift.pending));
        timeout(Duration::from_secs(2), worker.shutdown()).await??;
        Ok(())
    }

    #[tokio::test]
    async fn idle_worker_refreshes_external_acknowledgements()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        store
            .record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: Some("example.test"),
                at: 1,
                previous: None,
                snapshot: None,
                findings: &[Finding::new("dns_record_sets_changed", 1, true)],
                errors: &[],
            })
            .recorded?;
        let ownership = File::create(directory.path().join("serve.lock"))?;
        ownership.try_lock()?;
        let (persistence, worker) = Persistence::start(store, ownership, true)?;
        // A read barriers startup without requesting a status refresh.
        persistence
            .read(Instant::now() + Duration::from_secs(2), |_| ())
            .await?;
        let drift = persistence
            .status(Check::Dns, Instant::now())?
            .drift
            .ok_or("fixture_drift")?;
        assert!(drift.pending);
        Store::open(&path)?.acknowledge(Check::Dns, drift.revision.ok_or("fixture_revision")?)?;
        timeout(Duration::from_secs(2), async {
            loop {
                if persistence
                    .status(Check::Dns, Instant::now())?
                    .drift
                    .is_some_and(|drift| !drift.pending)
                {
                    return Ok::<_, &'static str>(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await??;
        assert!(persistence.last_known_pending(Check::Dns).is_none());
        timeout(Duration::from_secs(2), worker.shutdown()).await??;
        Ok(())
    }
}
