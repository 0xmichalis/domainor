use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::future::{Future, pending};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::Client;
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};

use crate::config::{Check, Config, Domain, HealthAdapter};
use crate::input::Result;
use crate::persistence::Persistence;
use crate::report::Finding;
use crate::scheduling::Schedule;
use crate::state::{EdgeTarget, Store, Update};
use crate::telemetry::{Poll, PollEvents, Telemetry};
use crate::{ct, dns, edge};

const CHECK_BUDGET: Duration = Duration::from_secs(240);
const CHECK_CONCURRENCY: usize = 3;
const HEALTH_CONCURRENCY: usize = 8;
const MAX_HEALTH_REQUEST: usize = 4096;
const HEALTH_DEADLINE: Duration = Duration::from_secs(2);
// Back off accept failures to at most ten retries per second.
const HEALTH_ACCEPT_RETRY: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Default)]
struct Counts {
    hsts: dns::security::hsts::Summary,
    coverage_errors: usize,
    drift_findings: usize,
    baselines_pending: usize,
    baselines_unknown: usize,
    coverage_error: Option<&'static str>,
    events: PollEvents,
}

impl Counts {
    fn merge(&mut self, other: Self) {
        self.hsts.merge(other.hsts);
        self.coverage_errors += other.coverage_errors;
        self.drift_findings += other.drift_findings;
        self.baselines_pending += other.baselines_pending;
        self.baselines_unknown += other.baselines_unknown;
        self.events.merge(other.events);
        self.coverage_error = self
            .coverage_error
            .into_iter()
            .chain(other.coverage_error)
            .min();
    }

    fn log_changed(self, previous: Self) -> bool {
        self.baselines_pending != previous.baselines_pending
            || self.baselines_unknown != previous.baselines_unknown
            || self.coverage_error != previous.coverage_error
            || (self.coverage_errors > 0) != (previous.coverage_errors > 0)
            || (self.drift_findings > 0) != (previous.drift_findings > 0)
    }

    fn pending_baselines(self, check: Check) -> Option<usize> {
        (check != Check::Edge && self.baselines_unknown == 0).then_some(self.baselines_pending)
    }

    fn baseline_status(self, check: Check) -> &'static str {
        if check == Check::Edge {
            "not_applicable"
        } else if self.baselines_unknown > 0 {
            "unknown"
        } else if self.baselines_pending > 0 {
            "pending"
        } else {
            "ready"
        }
    }

    fn log(self, check: Check) {
        let baseline = self.baseline_status(check);
        let pending = if self.baselines_unknown > 0 {
            "unknown".to_owned()
        } else {
            self.baselines_pending.to_string()
        };
        let _stderr = writeln!(
            io::stderr().lock(),
            "domainor check={} baseline={baseline} baselines_pending={pending} baselines_unknown={} coverage_errors={} drift_findings={} coverage_error={}",
            check.name(),
            self.baselines_unknown,
            self.coverage_errors,
            self.drift_findings,
            self.coverage_error.unwrap_or("none"),
        );
    }
}

#[derive(Clone, Copy)]
struct Completion {
    check: Check,
    completed: Instant,
    at: i64,
    counts: Counts,
}

trait Publisher: Send + Sync {
    fn started(&self, check: Check, deadline: Instant);
    fn completed(&self, completion: Completion);
}

#[derive(Clone, Copy, Default)]
struct HealthProgress {
    completed: Option<Completion>,
    in_flight_deadline: Option<Instant>,
}

struct HttpHealth {
    progress: Mutex<BTreeMap<Check, HealthProgress>>,
    started: Instant,
    intervals: BTreeMap<Check, Duration>,
    store: Persistence,
}

#[derive(Serialize)]
struct HealthReport {
    checks: BTreeMap<&'static str, HealthCheck>,
}

#[derive(Serialize)]
struct HealthCheck {
    #[serde(skip_serializing_if = "Option::is_none")]
    hsts: Option<dns::security::hsts::Summary>,
    status: &'static str,
    last_completed_unix: Option<i64>,
    in_flight: bool,
    coverage_errors: usize,
    drift_findings: usize,
    unacknowledged_drift: bool,
    drift_revision: Option<i64>,
    storage_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    deferred_evidence_entries: Option<usize>,
}

impl Publisher for HttpHealth {
    fn started(&self, check: Check, deadline: Instant) {
        if let Ok(mut progress) = self.progress.lock() {
            progress.entry(check).or_default().in_flight_deadline = Some(deadline);
        }
    }

    fn completed(&self, completion: Completion) {
        if let Ok(mut progress) = self.progress.lock() {
            progress.insert(
                completion.check,
                HealthProgress {
                    completed: Some(completion),
                    in_flight_deadline: None,
                },
            );
        }
    }
}

impl HttpHealth {
    fn status(&self, now: Instant) -> (bool, HealthReport) {
        // Copy at most four progress records before reading the storage view.
        let progress = self.progress.lock().ok().map(|progress| progress.clone());
        let mut checks = BTreeMap::new();
        for (check, interval) in &self.intervals {
            let storage = self.store.status(*check, now);
            let progress = progress.as_ref().and_then(|map| map.get(check));
            let report = progress.and_then(|progress| progress.completed);
            let counts = report.map_or(Counts::default(), |report| report.counts);
            let deadline = progress.and_then(|progress| progress.in_flight_deadline);
            let idle_since = report.map_or(self.started, |report| report.completed);
            let storage_available = storage.is_ok();
            let deferred_evidence_entries =
                storage.as_ref().ok().map(|status| status.deferred_entries);
            let coverage_errors = counts.coverage_errors + usize::from(!storage_available);
            let drift = match storage {
                Ok(status) => status.drift,
                Err(_) => self.store.last_known_pending(*check),
            };
            let unacknowledged_drift = drift.as_ref().is_some_and(|drift| drift.pending);
            let status = match report {
                _ if crate::poll_clock::is_stale(now, idle_since, *interval, deadline) => "stale",
                _ if unacknowledged_drift || counts.drift_findings > 0 => "drifted",
                None => "starting",
                Some(_) if coverage_errors > 0 => "coverage_lost",
                Some(_) => "clean",
            };
            checks.insert(
                check.name(),
                HealthCheck {
                    hsts: (counts.hsts.hosts > 0).then_some(counts.hsts),
                    status,
                    last_completed_unix: report.map(|report| report.at),
                    in_flight: deadline.is_some(),
                    coverage_errors,
                    drift_findings: counts.drift_findings,
                    unacknowledged_drift,
                    drift_revision: drift.and_then(|drift| drift.revision),
                    storage_available,
                    deferred_evidence_entries,
                },
            );
        }
        (
            checks.values().all(|check| check.status == "clean"),
            HealthReport { checks },
        )
    }
}

pub async fn serve(config: Config) -> Result<()> {
    let telemetry = Telemetry::from_env(&config)?;
    let ownership = lock_service(&config.database)?;
    let refresh_status = config.health.is_some() || telemetry.is_some();
    let store = Store::open(&config.database)?;
    let hosts: Vec<_> = config
        .domains
        .iter()
        .map(|domain| domain.name.as_str())
        .collect();
    store.admit_domains(&hosts, unix_time())?;
    let (store, worker) = Persistence::start(store, ownership, refresh_status)?;
    let client = crate::http::client()?;
    let (listener, health) = match config.health {
        Some(HealthAdapter::Http { listen }) => {
            let listener = TcpListener::bind(listen).await.map_err(|_| "health_bind")?;
            let intervals = Check::ALL
                .into_iter()
                .filter_map(|check| config.interval(check).map(|duration| (check, duration)))
                .collect();
            let health = HttpHealth {
                progress: Mutex::new(BTreeMap::new()),
                started: Instant::now(),
                intervals,
                store: store.clone(),
            };
            (Some(listener), Some(Arc::new(health)))
        }
        None => (None, None),
    };
    let publisher = health.as_deref().map(|adapter| adapter as &dyn Publisher);
    let serving = async {
        let (listener, health) = match (listener, health.clone()) {
            (Some(listener), Some(health)) => (listener, health),
            _ => pending().await,
        };
        listen(async || listener.accept().await, health).await
    };
    let exporting = async {
        match telemetry.as_ref() {
            Some(telemetry) => telemetry.run(&store).await,
            None => pending().await,
        }
    };
    let served = tokio::select! {
        never = serving => never,
        never = exporting => never,
        never = schedule(&client, &store, &config, publisher, telemetry.as_ref(), Check::Dns) => never,
        never = schedule(&client, &store, &config, publisher, telemetry.as_ref(), Check::Ct) => never,
        never = schedule(&client, &store, &config, publisher, telemetry.as_ref(), Check::Edge) => never,
        never = schedule(&client, &store, &config, publisher, telemetry.as_ref(), Check::Security) => never,
        result = tokio::signal::ctrl_c() => result.map_err(|_| "signal_handler_failed"),
    };
    served.and(worker.shutdown().await)
}

fn lock_service(database: &Path) -> Result<File> {
    let mut path = database.as_os_str().to_owned();
    path.push(".serve.lock");
    #[cfg(unix)]
    let opened =
        crate::state::create_private_file(Path::new(&path)).and_then(|created| match created {
            Some(file) => Ok(file),
            None => OpenOptions::new().write(true).open(&path),
        });
    #[cfg(not(unix))]
    let opened = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path);
    let file = opened.map_err(|_| "state_lock_open")?;
    file.try_lock().map_err(|_| "state_already_served")?;
    Ok(file)
}

async fn schedule(
    client: &Client,
    store: &Persistence,
    config: &Config,
    publisher: Option<&dyn Publisher>,
    telemetry: Option<&Telemetry>,
    check: Check,
) -> ! {
    let interval = match config.interval(check) {
        Some(interval) => interval,
        None => pending().await,
    };
    let mut previous = None;
    let mut order = Schedule::default();
    loop {
        let started = Instant::now();
        let deadline = started + CHECK_BUDGET;
        if let Some(telemetry) = telemetry {
            telemetry.started(check, deadline);
        }
        if let Some(publisher) = publisher {
            publisher.started(check, deadline);
        }
        let counts = if check == Check::Edge {
            match &config.edge_manifest {
                Some(path) => run_edge(client, store, path, deadline, &mut order).await,
                None => Counts {
                    coverage_errors: 1,
                    coverage_error: Some("edge_manifest_missing"),
                    events: PollEvents {
                        observation: 1,
                        ..PollEvents::default()
                    },
                    ..Counts::default()
                },
            }
        } else {
            run_domains(&config.domains, check, deadline, &mut order, |domain| {
                run_domain(client, store, domain, check, deadline)
            })
            .await
        };
        if previous.is_none_or(|last| counts.log_changed(last)) {
            counts.log(check);
        }
        previous = Some(counts);
        let completed = Instant::now();
        if let Some(telemetry) = telemetry {
            telemetry.record(Poll {
                check,
                completed,
                elapsed: completed.saturating_duration_since(started),
                covered: counts.coverage_errors == 0,
                baselines_pending: counts.pending_baselines(check),
                drift_findings: counts.drift_findings,
                events: counts.events,
            });
        }
        if let Some(publisher) = publisher {
            publisher.completed(Completion {
                check,
                completed,
                at: unix_time(),
                counts,
            });
        }
        sleep_until(completed + interval).await;
    }
}

async fn run_domains<'a, F: Future<Output = Counts>>(
    domains: &'a [Domain],
    check: Check,
    deadline: Instant,
    order: &mut Schedule,
    observe: impl FnMut(&'a Domain) -> F,
) -> Counts {
    let enabled = domains
        .iter()
        .filter(|domain| domain.enabled(check))
        .collect();
    let mut counts = Counts::default();
    for result in order
        .run(enabled, CHECK_CONCURRENCY, deadline, observe)
        .await
    {
        counts.merge(result);
    }
    counts
}

async fn load_snapshot<T: DeserializeOwned + Send + 'static>(
    store: &Persistence,
    check: Check,
    host: &str,
    deadline: Instant,
) -> Result<(Option<i64>, Option<T>)> {
    let host = host.to_owned();
    store
        .read(deadline, move |store| store.snapshot(check, &host))
        .await
        .map_err(|code| {
            if code == "state_worker_read_deadline" {
                "check_deadline"
            } else {
                code
            }
        })?
}

// A queued observation owns its bounded inputs and survives caller cancellation.
struct Observation<T> {
    target: Option<EdgeTarget>,
    check: Check,
    host: Option<String>,
    at: i64,
    previous: Option<i64>,
    snapshot: Option<T>,
    findings: Vec<Finding>,
    errors: Vec<&'static str>,
    // None means the snapshot read did not establish baseline presence.
    has_baseline: Option<bool>,
}

impl<T: Serialize + Send + 'static> Observation<T> {
    async fn persist(self, store: &Persistence) -> Counts {
        let tracks_baseline = self.check != Check::Edge;
        let baseline = self.has_baseline;
        let has_snapshot = self.snapshot.is_some();
        let drift_findings = self.findings.iter().filter(|finding| finding.drift).count();
        let coverage_errors = self.errors.len();
        match store
            .write(move |store| {
                let mut counts = account(
                    store,
                    Update {
                        target: self.target,
                        check: self.check,
                        host: self.host.as_deref(),
                        at: self.at,
                        previous: self.previous,
                        snapshot: self.snapshot.as_ref(),
                        findings: &self.findings,
                        errors: &self.errors,
                    },
                    self.has_baseline == Some(true),
                );
                if tracks_baseline && baseline.is_none() {
                    counts.baselines_pending = 0;
                    counts.baselines_unknown = 1;
                }
                counts
            })
            .await
        {
            Ok(counts) => counts,
            Err(code) => {
                // A lost receipt may hide a committed first snapshot.
                let unknown = tracks_baseline
                    && (baseline.is_none()
                        || baseline == Some(false)
                            && has_snapshot
                            && matches!(
                                code,
                                "state_worker_write_unknown" | "state_worker_stopped"
                            ));
                Counts {
                    hsts: Default::default(),
                    coverage_errors: coverage_errors + 1,
                    coverage_error: Some(code),
                    drift_findings,
                    baselines_pending: usize::from(
                        tracks_baseline && baseline == Some(false) && !unknown,
                    ),
                    baselines_unknown: usize::from(unknown),
                    events: PollEvents {
                        observation: coverage_errors as u64,
                        persist: 1,
                        ..PollEvents::default()
                    },
                }
            }
        }
    }
}

async fn run_domain(
    client: &Client,
    store: &Persistence,
    domain: &Domain,
    check: Check,
    deadline: Instant,
) -> Counts {
    let now = unix_time();
    let result = match check {
        Check::Dns => {
            match load_snapshot::<dns::Snapshot>(store, check, &domain.name, deadline).await {
                Ok((previous, snapshot)) => {
                    let domain_deadline = deadline.min(Instant::now() + dns::DOMAIN_BUDGET);
                    let reading =
                        dns::observe(client, domain, snapshot.as_ref(), now, domain_deadline).await;
                    return Observation {
                        target: None,
                        check,
                        host: Some(domain.name.clone()),
                        at: now,
                        previous,
                        snapshot: reading.snapshot,
                        findings: reading.findings,
                        errors: reading.errors,
                        has_baseline: Some(snapshot.is_some()),
                    }
                    .persist(store)
                    .await;
                }
                Err(code) => code,
            }
        }
        Check::Ct => {
            match load_snapshot::<ct::State>(store, check, &domain.name, deadline)
                .await
                .and_then(|(revision, state)| {
                    if let Some(value) = &state {
                        value.validate()?;
                    }
                    Ok((revision, state))
                }) {
                Ok((previous, snapshot)) => {
                    let has_baseline = snapshot.as_ref().is_some_and(ct::State::has_baseline);
                    let domain_deadline = deadline.min(Instant::now() + ct::DOMAIN_BUDGET);
                    let reading = ct::observe(client, domain, snapshot, now, domain_deadline).await;
                    return Observation {
                        target: None,
                        check,
                        host: Some(domain.name.clone()),
                        at: now,
                        previous,
                        snapshot: reading.next,
                        findings: reading.findings,
                        errors: reading.error.into_iter().collect(),
                        has_baseline: Some(has_baseline),
                    }
                    .persist(store)
                    .await;
                }
                Err(code) => code,
            }
        }
        Check::Security => {
            match load_snapshot::<dns::security::Snapshot>(store, check, &domain.name, deadline)
                .await
            {
                Ok((previous, snapshot)) => {
                    let domain_deadline = deadline.min(Instant::now() + dns::DOMAIN_BUDGET);
                    let reading =
                        dns::security::observe(client, domain, domain_deadline, snapshot.as_ref())
                            .await;
                    let mut counts = Observation {
                        target: None,
                        check,
                        host: Some(domain.name.clone()),
                        at: now,
                        previous,
                        snapshot: reading.snapshot,
                        findings: reading.findings,
                        errors: reading.errors,
                        has_baseline: Some(snapshot.is_some()),
                    }
                    .persist(store)
                    .await;
                    counts.hsts = reading.hsts;
                    return counts;
                }
                Err(code) => code,
            }
        }
        Check::Edge => "invalid_domain_check",
    };
    let mut counts = Observation::<()> {
        target: None,
        check,
        host: Some(domain.name.clone()),
        at: now,
        previous: None,
        snapshot: None,
        findings: Vec::new(),
        errors: vec![result],
        has_baseline: None,
    }
    .persist(store)
    .await;
    // Loading the prior snapshot failed before any network observation.
    counts.events.observation = u64::from(result == "check_deadline");
    counts.events.persist = counts
        .events
        .persist
        .saturating_add(u64::from(result != "check_deadline"));
    counts
}

async fn run_edge(
    client: &Client,
    store: &Persistence,
    path: &Path,
    deadline: Instant,
    order: &mut Schedule,
) -> Counts {
    let now = unix_time();
    let mut total = Counts::default();
    for (position, target) in edge::run_scheduled(client, path, deadline, order)
        .await
        .into_iter()
        .enumerate()
    {
        total.merge(
            Observation::<()> {
                target: EdgeTarget::new(target.kind, position),
                check: Check::Edge,
                host: target.host,
                at: now,
                previous: None,
                snapshot: None,
                findings: target.findings,
                errors: target.coverage_errors,
                has_baseline: None,
            }
            .persist(store)
            .await,
        );
    }
    total
}

fn account<T: Serialize>(store: &Store, update: Update<'_, T>, has_baseline: bool) -> Counts {
    let tracks_baseline = update.check != Check::Edge;
    let has_snapshot = update.snapshot.is_some();
    let mut counts = Counts {
        coverage_errors: update.errors.len(),
        coverage_error: update.errors.iter().copied().min(),
        events: PollEvents {
            observation: update.errors.len() as u64,
            ..PollEvents::default()
        },
        drift_findings: update
            .findings
            .iter()
            .filter(|Finding { drift, .. }| *drift)
            .count(),
        ..Counts::default()
    };
    let outcome = store.record_poll(update);
    counts.events.deferred_flush =
        u64::from(outcome.flush_error.is_some() || outcome.flush_blocked);
    counts.events.persist = u64::from(outcome.recorded.is_err() && !outcome.flush_blocked);
    if let Some(code) = outcome.flush_error {
        counts.coverage_errors += 1;
        counts.coverage_error = Some(code);
    }
    if let Err(code) = outcome.recorded {
        counts.coverage_errors += 1;
        counts.coverage_error = Some(code);
    }
    let baseline_ready = has_baseline || has_snapshot && outcome.recorded.is_ok();
    counts.baselines_pending = usize::from(tracks_baseline && !baseline_ready);
    counts
}

fn unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or_default()
}

async fn listen(
    mut accept: impl AsyncFnMut() -> io::Result<(TcpStream, SocketAddr)>,
    health: Arc<HttpHealth>,
) -> ! {
    let mut connections = JoinSet::new();
    let mut retry_at = None;
    loop {
        tokio::select! {
            result = async {
                if let Some(deadline) = retry_at {
                    sleep_until(deadline).await;
                }
                accept().await
            }, if connections.len() < HEALTH_CONCURRENCY => {
                match result {
                    Ok((stream, _)) => {
                        if retry_at.take().is_some() {
                            let _stderr = writeln!(io::stderr().lock(), "domainor health_accept=recovered");
                        }
                        let health = health.clone();
                        connections.spawn(async move {
                            let _response = tokio::time::timeout(HEALTH_DEADLINE, respond(stream, health)).await;
                        });
                    }
                    Err(_) => {
                        let next = Instant::now() + HEALTH_ACCEPT_RETRY;
                        if retry_at.replace(next).is_none() {
                            let _stderr = writeln!(io::stderr().lock(), "domainor health_accept=failed");
                        }
                    }
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn respond(mut socket: TcpStream, health: Arc<HttpHealth>) -> std::io::Result<()> {
    let mut request = [0; MAX_HEALTH_REQUEST];
    let mut length = 0;
    let mut end = false;
    while length < request.len() {
        let bytes = socket.read(&mut request[length..]).await?;
        if bytes == 0 {
            return Ok(());
        }
        // Recheck only the new bytes and the possible prefix of a split delimiter.
        let start = length.saturating_sub(3);
        length += bytes;
        if request[start..length]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            end = true;
            break;
        }
    }
    let target = request[..length].split(|byte| *byte == b'\n').next();
    let (status, body) = if !end {
        ("431 Request Header Fields Too Large", b"{}".to_vec())
    } else if matches!(
        target,
        Some(b"GET /healthz HTTP/1.0\r" | b"GET /healthz HTTP/1.1\r")
    ) {
        let (healthy, report) = health.status(Instant::now());
        let body = serde_json::to_vec(&report).map_err(std::io::Error::other)?;
        (
            if healthy {
                "200 OK"
            } else {
                "503 Service Unavailable"
            },
            body,
        )
    } else {
        ("404 Not Found", b"{}".to_vec())
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    socket.write_all(response.as_bytes()).await?;
    socket.write_all(&body).await?;
    socket.shutdown().await
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::*;
    use crate::test_http::{Fixture, Request};

    #[tokio::test]
    async fn edge_journal_keeps_original_position_for_a_single_page_failure_or_drift()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::start(&["page.test"], |request| {
            let (status, body) = match request.target.as_str() {
                "/private-failure?private-query" => ("503 Unavailable", ""),
                "/private-drift?private-query" => ("200 OK", "<script>unapproved</script>"),
                "/private-clean?private-query" => ("200 OK", "<!doctype html><title>ok</title>"),
                _ => return Err("fixture_unexpected_target"),
            };
            Ok(Request::response(
                status,
                "Content-Type: text/html; charset=utf-8\r\n",
                body.as_bytes(),
            ))
        })
        .await?;
        let directory = tempfile::tempdir()?;
        let manifest = directory.path().join("private-manifest.json");
        for (case, expected, coverage) in [
            ("failure", "http_status", true),
            ("drift", "inline_added", false),
        ] {
            // Clean predecessors still occupy their original manifest positions.
            let mut pages = vec![serde_json::json!({
                "url": "https://page.test/private-clean?private-query", "scripts": {}
            })];
            pages.push(serde_json::json!({
                "url": format!("https://page.test/private-{case}?private-query"), "scripts": {}
            }));
            std::fs::write(
                &manifest,
                serde_json::to_vec(&serde_json::json!({"pages": pages}))?,
            )?;
            let database = directory.path().join(format!("{case}.sqlite"));
            let ownership = File::create(directory.path().join(format!("{case}.lock")))?;
            let (store, worker) = Persistence::start(Store::open(&database)?, ownership, false)?;
            // Prime the scheduler to execute the second entry first. Journal
            // attribution must still use the original manifest position.
            let mut order = Schedule::default();
            tokio::time::pause();
            let deadline = Instant::now() + Duration::from_secs(1);
            let _reports = order
                .run(vec![0, 1], 1, deadline, |index| async move {
                    if index == 0 {
                        sleep_until(deadline).await;
                    }
                    index
                })
                .await;
            tokio::time::resume();
            let counts = run_edge(
                &fixture.client,
                &store,
                &manifest,
                Instant::now() + Duration::from_secs(2),
                &mut order,
            )
            .await;
            assert_eq!(counts.coverage_errors, usize::from(coverage));
            assert_eq!(counts.drift_findings, usize::from(!coverage));
            worker.shutdown().await?;

            let events = Store::findings(&database)?;
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].target, EdgeTarget::new("page", 1));
            assert_eq!(events[0].finding.code, expected);
            assert_eq!(events[0].coverage_error, coverage);
            assert_eq!(events[0].finding.drift, !coverage);
            assert_eq!(events[0].host.as_deref(), Some("page.test"));
            let encoded = serde_json::to_string(&events)?;
            assert!(!encoded.contains("private-"));
            assert!(!encoded.contains("https://"));
        }
        assert_eq!(
            fixture
                .requests
                .lock()
                .map_err(|_| "fixture_lock")?
                .iter()
                .map(|request| request.target.as_str())
                .collect::<Vec<_>>(),
            [
                "/private-failure?private-query",
                "/private-clean?private-query",
                "/private-drift?private-query",
                "/private-clean?private-query"
            ]
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_domains_get_full_attempts_across_rounds() -> Result<()> {
        use std::cell::{Cell, RefCell};

        for disabled in [vec![], vec![0, 7]] {
            let domains: Vec<Domain> = (0..32)
                .map(|index| {
                    serde_json::from_value(serde_json::json!({
                        "name": format!("d{index}.test"),
                        "dns": !disabled.contains(&index),
                        "ct": !disabled.contains(&index),
                    }))
                    .map_err(|_| "fixture_domain")
                })
                .collect::<Result<_>>()?;
            for check in [Check::Dns, Check::Ct, Check::Security] {
                let mut order = Schedule::default();
                let completed = RefCell::new(BTreeMap::<String, usize>::new());
                let starts = RefCell::new(Vec::new());
                let active = Cell::new(0);
                let peak = Cell::new(0);
                for round in 0..3 {
                    let started = Instant::now();
                    let deadline = started + CHECK_BUDGET;
                    let counts = run_domains(&domains, check, deadline, &mut order, |domain| {
                        let (completed, starts, active, peak) =
                            (&completed, &starts, &active, &peak);
                        async move {
                            starts.borrow_mut().push((
                                round,
                                domain.name.clone(),
                                deadline.saturating_duration_since(Instant::now()),
                            ));
                            active.set(active.get() + 1);
                            peak.set(peak.get().max(active.get()));
                            let covered = Instant::now() < deadline
                                && tokio::time::timeout_at(
                                    deadline,
                                    tokio::time::sleep(Duration::from_secs(25)),
                                )
                                .await
                                .is_ok();
                            active.set(active.get() - 1);
                            if covered {
                                *completed
                                    .borrow_mut()
                                    .entry(domain.name.clone())
                                    .or_default() += 1;
                            }
                            Counts {
                                coverage_errors: usize::from(!covered),
                                coverage_error: (!covered).then_some("check_deadline"),
                                ..Counts::default()
                            }
                        }
                    })
                    .await;
                    let enabled = domains
                        .iter()
                        .filter(|domain| domain.enabled(check))
                        .count();
                    assert_eq!(counts.coverage_errors, enabled - 27);
                    assert_eq!(counts.coverage_error, Some("check_deadline"));
                    assert_eq!(Instant::now() - started, CHECK_BUDGET);
                    if round == 1 {
                        for domain in domains.iter().filter(|domain| domain.enabled(check)) {
                            assert!(
                                completed.borrow().contains_key(&domain.name),
                                "{}",
                                domain.name
                            );
                        }
                    }
                }
                assert_eq!(peak.get(), CHECK_CONCURRENCY);
                assert_eq!(active.get(), 0);
                for domain in domains.iter().filter(|domain| !domain.enabled(check)) {
                    assert!(
                        !starts
                            .borrow()
                            .iter()
                            .any(|(_, name, _)| name == &domain.name)
                    );
                }
                if disabled.is_empty() || check == Check::Security {
                    let starts = starts.borrow();
                    assert_eq!(starts[27].2, Duration::from_secs(15));
                    assert_eq!(starts[30].2, Duration::ZERO);
                    assert_eq!(starts[32].1, "d30.test");
                    assert_eq!(starts[33].1, "d31.test");
                    assert_eq!(starts[34].1, "d27.test");
                }
            }
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn skipped_snapshot_reads_are_unknown_without_storage_failures() -> Result<()> {
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let path = directory.path().join("state.sqlite");
        let store = Arc::new(Store::open(&path)?);
        account(
            &store,
            Update {
                target: None,
                check: Check::Dns,
                host: Some("seeded.test"),
                at: 1,
                previous: None,
                snapshot: Some(&7),
                findings: &[],
                errors: &[],
            },
            false,
        );
        let persistence = Persistence::direct(store.clone());
        let client = crate::http::client()?;
        let mut total = Counts::default();
        for host in ["seeded.test", "missing.test"] {
            let domain = serde_json::from_value(serde_json::json!({"name": host}))
                .map_err(|_| "fixture_domain")?;
            let counts =
                run_domain(&client, &persistence, &domain, Check::Dns, Instant::now()).await;
            assert_eq!(counts.coverage_errors, 1);
            assert_eq!(counts.coverage_error, Some("check_deadline"));
            assert_eq!(counts.events.observation, 1);
            assert_eq!(counts.events.persist, 0);
            assert_eq!(counts.baselines_pending, 0);
            assert_eq!(counts.baselines_unknown, 1);
            assert_eq!(counts.pending_baselines(Check::Dns), None);
            assert_eq!(counts.baseline_status(Check::Dns), "unknown");
            total.merge(counts);
        }
        assert_eq!(total.baselines_unknown, 2);
        assert_eq!(total.pending_baselines(Check::Dns), None);
        assert_eq!(
            store.snapshot::<u8>(Check::Dns, "seeded.test")?,
            (Some(1), Some(7))
        );
        assert_eq!(
            store.snapshot::<u8>(Check::Dns, "missing.test")?,
            (None, None)
        );

        // The stored integer cannot decode as a DNS snapshot: an actual storage
        // read error still contributes a persistence failure and unknown baseline.
        let domain = serde_json::from_value(serde_json::json!({"name": "seeded.test"}))
            .map_err(|_| "fixture_domain")?;
        let counts = run_domain(
            &client,
            &persistence,
            &domain,
            Check::Dns,
            Instant::now() + CHECK_BUDGET,
        )
        .await;
        assert_eq!(counts.coverage_error, Some("state_snapshot_invalid"));
        assert_eq!(counts.events.persist, 1);
        assert_eq!(counts.events.observation, 0);
        assert_eq!(counts.baselines_unknown, 1);
        assert!(counts.log_changed(total));
        Connection::open(&path)
            .map_err(|_| "fixture_connection")?
            .execute_batch("DROP TABLE snapshots;")
            .map_err(|_| "fixture_drop")?;
        assert_eq!(
            load_snapshot::<u8>(
                &persistence,
                Check::Dns,
                "seeded.test",
                Instant::now() + CHECK_BUDGET
            )
            .await
            .err(),
            Some("state_snapshot_read")
        );
        let counts = run_domain(
            &client,
            &persistence,
            &domain,
            Check::Dns,
            Instant::now() + CHECK_BUDGET,
        )
        .await;
        assert!(counts.coverage_errors > 0);
        assert!(counts.events.persist > 0);
        assert_eq!(counts.events.observation, 0);
        assert_eq!(counts.pending_baselines(Check::Dns), None);

        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unconfirmed_writes_do_not_claim_a_missing_or_ready_baseline() -> Result<()> {
        for (baseline, snapshot, pending, unknown) in [
            (false, Some(7u8), 0, 1),
            (false, None, 1, 0),
            (true, Some(7), 0, 0),
        ] {
            let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
            let path = directory.path().join("state.sqlite");
            let store = Store::open(&path)?;
            if baseline {
                account(
                    &store,
                    Update {
                        target: None,
                        check: Check::Dns,
                        host: Some("example.test"),
                        at: 1,
                        previous: None,
                        snapshot: Some(&1u8),
                        findings: &[],
                        errors: &[],
                    },
                    false,
                );
            }
            let (store, worker) = Persistence::start(store, lock_service(&path)?, false)?;
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            let blocking = store.clone();
            let blocked = tokio::spawn(async move {
                blocking
                    .write(move |_| {
                        let _sent = started_tx.send(());
                        release_rx.blocking_recv()
                    })
                    .await
            });
            tokio::time::timeout(Duration::from_secs(2), started_rx)
                .await
                .map_err(|_| "fixture_start_timeout")?
                .map_err(|_| "fixture_start")?;
            tokio::time::pause();
            let writing = store.clone();
            let receipt = tokio::spawn(async move {
                Observation {
                    target: None,
                    check: Check::Dns,
                    host: Some("example.test".to_owned()),
                    at: 2,
                    previous: baseline.then_some(1),
                    snapshot,
                    findings: vec![],
                    errors: vec![],
                    has_baseline: Some(baseline),
                }
                .persist(&writing)
                .await
            });
            // Queue the observation behind the blocked worker, then lose only
            // its receipt. No wall-clock delay or SQLite lock timing is involved.
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(31)).await;
            let counts = receipt.await.map_err(|_| "fixture_receipt")?;
            tokio::time::resume();
            release_tx.send(()).map_err(|_| "fixture_release")?;
            assert!(matches!(
                blocked.await.map_err(|_| "fixture_blocked")?,
                Err("state_worker_write_unknown")
            ));
            assert_eq!(counts.coverage_error, Some("state_worker_write_unknown"));
            assert_eq!(counts.coverage_errors, 1);
            assert_eq!(counts.events.persist, 1);
            assert_eq!(counts.baselines_pending, pending);
            assert_eq!(counts.baselines_unknown, unknown);
            assert_eq!(
                counts.pending_baselines(Check::Dns),
                (unknown == 0).then_some(pending)
            );
            let saved = load_snapshot::<u8>(
                &store,
                Check::Dns,
                "example.test",
                Instant::now() + Duration::from_secs(2),
            )
            .await?;
            assert_eq!(saved.1, snapshot);
            worker.shutdown().await?;
        }
        Ok(())
    }

    fn dns_health(store: Arc<Store>) -> HttpHealth {
        HttpHealth {
            progress: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
            intervals: BTreeMap::from([(Check::Dns, Duration::from_secs(5))]),
            store: Persistence::direct(store),
        }
    }

    #[tokio::test]
    async fn security_poll_aggregates_hsts_and_journals_per_host_findings() -> Result<()> {
        use crate::net::DOH_PROVIDERS;
        use crate::test_http::{Fixture, Request};

        let mut hosts = DOH_PROVIDERS.map(|p| p.host).to_vec();
        hosts.extend(["good.test", "api.good.test", "other.test"]);
        let fixture = Fixture::start(&hosts, |request| {
            let header = match request.host.as_str() {
                "good.test" => "Strict-Transport-Security: max-age=31536000\r\n",
                "api.good.test" => "Strict-Transport-Security: max-age=300\r\n",
                "other.test" => "",
                _ => return dns::security::tests::reply(request),
            };
            Ok(Request::response("404 Not Found", header, b""))
        })
        .await?;
        let mut domains = [
            Domain::for_review("good.test".into())?,
            Domain::for_review("other.test".into())?,
        ];
        domains[0].subdomains.push("api.good.test".into());
        for domain in &mut domains {
            domain.security.hsts = true;
        }

        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let store = Arc::new(Store::open(&directory.path().join("state.sqlite"))?);
        let mut health = dns_health(store.clone());
        let check = Check::Security;
        health.intervals.insert(check, Duration::from_secs(30));
        let deadline = Instant::now() + Duration::from_secs(10);
        let counts = run_domains(
            &domains,
            check,
            deadline,
            &mut Schedule::default(),
            |domain| run_domain(&fixture.client, &health.store, domain, check, deadline),
        )
        .await;
        health.completed(Completion {
            check,
            counts,
            completed: Instant::now(),
            at: unix_time(),
        });
        let (_, report) = health.status(Instant::now());
        let json = serde_json::to_value(report).map_err(|_| "fixture_health")?;
        assert!(json["checks"]["dns"].get("hsts").is_none());
        assert_eq!(json["checks"]["security"]["status"], "drifted");
        assert_eq!(
            json["checks"]["security"]["hsts"],
            serde_json::json!({
                "hosts": 3, "failures": 1, "warnings": 1, "min_age_seconds": 300,
            })
        );
        let events = store.events()?;
        let warning = events
            .iter()
            .find(|e| e.finding.code == "hsts_short_max_age")
            .ok_or("missing_warning")?;
        assert_eq!(
            warning.finding.record_name.as_deref(),
            Some("api.good.test")
        );
        assert!(!warning.finding.drift && !warning.coverage_error);
        assert!(
            events
                .iter()
                .any(|e| e.finding.code == "hsts_missing" && e.finding.drift)
        );
        Ok(())
    }

    #[test]
    fn health_starts_even_when_the_initial_drift_read_fails()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let health = dns_health(Arc::new(store));
        let blocker = Connection::open(&path)?;
        blocker.execute_batch("BEGIN EXCLUSIVE")?;

        let (ready, report) = health.status(Instant::now());
        assert!(!ready);
        let dns = &report.checks["dns"];
        assert_eq!(dns.status, "starting");
        assert_eq!(dns.last_completed_unix, None);
        assert_eq!(dns.coverage_errors, 1);
        assert!(!dns.unacknowledged_drift);
        Ok(())
    }

    #[test]
    fn oversized_snapshot_preserves_the_baseline_and_latches_drift()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let host = "example.test";
        let update = |previous, snapshot, findings| Update {
            target: None,
            check: Check::Dns,
            host: Some(host),
            at: 10,
            previous,
            snapshot,
            findings,
            errors: &[],
        };
        let baseline = "approved".to_owned();
        assert_eq!(
            account(&store, update(None, Some(&baseline), &[]), false).baselines_pending,
            0
        );
        let finding = Finding::new("dns_record_sets_changed", 1, true);
        let oversized = "x".repeat(512 * 1024 - 1);
        let counts = account(
            &store,
            update(Some(1), Some(&oversized), std::slice::from_ref(&finding)),
            true,
        );
        assert_eq!(counts.coverage_error, Some("state_snapshot_limit"));
        assert_eq!(counts.coverage_errors, 1);
        assert_eq!(counts.drift_findings, 1);
        assert_eq!(counts.baselines_pending, 0);
        assert_eq!(
            store.snapshot::<String>(Check::Dns, host)?,
            (Some(1), Some(baseline.clone()))
        );
        let journal = Store::findings(&path)?;
        assert_eq!(journal.len(), 1);
        assert!(journal[0].coverage_error);
        assert_eq!(journal[0].finding.code, "state_snapshot_limit");
        assert_eq!(journal[0].drift_revision, Some(1));
        let pending = serde_json::to_value(Store::pending(&path)?)?;
        assert_eq!(pending[0]["revisions"].as_array().map(Vec::len), Some(1));
        assert_eq!(pending[0]["revisions"][0]["host"], host);
        assert_eq!(
            pending[0]["revisions"][0]["findings"],
            serde_json::to_value([finding.clone()])?
        );
        assert!(store.drift(Check::Dns)?.is_some_and(|drift| drift.pending));

        let different_oversized = "y".repeat(512 * 1024 - 1);
        for (snapshot, revision) in [
            (&oversized, 1),
            (&different_oversized, 2),
            (&different_oversized, 2),
        ] {
            let counts = account(
                &store,
                update(Some(1), Some(snapshot), std::slice::from_ref(&finding)),
                true,
            );
            assert_eq!(counts.coverage_error, Some("state_snapshot_limit"));
            assert_eq!(
                store.drift(Check::Dns)?.and_then(|drift| drift.revision),
                Some(revision)
            );
        }
        assert_eq!(
            store.acknowledge(Check::Dns, 1),
            Err("state_drift_revision_changed")
        );
        let journal = Store::findings(&path)?;
        assert_eq!(
            journal
                .iter()
                .map(|event| event.drift_revision)
                .collect::<Vec<_>>(),
            [Some(2), Some(2), Some(1), Some(1)]
        );

        let clean = account(&store, update(Some(1), Some(&baseline), &[]), true);
        assert_eq!(clean.coverage_errors, 0);
        assert!(store.drift(Check::Dns)?.is_some_and(|drift| drift.pending));
        Ok(())
    }

    #[test]
    fn a_deferred_repeat_reuses_the_committed_revision()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let finding = [Finding::new("dnssec_validation_failed", 1, true)];
        let update = |at, previous, snapshot, findings| Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at,
            previous,
            snapshot,
            findings,
            errors: &[],
        };
        assert_eq!(
            account(&store, update(1, None, Some(&"observed"), &finding), false).coverage_errors,
            0
        );
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN EXCLUSIVE")?;
        assert_eq!(
            account(
                &store,
                update(2, Some(1), Some(&"observed"), &finding),
                true
            )
            .coverage_error,
            Some("state_transaction")
        );
        lock.execute_batch("ROLLBACK")?;
        assert_eq!(
            account(&store, update(3, Some(1), None, &[]), true).coverage_errors,
            0
        );

        assert_eq!(
            store.drift(Check::Dns)?.and_then(|drift| drift.revision),
            Some(1)
        );
        let journal = Store::findings(&path)?;
        assert_eq!(journal.len(), 2);
        assert!(journal[0].coverage_error);
        assert_eq!(journal[0].finding.code, "state_transaction");
        assert_eq!(journal[0].drift_revision, Some(1));
        Ok(())
    }

    #[test]
    fn two_failed_polls_of_one_observation_keep_the_same_deferred_revision()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let finding = [Finding::new("dns_record_sets_changed", 1, true)];
        let update = |at| Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at,
            previous: None,
            snapshot: Some(&"changed"),
            findings: &finding,
            errors: &[],
        };
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN EXCLUSIVE")?;
        for at in 1..=2 {
            assert_eq!(
                account(&store, update(at), false).coverage_error,
                Some("state_transaction")
            );
        }
        lock.execute_batch("ROLLBACK")?;
        let counts = account(&store, update(3), false);
        assert_eq!(counts.coverage_errors, 0);
        assert_eq!(counts.baselines_pending, 0);
        assert_eq!(
            store.drift(Check::Dns)?.and_then(|drift| drift.revision),
            Some(1)
        );
        let pending = serde_json::to_value(Store::pending(&path)?)?;
        assert_eq!(pending[0]["revisions"][0]["at"], 1);
        assert_eq!(pending[0]["revisions"][0]["omitted_findings"], 0);
        let journal = Store::findings(&path)?;
        assert_eq!(journal.len(), 2);
        assert!(journal[1].coverage_error);
        assert!(journal.iter().all(|event| event.drift_revision == Some(1)));
        Ok(())
    }

    #[test]
    fn a_non_busy_deferred_flush_error_reaches_health_counts()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let store = Arc::new(store);
        let health = dns_health(store.clone());
        let lock = Connection::open(&path)?;
        lock.execute_batch(
            "CREATE TRIGGER block_pending BEFORE INSERT ON pending_revisions
             BEGIN SELECT RAISE(ABORT, 'fixture_write'); END;
             BEGIN IMMEDIATE;",
        )?;
        let finding = [Finding::new("dnssec_validation_failed", 1, true)];
        let update = |at, findings| Update::<()> {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at,
            previous: None,
            snapshot: None,
            findings,
            errors: &[],
        };
        let blocked = account(&store, update(1, &finding), true);
        assert_eq!(blocked.coverage_error, Some("state_transaction"));
        assert_eq!(blocked.events.persist, 1);
        assert_eq!(blocked.events.deferred_flush, 0);
        let retry = account(&store, update(2, &[]), true);
        assert_eq!(retry.coverage_error, Some("state_transaction"));
        assert_eq!(retry.coverage_errors, 1);
        assert_eq!(retry.events.persist, 0);
        assert_eq!(retry.events.deferred_flush, 1);
        lock.execute_batch("ROLLBACK")?;
        let counts = account(&store, update(3, &[]), true);
        assert_eq!(counts.coverage_error, Some("state_pending_write"));
        assert_eq!(counts.coverage_errors, 1);
        assert_eq!(counts.events.observation, 0);
        assert_eq!(counts.events.persist, 0);
        assert_eq!(counts.events.deferred_flush, 1);
        let now = Instant::now();
        health.completed(Completion {
            check: Check::Dns,
            completed: now,
            at: 2,
            counts,
        });
        let report = health.status(now).1;
        assert_eq!(report.checks["dns"].coverage_errors, 1);
        assert!(report.checks["dns"].unacknowledged_drift);
        assert_eq!(report.checks["dns"].drift_revision, None);
        Ok(())
    }

    #[test]
    fn acknowledging_a_committed_revision_preserves_pending_deferred_drift()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let store = Arc::new(store);
        let health = dns_health(store.clone());
        let now = Instant::now();
        let finding = [Finding::new("dnssec_validation_failed", 1, true)];
        let update = |host, at, findings| Update::<()> {
            target: None,
            check: Check::Dns,
            host: Some(host),
            at,
            previous: None,
            snapshot: None,
            findings,
            errors: &[],
        };
        assert_eq!(
            account(&store, update("a.example.test", 1, &finding), false).coverage_errors,
            0
        );
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN EXCLUSIVE")?;
        assert_eq!(
            account(&store, update("b.example.test", 2, &finding), false).coverage_error,
            Some("state_transaction")
        );
        lock.execute_batch("ROLLBACK")?;
        Store::open_for_acknowledgment(&path)?.acknowledge(Check::Dns, 1)?;
        let report = health.status(now).1;
        assert_eq!(report.checks["dns"].status, "drifted");
        assert_eq!(report.checks["dns"].last_completed_unix, None);
        health.completed(Completion {
            check: Check::Dns,
            completed: now,
            at: 2,
            counts: Counts::default(),
        });
        let (ready, report) = health.status(now);
        assert!(!ready);
        assert_eq!(report.checks["dns"].status, "drifted");
        assert!(report.checks["dns"].unacknowledged_drift);
        assert_eq!(report.checks["dns"].drift_revision, None);

        assert_eq!(
            account(&store, update("b.example.test", 3, &[]), false).coverage_errors,
            0
        );
        let report = health.status(now).1;
        assert_eq!(report.checks["dns"].status, "drifted");
        assert_eq!(report.checks["dns"].drift_revision, Some(2));
        let pending = serde_json::to_value(Store::pending(&path)?)?;
        assert_eq!(pending[0]["acknowledged_through"], 1);
        assert_eq!(pending[0]["revisions"][0]["host"], "b.example.test");
        assert_eq!(pending[0]["revisions"][0]["revision"], 2);
        Ok(())
    }

    #[test]
    fn oversized_sticky_event_latches_bounded_evidence()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for (size, omitted) in [(8 * 1024, 0), (32 * 1024, 1)] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("state.sqlite");
            let store = Store::open(&path)?;
            let mut finding = Finding::new("ct_caa_mismatch", 1, true);
            finding.certificate = Some("a".repeat(size));
            let counts = account(
                &store,
                Update {
                    target: None,
                    check: Check::Ct,
                    host: Some("example.test"),
                    at: 10,
                    previous: None,
                    snapshot: Some(&42),
                    findings: std::slice::from_ref(&finding),
                    errors: &[],
                },
                false,
            );
            assert_eq!(counts.coverage_error, Some("state_event_write"));
            assert_eq!(counts.baselines_pending, 1);
            assert!(store.drift(Check::Ct)?.is_some_and(|drift| drift.pending));
            let pending = serde_json::to_value(Store::pending(&path)?)?;
            assert_eq!(pending[1]["revisions"].as_array().map(Vec::len), Some(1));
            let revision = &pending[1]["revisions"][0];
            assert_eq!(revision["omitted_findings"], omitted);
            let retained = if omitted == 0 {
                vec![finding]
            } else {
                Vec::new()
            };
            assert_eq!(revision["findings"], serde_json::to_value(retained)?);
        }
        Ok(())
    }

    #[test]
    fn locked_database_latches_in_memory_and_clean_poll_persists_the_latest_evidence()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let store = Arc::new(store);
        let health = dns_health(store.clone());
        let now = Instant::now();
        health.completed(Completion {
            check: Check::Dns,
            completed: now,
            at: 10,
            counts: Counts::default(),
        });
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN EXCLUSIVE")?;
        assert_eq!(store.drift(Check::Dns).err(), Some("state_drift_read"));
        let (ready, report) = health.status(now);
        assert!(!ready);
        assert_eq!(report.checks["dns"].status, "coverage_lost");
        assert_eq!(report.checks["dns"].coverage_errors, 1);

        let host = "example.test";
        let update = |at, findings| Update::<()> {
            target: None,
            check: Check::Dns,
            host: Some(host),
            at,
            previous: None,
            snapshot: None,
            findings,
            errors: &[],
        };
        let first = [
            Finding::new("dns_record_sets_changed", 1, true),
            Finding::new("dnssec_validation_failed", 1, true),
        ];
        let latest = [Finding::new("rdap_approval_mismatch", 1, true)];
        for (at, findings) in [
            (11, first.as_slice()),
            (12, latest.as_slice()),
            (13, latest.as_slice()),
        ] {
            let counts = account(&store, update(at, findings), false);
            assert_eq!(counts.coverage_error, Some("state_transaction"));
            assert!(store.drift(Check::Dns)?.is_some_and(|drift| drift.pending));
            let (ready, report) = health.status(now);
            assert!(!ready);
            assert_eq!(report.checks["dns"].status, "drifted");
            assert_eq!(report.checks["dns"].drift_revision, None);
        }
        lock.execute_batch("ROLLBACK")?;
        assert!(Store::findings(&path)?.is_empty());
        assert_eq!(health.status(now).1.checks["dns"].status, "drifted");
        assert_eq!(account(&store, update(14, &[]), false).coverage_errors, 0);
        let journal = Store::findings(&path)?;
        assert_eq!(journal.len(), 1);
        assert!(journal[0].coverage_error);
        assert_eq!(journal[0].finding.code, "state_transaction");
        drop(health);
        drop(store);

        let reopened = Arc::new(Store::open(&path)?);
        let (ready, report) = dns_health(reopened).status(now);
        assert!(!ready);
        assert_eq!(report.checks["dns"].status, "drifted");
        assert_eq!(report.checks["dns"].drift_revision, Some(1));
        let pending = serde_json::to_value(Store::pending(&path)?)?;
        assert_eq!(pending[0]["revisions"].as_array().map(Vec::len), Some(1));
        let revision = &pending[0]["revisions"][0];
        assert_eq!(revision["host"], host);
        assert_eq!(revision["at"], 13);
        assert_eq!(revision["findings"], serde_json::to_value(latest)?);
        assert_eq!(revision["omitted_findings"], 3);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn service_lock_mode_is_private_for_new_files_only()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let database = directory.path().join("state.sqlite");
        let path = directory.path().join("state.sqlite.serve.lock");
        let lock = lock_service(&database)?;
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        assert_eq!(lock_service(&database).err(), Some("state_already_served"));
        drop(lock);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let _existing = lock_service(&database)?;
        assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o644);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn service_lock_requires_existing_symlink_target()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let directory = tempfile::tempdir()?;
        let database = directory.path().join("state.sqlite");
        let path = directory.path().join("state.sqlite.serve.lock");
        let target_database = directory.path().join("target.sqlite");
        let target = directory.path().join("target.sqlite.serve.lock");
        symlink(&target, &path)?;
        assert_eq!(lock_service(&database).err(), Some("state_lock_open"));
        assert!(!target.exists());

        let created = lock_service(&target_database)?;
        assert_eq!(target.metadata()?.permissions().mode() & 0o777, 0o600);
        drop(created);
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))?;
        let _existing = lock_service(&database)?;
        assert_eq!(target.metadata()?.permissions().mode() & 0o777, 0o644);
        assert_eq!(
            lock_service(&target_database).err(),
            Some("state_already_served")
        );
        Ok(())
    }

    #[tokio::test]
    async fn health_listener_waits_between_accept_errors_and_resumes_serving()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let health = Arc::new(HttpHealth {
            progress: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
            intervals: BTreeMap::new(),
            store: Persistence::direct(Arc::new(Store::open(Path::new(":memory:"))?)),
        });
        let mut failures = 3;
        let mut last_failure = None;
        let serving = listen(
            async || {
                if let Some(last) = last_failure.take() {
                    assert!(Instant::now() >= last + HEALTH_ACCEPT_RETRY);
                }
                if failures > 0 {
                    failures -= 1;
                    last_failure = Some(Instant::now());
                    return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
                }
                listener.accept().await
            },
            health,
        );
        let request = async {
            let mut client = TcpStream::connect(address).await?;
            client.write_all(b"GET /healthz HTTP/1.0\r\n\r\n").await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, io::Error>(response)
        };
        let response = tokio::select! {
            never = serving => never,
            result = tokio::time::timeout(Duration::from_secs(5), request) => result??,
        };
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        Ok(())
    }

    #[test]
    fn baseline_requires_a_committed_snapshot() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let update = |previous, snapshot, errors| Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at: 10,
            previous,
            snapshot,
            findings: &[],
            errors,
        };
        let missing = account(
            &store,
            update(None, None::<&u8>, &["dns_unavailable"]),
            false,
        );
        assert_eq!(missing.baselines_pending, 1);
        assert_eq!(missing.pending_baselines(Check::Dns), Some(1));
        assert_eq!(missing.baseline_status(Check::Dns), "pending");
        assert_eq!(missing.coverage_error, Some("dns_unavailable"));

        let saved = account(&store, update(None, Some(&1), &[]), false);
        assert_eq!(saved.baselines_pending, 0);
        assert_eq!(saved.pending_baselines(Check::Dns), Some(0));
        assert_eq!(saved.baseline_status(Check::Dns), "ready");
        assert_eq!(saved.coverage_errors, 0);
        assert_eq!(
            store.snapshot::<u8>(Check::Dns, "example.test")?,
            (Some(1), Some(1))
        );

        let restored = account(&store, update(Some(1), None, &["dns_unavailable"]), true);
        assert_eq!(restored.baselines_pending, 0);
        assert_eq!(restored.coverage_errors, 1);

        let rejected = account(&store, update(None, Some(&2), &[]), false);
        assert_eq!(rejected.baselines_pending, 1);
        assert_eq!(
            rejected.coverage_error,
            Some("state_snapshot_conflict_or_limit")
        );
        assert_eq!(
            store.snapshot::<u8>(Check::Dns, "example.test")?,
            (Some(1), Some(1))
        );
        Ok(())
    }

    #[test]
    fn logs_state_changes_without_repeating_counts() {
        let clean = Counts::default();
        for changed in [
            Counts {
                baselines_unknown: 1,
                ..clean
            },
            Counts {
                baselines_pending: 1,
                ..clean
            },
            Counts {
                coverage_errors: 1,
                ..clean
            },
            Counts {
                drift_findings: 1,
                ..clean
            },
        ] {
            assert!(changed.log_changed(clean));
            assert!(clean.log_changed(changed));
            assert!(!changed.log_changed(changed));
        }
        let degraded = Counts {
            baselines_pending: 2,
            coverage_errors: 1,
            drift_findings: 1,
            ..clean
        };
        assert!(
            !Counts {
                coverage_errors: 2,
                drift_findings: 3,
                ..degraded
            }
            .log_changed(degraded)
        );
        assert!(
            Counts {
                baselines_pending: 1,
                ..degraded
            }
            .log_changed(degraded)
        );
    }

    #[tokio::test]
    async fn ct_unknown_issuer_is_latched_once_and_later_pages_are_reported() -> Result<()> {
        assert_ct_assessment_backlog("ct_issuer_caa_unknown", true).await
    }

    #[tokio::test]
    async fn ct_persistent_caa_lookup_failure_is_latched_once_and_later_pages_are_reported()
    -> Result<()> {
        assert_ct_assessment_backlog("dns_servfail", true).await
    }

    #[tokio::test]
    async fn ct_persistent_caa_lookup_failure_does_not_prevent_a_first_baseline() -> Result<()> {
        assert_ct_assessment_backlog("dns_servfail", false).await
    }

    #[tokio::test]
    async fn ct_failed_first_scans_journal_flags_without_latching_until_the_baseline() -> Result<()>
    {
        use crate::ct::tests::{caa_response, ct_fixture, domain};
        use std::sync::atomic::{AtomicBool, Ordering};

        let (observed_at, mut rows) = ct_rows(&["*.example.test", "example.test", "example.test"])?;
        rows[1]["issuer"] = serde_json::json!({});
        let confirmed = Arc::new(AtomicBool::new(false));
        let upstream = confirmed.clone();
        let reference = rows.clone();
        let fixture = ct_fixture(
            observed_at,
            move || {
                if upstream.load(Ordering::Relaxed) {
                    reference.clone()
                } else {
                    reference[..2].to_vec()
                }
            },
            move |cursor| match cursor {
                None => Ok(rows.clone()),
                Some("c3") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let store = Arc::new(Store::open(&directory.path().join("state.sqlite"))?);
        let domain = domain();
        let persistence = Persistence::direct(store.clone());
        let poll = || {
            run_domain(
                &fixture.client,
                &persistence,
                &domain,
                Check::Ct,
                Instant::now() + Duration::from_secs(5),
            )
        };

        for attempts in 1..=2 {
            let counts = poll().await;
            assert_eq!(counts.coverage_error, Some("ct_sources_disagree"));
            assert_eq!(
                (
                    counts.coverage_errors,
                    counts.drift_findings,
                    counts.baselines_pending
                ),
                (1, 0, 1)
            );
            assert!(store.drift(Check::Ct)?.is_none());
            assert!(
                store
                    .snapshot::<ct::State>(Check::Ct, &domain.name)?
                    .1
                    .is_none()
            );
            let events = store.events()?;
            for (code, index) in [
                ("ct_unexpected_wildcard", 1),
                ("ct_caa_mismatch", 1),
                ("ct_assessment_incomplete", 2),
            ] {
                let fingerprint = format!("{index:064x}");
                let flagged: Vec<_> = events
                    .iter()
                    .filter(|event| {
                        event.finding.code == code
                            && event.finding.certificate.as_deref() == Some(&fingerprint)
                    })
                    .collect();
                assert_eq!(flagged.len(), attempts);
                assert!(
                    flagged
                        .iter()
                        .all(|event| !event.finding.drift && event.drift_revision.is_none())
                );
            }
            assert_eq!(
                events
                    .iter()
                    .filter(
                        |event| event.coverage_error && event.finding.code == "ct_sources_disagree"
                    )
                    .count(),
                attempts
            );
        }

        confirmed.store(true, Ordering::Relaxed);
        let counts = poll().await;
        assert_eq!(
            (
                counts.coverage_errors,
                counts.drift_findings,
                counts.baselines_pending
            ),
            (0, 3, 0)
        );
        assert_ct_cursor(&store, "c3", 3)?;
        let latch = store.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert_eq!(latch.revision, Some(1));
        assert!(latch.pending);
        Ok(())
    }

    #[tokio::test]
    async fn ct_burst_preserves_1100_both_findings_and_acknowledgment_after_reopen() -> Result<()> {
        use crate::ct::tests::{caa_response, ct_fixture, domain};
        use std::sync::atomic::{AtomicBool, Ordering};

        let (observed_at, mut rows) = ct_rows(&["example.test"; 1_101])?;
        let invalid = format!("{}example.test", "a.".repeat(31));
        for row in &mut rows[1..] {
            row["dns_names"] = serde_json::json!(["example.test", invalid]);
        }
        let reference = rows.clone();
        let burst = Arc::new(AtomicBool::new(false));
        let inventory = burst.clone();
        let pages = burst.clone();
        let fixture = ct_fixture(
            observed_at,
            move || {
                if inventory.load(Ordering::Relaxed) {
                    reference.clone()
                } else {
                    reference[..1].to_vec()
                }
            },
            move |cursor| {
                let Some(cursor) = cursor else {
                    return Ok(rows[..1].to_vec());
                };
                if !pages.load(Ordering::Relaxed) {
                    return Ok(vec![]);
                }
                let index = cursor
                    .strip_prefix('c')
                    .and_then(|id| id.parse::<usize>().ok())
                    .ok_or("fixture_cursor_unexpected")?;
                Ok(rows[index..rows.len().min(index + 100)].to_vec())
            },
            caa_response,
        )
        .await?;
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let path = directory.path().join("state.sqlite");
        let store = Arc::new(Store::open(&path)?);
        let persistence = Persistence::direct(store.clone());
        let domain = domain();
        async fn poll(client: &Client, domain: &Domain, store: &Persistence) -> Counts {
            run_domain(
                client,
                store,
                domain,
                Check::Ct,
                Instant::now() + Duration::from_secs(30),
            )
            .await
        }
        assert_eq!(
            poll(&fixture.client, &domain, &persistence)
                .await
                .coverage_error,
            None
        );
        assert_ct_cursor(&store, "c1", 1)?;
        burst.store(true, Ordering::Relaxed);
        assert_eq!(
            poll(&fixture.client, &domain, &persistence)
                .await
                .coverage_error,
            None
        );
        drop(store);

        let store = Store::open(&path)?;
        assert_ct_cursor(&store, "c1101", 1101)?;
        let mut issuance = std::collections::BTreeSet::new();
        let mut incomplete = std::collections::BTreeSet::new();
        for event in store.events()? {
            let Some(fingerprint) = event.finding.certificate.clone() else {
                continue;
            };
            match event.finding.code.as_str() {
                "ct_new_certificate" => assert!(issuance.insert(fingerprint)),
                "ct_assessment_incomplete" => {
                    let finding =
                        serde_json::to_value(&event.finding).map_err(|_| "fixture_reason")?;
                    assert_eq!(finding["details"][0]["outcome"], "ct_invalid_san");
                    assert!(incomplete.insert(fingerprint));
                }
                _ => {}
            }
        }
        let expected = (2..=1_101).map(|id| format!("{id:064x}")).collect();
        assert_eq!(issuance, expected);
        assert_eq!(incomplete, expected);
        let pending =
            serde_json::to_value(Store::pending(&path)?).map_err(|_| "fixture_pending")?;
        let ct = pending
            .as_array()
            .and_then(|all| all.iter().find(|r| r["check"] == "ct"))
            .ok_or("fixture_pending_ct")?;
        let retained = ct["revisions"][0]["findings"]
            .as_array()
            .ok_or("fixture_findings")?;
        assert_eq!(
            ct["revisions"][0]["omitted_findings"],
            2_200 - retained.len()
        );
        let revision = store
            .drift(Check::Ct)?
            .and_then(|drift| drift.revision)
            .ok_or("fixture_drift")?;
        store.acknowledge(Check::Ct, revision)?;
        drop(store);

        let store = Store::open(&path)?;
        assert_eq!(
            poll(&fixture.client, &domain, &persistence)
                .await
                .coverage_error,
            None
        );
        let drift = store.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert_eq!(drift.revision, Some(revision));
        assert!(!drift.pending);
        Ok(())
    }

    async fn assert_ct_assessment_backlog(reason: &str, baseline: bool) -> Result<()> {
        use crate::ct::tests::{assert_unassessed, caa_response, ct_fixture, domain, has_finding};
        use std::sync::atomic::{AtomicBool, Ordering};

        let (observed_at, mut rows) = ct_rows(&[
            "example.test",
            "example.test",
            "fail.example.test",
            "*.example.test",
            "example.test",
        ])?;
        if reason == "ct_issuer_caa_unknown" {
            rows[2]["dns_names"] = serde_json::json!(["example.test"]);
            rows[2]["issuer"] = serde_json::json!({});
        }
        rows[3]["issuer"]["caa_domains"] = serde_json::json!(["other-ca.test"]);
        let backlog = Arc::new(AtomicBool::new(!baseline));
        let upstream = backlog.clone();
        let pages = backlog.clone();
        let reference = rows.clone();
        let fixture = ct_fixture(
            observed_at,
            move || {
                if upstream.load(Ordering::Relaxed) {
                    reference.clone()
                } else {
                    reference[..1].to_vec()
                }
            },
            move |cursor| match cursor {
                None => Ok(rows[..1].to_vec()),
                Some("c1") if pages.load(Ordering::Relaxed) => Ok(rows[1..4].to_vec()),
                Some("c4") => Ok(rows[4..].to_vec()),
                Some("c1" | "c5") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let path = directory.path().join("state.sqlite");
        let store = Arc::new(Store::open(&path)?);
        let domain = domain();
        let persistence = Persistence::direct(store.clone());
        let poll = || {
            run_domain(
                &fixture.client,
                &persistence,
                &domain,
                Check::Ct,
                Instant::now() + Duration::from_secs(5),
            )
        };
        if baseline {
            let counts = poll().await;
            assert_eq!(
                (
                    counts.coverage_errors,
                    counts.drift_findings,
                    counts.baselines_pending
                ),
                (0, 0, 0)
            );
            assert_ct_cursor(&store, "c1", 1)?;
            backlog.store(true, Ordering::Relaxed);
        }

        let counts = poll().await;
        assert_eq!(counts.coverage_error, None);
        assert_eq!(counts.baselines_pending, 0);
        assert_ct_cursor(&store, "c5", 5)?;
        let findings: Vec<_> = store
            .events()?
            .into_iter()
            .map(|event| event.finding)
            .collect();
        let issuance_code = if baseline {
            "ct_new_certificate"
        } else {
            "ct_recent_certificate"
        };
        for index in 2..=5 {
            assert!(has_finding(&findings, issuance_code, index, baseline));
        }
        assert_unassessed(&findings, 3, reason)?;
        assert!(has_finding(&findings, "ct_unexpected_wildcard", 4, true));
        assert!(has_finding(&findings, "ct_caa_mismatch", 4, true));
        let pending =
            serde_json::to_value(Store::pending(&path)?).map_err(|_| "fixture_pending")?;
        assert!(pending.to_string().contains("ct_assessment_incomplete"));
        let drift = store.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert!(drift.pending);
        assert_eq!(drift.revision, Some(1));

        let counts = poll().await;
        assert_eq!(
            (
                counts.coverage_errors,
                counts.drift_findings,
                counts.baselines_pending
            ),
            (0, 0, 0)
        );
        assert_eq!(store.events()?.len(), findings.len());
        assert_eq!(
            store.drift(Check::Ct)?.ok_or("fixture_drift")?.revision,
            Some(1)
        );
        assert_ct_cursor(&store, "c5", 5)?;
        Ok(())
    }

    #[tokio::test]
    async fn stale_independent_inventory_keeps_ct_unhealthy() -> Result<()> {
        use crate::ct::tests::{caa_response, ct_fixture, domain};

        let fixture = ct_fixture(
            "2000-01-01T00:00:00Z",
            Vec::new,
            |_| Ok(vec![]),
            caa_response,
        )
        .await?;
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let store = Arc::new(Store::open(&directory.path().join("state.sqlite"))?);
        let persistence = Persistence::direct(store.clone());
        let counts = run_domain(
            &fixture.client,
            &persistence,
            &domain(),
            Check::Ct,
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(counts.coverage_error, Some("ct_reference_stale"));
        assert_eq!(counts.coverage_errors, 1);
        assert_eq!(counts.drift_findings, 0);
        assert_eq!(counts.baselines_pending, 1);
        let health = Arc::new(HttpHealth {
            progress: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
            intervals: BTreeMap::from([(Check::Ct, Duration::from_secs(30))]),
            store: persistence,
        });
        health.completed(Completion {
            check: Check::Ct,
            completed: Instant::now(),
            at: unix_time(),
            counts,
        });
        let response = read_ct_health(health).await?;
        let (header, body) = response.split_once("\r\n\r\n").ok_or("fixture_http")?;
        assert!(header.starts_with("HTTP/1.1 503 "));
        let report: serde_json::Value =
            serde_json::from_str(body).map_err(|_| "fixture_health_json")?;
        assert_eq!(report["checks"]["ct"]["status"], "coverage_lost");
        assert_eq!(report["checks"]["ct"]["coverage_errors"], 1);
        assert!(report["checks"]["ct"]["drift_revision"].is_null());
        let events = store.events()?;
        assert_eq!(events.len(), 1);
        assert!(events[0].coverage_error);
        assert_eq!(events[0].finding.code, "ct_reference_stale");
        Ok(())
    }

    #[tokio::test]
    async fn ct_unconfirmed_row_saves_the_confirmed_prefix_and_keeps_health_incomplete()
    -> Result<()> {
        use crate::ct::tests::{after, caa_response, ct_fixture, domain};
        use std::sync::atomic::{AtomicU8, Ordering};

        let (observed_at, rows) = ct_rows(&["example.test"; 4])?;
        let phase = Arc::new(AtomicU8::new(0));
        let upstream = phase.clone();
        let pages = phase.clone();
        let reference = rows.clone();
        let fixture = ct_fixture(
            observed_at,
            move || match upstream.load(Ordering::Relaxed) {
                0 => reference[..1].to_vec(),
                1 => vec![
                    reference[0].clone(),
                    reference[1].clone(),
                    reference[3].clone(),
                ],
                _ => reference.clone(),
            },
            move |cursor| match cursor {
                None => Ok(rows[..1].to_vec()),
                Some("c1") if pages.load(Ordering::Relaxed) != 0 => Ok(rows[1..].to_vec()),
                Some("c2") => Ok(rows[2..].to_vec()),
                Some("c1" | "c4") => Ok(vec![]),
                _ => Err("fixture_cursor_unexpected"),
            },
            caa_response,
        )
        .await?;
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let store = Arc::new(Store::open(&directory.path().join("state.sqlite"))?);
        let health = Arc::new(HttpHealth {
            progress: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
            intervals: BTreeMap::from([(Check::Ct, Duration::from_secs(10))]),
            store: Persistence::direct(store.clone()),
        });
        let domain = domain();
        let persistence = Persistence::direct(store.clone());
        let poll = || {
            run_domain(
                &fixture.client,
                &persistence,
                &domain,
                Check::Ct,
                Instant::now() + Duration::from_secs(5),
            )
        };
        let now = Instant::now();
        let publish = |at, counts| {
            health.completed(Completion {
                check: Check::Ct,
                completed: now,
                at,
                counts,
            })
        };
        publish(10, poll().await);
        assert_eq!(health.status(now).1.checks["ct"].status, "clean");
        phase.store(1, Ordering::Relaxed);
        let counts = poll().await;
        assert_eq!(counts.coverage_error, Some("ct_sources_disagree"));
        assert_eq!((counts.coverage_errors, counts.drift_findings), (1, 1));
        publish(11, counts);
        let (clean, report) = health.status(now);
        assert!(!clean);
        assert_eq!(report.checks["ct"].status, "drifted");
        assert_eq!(report.checks["ct"].coverage_errors, 1);
        assert_eq!(report.checks["ct"].last_completed_unix, Some(11));
        assert_ct_cursor(&store, "c2", 2)?;
        assert!(
            store.events()?.iter().any(|event| {
                event.coverage_error && event.finding.code == "ct_sources_disagree"
            })
        );
        let drift = store.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert_eq!(drift.revision, Some(1));
        store.acknowledge(Check::Ct, 1)?;

        let counts = poll().await;
        assert_eq!(counts.coverage_error, Some("ct_sources_disagree"));
        assert_eq!(counts.drift_findings, 0);
        publish(12, counts);
        let health_response = read_ct_health(health.clone()).await?;
        let (header, body) = health_response
            .split_once("\r\n\r\n")
            .ok_or("fixture_http")?;
        assert!(header.starts_with("HTTP/1.1 503 "));
        let report: serde_json::Value =
            serde_json::from_str(body).map_err(|_| "fixture_health_json")?;
        assert_eq!(report["checks"]["ct"]["status"], "coverage_lost");
        assert_eq!(report["checks"]["ct"]["coverage_errors"], 1);
        assert_eq!(report["checks"]["ct"]["last_completed_unix"], 12);
        let drift = store.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert_eq!(drift.revision, Some(1));
        assert!(!drift.pending);
        let cursors: Vec<_> = {
            let requests = fixture.requests.lock().map_err(|_| "fixture_lock")?;
            requests
                .iter()
                .filter(|request| request.host == "api.certspotter.com")
                .map(after)
                .collect::<Result<_>>()?
        };
        assert_eq!(
            cursors,
            [
                None,
                Some("c1".to_owned()),
                Some("c1".to_owned()),
                Some("c2".to_owned())
            ]
        );
        phase.store(2, Ordering::Relaxed);
        let counts = poll().await;
        assert_eq!((counts.coverage_errors, counts.drift_findings), (0, 2));
        publish(13, counts);
        assert_eq!(
            health.status(now).1.checks["ct"].last_completed_unix,
            Some(13)
        );
        assert_ct_cursor(&store, "c4", 4)?;
        Ok(())
    }

    async fn read_ct_health(health: Arc<HttpHealth>) -> Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "fixture_health_bind")?;
        let address = listener
            .local_addr()
            .map_err(|_| "fixture_health_address")?;
        let serve = async {
            let (socket, _) = listener.accept().await?;
            respond(socket, health).await
        };
        let request = async {
            let mut socket = TcpStream::connect(address).await?;
            socket.write_all(b"GET /healthz HTTP/1.0\r\n\r\n").await?;
            let mut response = String::new();
            socket.read_to_string(&mut response).await?;
            Ok(response)
        };
        let (_, response) =
            tokio::time::timeout(HEALTH_DEADLINE, async { tokio::try_join!(serve, request) })
                .await
                .map_err(|_| "fixture_health_deadline")?
                .map_err(|_| "fixture_health_request")?;
        Ok(response)
    }

    fn ct_rows(names: &[&str]) -> Result<(String, Vec<serde_json::Value>)> {
        use time::{OffsetDateTime, format_description::well_known::Rfc3339};

        let now = unix_time();
        let timestamp = |seconds| {
            OffsetDateTime::from_unix_timestamp(seconds)
                .map_err(|_| "fixture_date")?
                .format(&Rfc3339)
                .map_err(|_| "fixture_date")
        };
        let observed = timestamp(now - 60)?;
        let expires = timestamp(now + 3600)?;
        let rows = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                let mut row = crate::ct::tests::issuance(index + 1, &[*name]);
                row["not_before"] = serde_json::json!(observed);
                row["not_after"] = serde_json::json!(expires);
                row
            })
            .collect();
        Ok((observed, rows))
    }

    fn assert_ct_cursor(store: &Store, cursor: &str, count: usize) -> Result<()> {
        let (_, state) = store.snapshot::<ct::State>(Check::Ct, "example.test")?;
        let state = state.ok_or("fixture_no_snapshot")?;
        state.validate()?;
        assert!(state.has_baseline());
        let encoded = serde_json::to_value(state).map_err(|_| "fixture_state")?;
        assert_eq!(encoded["cursor"], cursor);
        assert_eq!(
            encoded["unexpired"]
                .as_object()
                .map(|entries| entries.len()),
            Some(count)
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn health_keeps_running_while_sqlite_owns_an_accepted_write() -> Result<()> {
        const HOST: &str = "first.example";
        let directory = tempfile::tempdir().map_err(|_| "fixture_directory")?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let saved = store.record_poll(Update::<()> {
            target: None,
            check: Check::Dns,
            host: Some(HOST),
            at: 1,
            previous: None,
            snapshot: None,
            findings: &[Finding::new("dns_record_sets_changed", 1, true)],
            errors: &[],
        });
        saved.recorded?;
        let (persistence, worker) = Persistence::start(store, lock_service(&path)?, true)?;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let writing = persistence.clone();
        let receipt = tokio::spawn(async move {
            writing
                .write(move |store| {
                    let _signal = started_tx.send(());
                    release_rx.blocking_recv().map_err(|_| "fixture_release")?;
                    let findings: [Finding; 70] =
                        std::array::from_fn(|_| Finding::new("dns_record_sets_changed", 1, true));
                    store
                        .record_poll(Update::<()> {
                            target: None,
                            check: Check::Dns,
                            host: Some("second.example"),
                            at: 2,
                            previous: None,
                            snapshot: None,
                            findings: &findings,
                            errors: &[],
                        })
                        .recorded
                })
                .await?
        });
        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .map_err(|_| "fixture_start_timeout")?
            .map_err(|_| "fixture_started")?;

        let health = Arc::new(HttpHealth {
            progress: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
            intervals: BTreeMap::from([(Check::Dns, Duration::from_secs(10))]),
            store: persistence.clone(),
        });
        let now = Instant::now();
        health.completed(Completion {
            check: Check::Dns,
            completed: now,
            at: 1,
            counts: Counts::default(),
        });
        let (healthy, report) = health.status(now + Duration::from_secs(4));
        assert!(!healthy);
        assert!(!report.checks["dns"].storage_available);
        assert!(report.checks["dns"].unacknowledged_drift);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "fixture_bind")?;
        let address = listener.local_addr().map_err(|_| "fixture_address")?;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await?;
            respond(socket, health).await
        });
        let response = tokio::time::timeout(Duration::from_secs(1), async {
            let mut socket = TcpStream::connect(address).await?;
            socket.write_all(b"GET /healthz HTTP/1.1\r\n\r\n").await?;
            let mut response = Vec::new();
            socket.read_to_end(&mut response).await?;
            Ok::<_, io::Error>(response)
        })
        .await
        .map_err(|_| "fixture_health_timeout")?
        .map_err(|_| "fixture_health_io")?;
        assert!(response.starts_with(b"HTTP/1.1 503 Service Unavailable"));
        server
            .await
            .map_err(|_| "fixture_health_task")?
            .map_err(|_| "fixture_health_io")?;

        // Losing the async receipt must not cancel the accepted write.
        receipt.abort();
        release_tx.send(()).map_err(|_| "fixture_release")?;
        let revision = persistence
            .read(Instant::now() + Duration::from_secs(2), |store| {
                store.drift(Check::Dns)
            })
            .await??
            .and_then(|drift| drift.revision);
        assert_eq!(revision, Some(2));
        let status = persistence.status(Check::Dns, Instant::now())?;
        assert_eq!(status.pending_findings_omitted, 6);
        assert_eq!(status.journal_findings_omitted, 0);
        worker.shutdown().await?;
        Ok(())
    }

    #[test]
    fn health_starting_failure_drift_clean_stale() -> Result<()> {
        let store = Arc::new(Store::open(Path::new(":memory:"))?);
        let health = HttpHealth {
            progress: Mutex::new(BTreeMap::new()),
            started: Instant::now(),
            intervals: BTreeMap::from([(Check::Dns, Duration::from_secs(5))]),
            store: Persistence::direct(store),
        };
        let now = Instant::now();
        assert_eq!(health.status(now).1.checks["dns"].status, "starting");
        for (counts, expected) in [
            (
                Counts {
                    coverage_errors: 1,
                    ..Counts::default()
                },
                "coverage_lost",
            ),
            (
                Counts {
                    coverage_errors: 1,
                    drift_findings: 1,
                    ..Counts::default()
                },
                "drifted",
            ),
            (Counts::default(), "clean"),
        ] {
            health.completed(Completion {
                check: Check::Dns,
                completed: now,
                at: 10,
                counts,
            });
            let (ready, report) = health.status(now);
            assert_eq!(report.checks["dns"].status, expected);
            assert_eq!(ready, expected == "clean");
        }
        assert_eq!(
            health.status(now + Duration::from_secs(10)).1.checks["dns"].status,
            "stale"
        );
        health.completed(Completion {
            check: Check::Dns,
            completed: now,
            at: 10,
            counts: Counts {
                coverage_errors: 1,
                drift_findings: 1,
                ..Counts::default()
            },
        });
        let deadline = now + Duration::from_secs(30);
        health.started(Check::Dns, deadline);
        let report = health.status(now + Duration::from_secs(15)).1;
        assert_eq!(report.checks["dns"].status, "drifted");
        assert_eq!(report.checks["dns"].coverage_errors, 1);
        assert!(report.checks["dns"].in_flight);
        assert_eq!(health.status(deadline).1.checks["dns"].status, "stale");
        Ok(())
    }

    #[test]
    fn pending_latch_is_drifted_before_completion_and_stale_after_the_deadline() -> Result<()> {
        let store = Arc::new(Store::open(Path::new(":memory:"))?);
        let health = dns_health(store.clone());
        let now = Instant::now();
        account(
            &store,
            Update::<()> {
                target: None,
                check: Check::Dns,
                host: Some("example.test"),
                at: 10,
                previous: None,
                snapshot: None,
                findings: &[Finding::new("dnssec_validation_failed", 1, true)],
                errors: &[],
            },
            false,
        );
        let (ready, report) = health.status(now);
        assert!(!ready);
        assert_eq!(report.checks["dns"].status, "drifted");
        assert!(report.checks["dns"].unacknowledged_drift);
        assert_eq!(report.checks["dns"].last_completed_unix, None);

        health.completed(Completion {
            check: Check::Dns,
            completed: now,
            at: 10,
            counts: Counts::default(),
        });
        let (ready, report) = health.status(now + Duration::from_secs(10));
        assert!(!ready);
        assert_eq!(report.checks["dns"].status, "stale");
        assert!(report.checks["dns"].unacknowledged_drift);
        assert_eq!(report.checks["dns"].drift_revision, Some(1));
        Ok(())
    }
}
