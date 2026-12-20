use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(unix)]
use std::fs::{File, OpenOptions, Permissions};
#[cfg(unix)]
use std::io::{self, ErrorKind};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
#[cfg(test)]
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
    types::ValueRef,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::config::{Check, MAX_DOMAINS, dns_name};
use crate::input::Result;
use crate::report::Finding;

const MAX_PAYLOAD: usize = 512 * 1024;
const MAX_SNAPSHOTS: usize = 128;
// Preserve the service's two-second SQLite lock wait across the entire poll.
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);
// A 10 ms retry allows quick lock handoff with at most 200 sleeps per budget.
const BUSY_RETRY: Duration = Duration::from_millis(10);
const V1_HISTORY: i64 = 2_048;
// Leave room for both CT findings on a full 2,048-certificate inventory.
const HISTORY: i64 = 4_096;
const V1_EVENT_BYTES: i64 = 1024;
const MAX_EVENT_BYTES: usize = 8 * 1024;
const V1_DATABASE_PAGES: i64 = 16_384;
// The new table needs one root page. Small pages can also split sqlite_schema
// and require an auto-vacuum pointer-map page.
const MAX_DATABASE_PAGES: i64 = V1_DATABASE_PAGES + 3;
const PENDING_REVISIONS: i64 = 64;
const MAX_PENDING_FINDINGS: usize = 64;
const MAX_PENDING_BYTES: usize = 32 * 1024;
const LATCHED_CHECKS: [Check; 3] = [Check::Dns, Check::Ct, Check::Security];

pub struct Store {
    connection: Mutex<Connection>,
    deferred: Mutex<BTreeMap<Check, VecDeque<DeferredLatch>>>,
    // At most one entry per check. Updated at commit, not at delivery of the
    // poll receipt, so abandoned async waiters cannot lose omission counts.
    omission_totals: Mutex<BTreeMap<Check, Omissions>>,
    busy_timeout: Duration,
    #[cfg(test)]
    busy_attempts: Arc<AtomicUsize>,
    #[cfg(test)]
    on_busy: Option<BusyProbe>,
    #[cfg(test)]
    simulated_busy_time: Option<Arc<SimulatedBusyTime>>,
}

#[cfg(test)]
type BusyProbe = Arc<dyn Fn(Instant) + Send + Sync>;

#[cfg(test)]
struct SimulatedBusyTime {
    start: Instant,
    elapsed_ns: AtomicU64,
    waits: AtomicUsize,
    during_wait: Option<Box<dyn Fn() + Send + Sync>>,
}

#[cfg(test)]
impl SimulatedBusyTime {
    fn new(during_wait: Option<Box<dyn Fn() + Send + Sync>>) -> Self {
        Self {
            start: Instant::now() - BUSY_TIMEOUT,
            elapsed_ns: AtomicU64::default(),
            waits: AtomicUsize::default(),
            during_wait,
        }
    }

    fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.elapsed_ns.load(Ordering::Relaxed))
    }

    fn advance(&self, wait: Duration) {
        self.elapsed_ns
            .fetch_add(wait.as_nanos() as u64, Ordering::Relaxed);
    }

    fn sleep(&self, wait: Duration) {
        self.waits.fetch_add(1, Ordering::Relaxed);
        if let Some(during_wait) = &self.during_wait {
            during_wait();
        }
        self.advance(wait);
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EdgeTarget {
    kind: EdgeTargetKind,
    // Zero-based position in manifest order: pages, then Cloudflare entries.
    #[serde(deserialize_with = "edge_position")]
    position: u8,
}

fn edge_position<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<u8, D::Error> {
    let position = u8::deserialize(deserializer)?;
    if usize::from(position) >= crate::edge::MAX_TARGETS {
        return Err(serde::de::Error::custom("state_edge_target_position"));
    }
    Ok(position)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum EdgeTargetKind {
    Page,
    WorkersRoutes,
    TunnelConfig,
}

impl EdgeTarget {
    pub fn new(kind: &str, position: usize) -> Option<Self> {
        if position >= crate::edge::MAX_TARGETS {
            return None;
        }
        let kind = match kind {
            "page" => EdgeTargetKind::Page,
            "workers_routes" => EdgeTargetKind::WorkersRoutes,
            "tunnel_config" => EdgeTargetKind::TunnelConfig,
            // Manifest failures have no individual target position.
            _ => return None,
        };
        Some(Self {
            kind,
            // A validated manifest contains at most 32 targets.
            position: u8::try_from(position).ok()?,
        })
    }
}

#[derive(Deserialize, Serialize)]
pub struct Event {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<EdgeTarget>,
    pub check: String,
    pub host: Option<String>,
    pub at: i64,
    pub finding: Finding,
    pub coverage_error: bool,
    pub drift_revision: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Drift {
    pub revision: Option<i64>,
    pub pending: bool,
}

#[derive(Clone, Copy)]
pub struct StorageStatus {
    pub drift: Option<Drift>,
    pub deferred_entries: usize,
    pub journal_findings_omitted: usize,
    pub pending_findings_omitted: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PollOutcome {
    pub flush_error: Option<&'static str>,
    // A busy flush can stop the current observation before its write begins.
    pub flush_blocked: bool,
    pub recorded: Result<()>,
    pub journal_findings_omitted: usize,
    pub pending_findings_omitted: usize,
}

impl PollOutcome {
    fn from_write(recorded: Result<()>) -> Self {
        Self {
            flush_error: None,
            flush_blocked: false,
            recorded,
            journal_findings_omitted: 0,
            pending_findings_omitted: 0,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Omissions {
    journal: usize,
    pending: usize,
}

impl Omissions {
    fn merge(&mut self, other: Self) {
        self.journal = self.journal.saturating_add(other.journal);
        self.pending = self.pending.saturating_add(other.pending);
    }
}

struct PollWrite {
    flush_error: Option<&'static str>,
    flush_blocked: bool,
    observation: ObservationWrite,
    omissions: Omissions,
}

enum ObservationWrite {
    Saved,
    Latched(&'static str),
    Deferred(&'static str),
}

enum DeferredFlush {
    Completed(Option<&'static str>, Omissions),
    Blocked(&'static str, Omissions),
}

#[derive(Serialize)]
pub struct PendingReview {
    check: Check,
    acknowledged_through: i64,
    latest_revision: i64,
    pending_range: Option<RevisionRange>,
    gaps: Vec<EvidenceGap>,
    revisions: Vec<PendingRevision>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
struct RevisionRange {
    first: i64,
    last: i64,
}

#[derive(Serialize)]
struct EvidenceGap {
    range: RevisionRange,
    reason: GapReason,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum GapReason {
    Legacy,
    RetentionLimit,
}

#[derive(Serialize)]
struct PendingRevision {
    revision: i64,
    #[serde(flatten)]
    evidence: RevisionEvidence,
}

#[derive(Deserialize, Serialize)]
struct RevisionEvidence {
    host: String,
    at: i64,
    findings: Vec<Finding>,
    omitted_findings: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    basis: Option<ObservationBasis>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
struct ObservationBasis {
    snapshot_sha256: [u8; 32],
}

struct DeferredLatch {
    evidence: RevisionEvidence,
    prior_findings: usize,
    code: &'static str,
}

struct BoundedEvidence {
    evidence: RevisionEvidence,
    finding_count: usize,
    remaining_bytes: usize,
    prior_findings: usize,
}

impl BoundedEvidence {
    fn carry_findings(&mut self, prior_findings: usize) {
        if prior_findings == self.prior_findings {
            return;
        }
        // Reserve decimal digits for the worst case, when every finding is omitted.
        let digits = |prior| self.finding_count.saturating_add(prior).max(1).ilog10();
        let extra_bytes =
            digits(prior_findings).saturating_sub(digits(self.prior_findings)) as usize;
        while self.remaining_bytes < extra_bytes {
            let Some(finding) = self.evidence.findings.pop() else {
                break;
            };
            let bytes = serde_json::to_vec(&finding).map_or(0, |encoded| encoded.len());
            self.remaining_bytes += bytes + usize::from(!self.evidence.findings.is_empty());
        }
        self.remaining_bytes = self.remaining_bytes.saturating_sub(extra_bytes);
        self.evidence.omitted_findings =
            prior_findings.saturating_add(self.finding_count - self.evidence.findings.len());
        self.prior_findings = prior_findings;
    }
}

impl RevisionEvidence {
    fn same_observation(&self, other: &Self) -> bool {
        self.host == other.host
            && self.basis.is_some()
            && self.basis == other.basis
            && self.findings == other.findings
            && self.omitted_findings == other.omitted_findings
    }
}

struct WriteFailure {
    code: &'static str,
    busy: bool,
}

type WriteResult<T> = std::result::Result<T, WriteFailure>;

impl WriteFailure {
    fn sqlite(code: &'static str) -> impl FnOnce(rusqlite::Error) -> Self {
        move |error| Self {
            code,
            busy: matches!(
                error.sqlite_error_code(),
                Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
            ),
        }
    }
}

impl From<&'static str> for WriteFailure {
    fn from(code: &'static str) -> Self {
        Self { code, busy: false }
    }
}

pub struct Update<'a, T> {
    pub target: Option<EdgeTarget>,
    pub check: Check,
    pub host: Option<&'a str>,
    pub at: i64,
    pub previous: Option<i64>,
    pub snapshot: Option<&'a T>,
    pub findings: &'a [Finding],
    pub errors: &'a [&'static str],
}

impl<T> Update<'_, T> {
    fn is_empty(&self) -> bool {
        self.snapshot.is_none() && self.errors.is_empty() && self.findings.is_empty()
    }

    fn has_sticky(&self) -> bool {
        self.findings
            .iter()
            .any(|finding| sticky(self.check, finding))
    }
}

// Version 1 schema from 0b60ed2, also used to normalize unversioned databases.
const SCHEMA_V1: &str = "CREATE TABLE IF NOT EXISTS snapshots(
               check_name TEXT NOT NULL CHECK(check_name IN ('dns', 'ct', 'security')),
               host TEXT NOT NULL CHECK(length(host) BETWEEN 1 AND 253),
               revision INTEGER NOT NULL CHECK(revision > 0),
               payload BLOB NOT NULL CHECK(length(payload) <= 524288),
               PRIMARY KEY(check_name, host)
             ) STRICT;
             CREATE TABLE IF NOT EXISTS drift(
               check_name TEXT PRIMARY KEY CHECK(check_name IN ('dns', 'ct', 'security')),
               revision INTEGER NOT NULL CHECK(revision > 0),
               acknowledged INTEGER NOT NULL CHECK(acknowledged BETWEEN 0 AND revision)
             ) STRICT;
             CREATE TABLE IF NOT EXISTS events(
               id INTEGER PRIMARY KEY,
               payload BLOB NOT NULL CHECK(length(payload) <= 1024)
             ) STRICT;";

fn setup_schema(database: &mut Connection) -> Result<()> {
    let tx = database
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| "state_transaction")?;
    let version = schema_version(&tx)?;
    if version == 0 {
        let existing: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='snapshots')", [], |r| r.get(0)).map_err(|_| "state_schema")?;
        if existing {
            tx.execute_batch("ALTER TABLE snapshots RENAME TO old_snapshots; ALTER TABLE drift RENAME TO old_drift;").map_err(|_| "state_schema")?;
        }
        tx.execute_batch(SCHEMA_V1).map_err(|_| "state_schema")?;
        if existing {
            tx.execute_batch(
                "INSERT INTO snapshots SELECT check_name,host,revision,payload FROM old_snapshots;
                    INSERT INTO drift SELECT check_name,revision,acknowledged FROM old_drift;
                    DROP TABLE old_snapshots; DROP TABLE old_drift;",
            )
            .map_err(|_| "state_schema")?;
        }
    }
    if version < 2 {
        migrate_v2(&tx)?;
    }
    tx.commit()
        .map_err(|error| write_error(&error, "state_commit"))
}

fn migrate_v2(transaction: &Transaction<'_>) -> Result<()> {
    // Stage the bounded ring before releasing its pages. SQLite journals the
    // drop and reinsertion together, so a failed upgrade leaves v1 intact.
    let legacy = {
        let mut statement = transaction
            .prepare("SELECT id, CASE WHEN length(payload) <= ?1 THEN payload END FROM events ORDER BY id LIMIT ?2")
            .map_err(|_| "state_schema")?;
        let rows = statement
            .query_map(params![V1_EVENT_BYTES, V1_HISTORY + 1], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .map_err(|_| "state_schema")?;
        let mut legacy = Vec::new();
        for row in rows {
            if legacy.len() == V1_HISTORY as usize {
                return Err("state_upgrade_event_limit");
            }
            legacy.push(row.map_err(|_| "state_upgrade_event_invalid")?);
        }
        legacy
    };
    let schema_error = |error| write_error(&error, "state_schema");
    transaction
        .execute_batch(&format!(
            "DROP TABLE events;
             ALTER TABLE drift ADD COLUMN review_started_after INTEGER NOT NULL DEFAULT 0
                 CHECK(review_started_after BETWEEN 0 AND revision);
             UPDATE drift SET review_started_after = revision;
             CREATE TABLE pending_revisions(
               check_name TEXT NOT NULL CHECK(check_name IN ('dns', 'ct', 'security')),
               revision INTEGER NOT NULL CHECK(revision > 0),
               payload BLOB NOT NULL CHECK(length(payload) <= {MAX_PENDING_BYTES}),
               PRIMARY KEY(check_name, revision)
             ) STRICT, WITHOUT ROWID;
             CREATE TABLE events(
               id INTEGER PRIMARY KEY,
               payload BLOB NOT NULL CHECK(length(payload) <= {MAX_EVENT_BYTES})
             ) STRICT;"
        ))
        .map_err(schema_error)?;
    let mut insert = transaction
        .prepare("INSERT INTO events(id, payload) VALUES (?1, ?2)")
        .map_err(schema_error)?;
    for (id, payload) in legacy {
        insert.execute(params![id, payload]).map_err(schema_error)?;
    }
    transaction
        .pragma_update(None, "user_version", 2)
        .map_err(schema_error)
}

fn write_error(error: &rusqlite::Error, fallback: &'static str) -> &'static str {
    if error.sqlite_error_code() == Some(ErrorCode::DiskFull) {
        "state_upgrade_storage_full"
    } else {
        fallback
    }
}

fn schema_version(connection: &Connection) -> Result<i64> {
    let version = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| "state_schema")?;
    if !(0..=2).contains(&version) {
        return Err("state_schema_version");
    }
    Ok(version)
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let flags = OpenFlags::default();
        #[cfg(unix)]
        let flags = if path == Path::new(":memory:") {
            flags
        } else {
            let _created = create_private_file(path).map_err(|_| "state_open")?;
            flags - OpenFlags::SQLITE_OPEN_CREATE
        };
        let mut database = open_connection(path, flags)?;
        configure_writer(&database)?;
        setup_schema(&mut database)?;
        Ok(Self::new(database))
    }

    pub fn open_for_acknowledgment(path: &Path) -> Result<Self> {
        let database = open_connection(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        if schema_version(&database)? < 2 {
            return Err("state_upgrade_required");
        }
        configure_writer(&database)?;
        Ok(Self::new(database))
    }

    // Called under service ownership, before any snapshot can be loaded.
    // Reserve all snapshot types, including disabled checks, so enabling one
    // cannot exhaust admission. Spare slots cache inactive baselines.
    pub fn admit_domains(&self, hosts: &[&str], at: i64) -> Result<()> {
        if hosts.len() > MAX_DOMAINS {
            return Err("state_domain_limit");
        }
        let mut active = BTreeSet::new();
        for host in hosts {
            pending_host(Some(host))?;
            if !active.insert(*host) {
                return Err("state_domain_duplicate");
            }
        }
        let mut connection = self.connection.lock().map_err(|_| "state_lock")?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "state_transaction")?;
        let snapshots = {
            let mut statement = transaction
                .prepare("SELECT check_name, host FROM snapshots ORDER BY rowid LIMIT ?1")
                .map_err(|_| "state_snapshot_read")?;
            let rows = statement
                .query_map([MAX_SNAPSHOTS as i64 + 1], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|_| "state_snapshot_read")?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(|_| "state_snapshot_read")?
        };
        if snapshots.len() > MAX_SNAPSHOTS {
            return Err("state_snapshot_limit");
        }
        let existing_active = snapshots
            .iter()
            .filter(|(_, host)| active.contains(host.as_str()))
            .count();
        let missing = active.len() * LATCHED_CHECKS.len() - existing_active;
        let retire = (snapshots.len() + missing).saturating_sub(MAX_SNAPSHOTS);
        let retired: Vec<_> = snapshots
            .iter()
            .filter(|(_, host)| !active.contains(host.as_str()))
            .take(retire)
            .collect();
        assert_eq!(retired.len(), retire);
        // Release old payload pages before allocating journal markers. Failure
        // to record even one marker rolls back every deletion.
        for (check, host) in &retired {
            transaction
                .execute(
                    "DELETE FROM snapshots WHERE check_name = ?1 AND host = ?2",
                    params![check, host],
                )
                .map_err(|_| "state_snapshot_prune")?;
        }
        let ids = reserve_journal_rows(&transaction, retired.len()).map_err(|error| error.code)?;
        for ((check, host), id) in retired.into_iter().zip(ids) {
            let payload = serde_json::to_vec(&Event {
                target: None,
                check: check.clone(),
                host: Some(host.clone()),
                at,
                finding: Finding::new("state_snapshot_retired", 1, false),
                coverage_error: false,
                drift_revision: None,
            })
            .map_err(|_| "state_event_encode")?;
            transaction
                .execute(
                    "INSERT INTO events(id, payload) VALUES (?1, ?2)",
                    params![id, payload],
                )
                .map_err(|_| "state_event_write")?;
        }
        transaction.commit().map_err(|_| "state_commit")
    }

    fn new(database: Connection) -> Self {
        Self {
            connection: Mutex::new(database),
            deferred: Mutex::default(),
            omission_totals: Mutex::default(),
            busy_timeout: BUSY_TIMEOUT,
            #[cfg(test)]
            busy_attempts: Arc::default(),
            #[cfg(test)]
            on_busy: None,
            #[cfg(test)]
            simulated_busy_time: None,
        }
    }

    pub fn snapshot<T: DeserializeOwned>(
        &self,
        check: Check,
        host: &str,
    ) -> Result<(Option<i64>, Option<T>)> {
        let connection = self.connection.lock().map_err(|_| "state_lock")?;
        let row = connection
            .query_row(
                "SELECT revision, CASE WHEN length(payload) <= ?3 THEN payload END
             FROM snapshots WHERE check_name=?1 AND host=?2",
                params![check.name(), host, MAX_PAYLOAD as i64],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|_| "state_snapshot_read")?;
        let Some((revision, payload)) = row else {
            return Ok((None, None));
        };
        if revision <= 0 {
            return Err("state_snapshot_revision");
        }
        let decoded = serde_json::from_slice(&payload).map_err(|_| "state_snapshot_invalid")?;
        Ok((Some(revision), Some(decoded)))
    }

    pub fn record_poll<T: Serialize>(&self, update: Update<'_, T>) -> PollOutcome {
        let host = if update.has_sticky() {
            match pending_host(update.host) {
                Ok(host) => Some(host),
                Err(code) => return PollOutcome::from_write(Err(code)),
            }
        } else {
            None
        };
        // Health observes either the committed latch or the deferred entry.
        let Ok(mut deferred) = self.deferred.lock() else {
            return PollOutcome::from_write(Err("state_lock"));
        };
        if update.is_empty() && !deferred.contains_key(&update.check) {
            return PollOutcome::from_write(Ok(()));
        }
        let (payload, basis) = encode_snapshot(update.snapshot, host.is_some());
        let evidence = host.map(|host| bounded_evidence(&update, host, basis));

        let written = match self.poll_connection() {
            Ok(mut connection) => {
                let written = Self::write_poll(
                    &mut connection,
                    &mut deferred,
                    &update,
                    payload,
                    evidence.as_ref().map(|bounded| &bounded.evidence),
                );
                // A failed restore leaves reads bounded by the poll deadline or
                // SQLite's restored timeout. Preserve the reported write outcome.
                let _restored = connection.busy_timeout(self.busy_timeout);
                written
            }
            Err(code) => PollWrite {
                flush_error: None,
                flush_blocked: false,
                observation: ObservationWrite::Deferred(code),
                omissions: Omissions::default(),
            },
        };
        let recorded = match written.observation {
            ObservationWrite::Saved => Ok(()),
            ObservationWrite::Latched(code) => Err(code),
            ObservationWrite::Deferred(code) => {
                if let Some(evidence) = evidence {
                    Self::defer_latch(deferred.entry(update.check).or_default(), evidence, code)
                        .and(Err(code))
                } else {
                    Err(code)
                }
            }
        };
        if (written.omissions.journal > 0 || written.omissions.pending > 0)
            && let Ok(mut totals) = self.omission_totals.lock()
        {
            totals
                .entry(update.check)
                .or_default()
                .merge(written.omissions);
        }
        PollOutcome {
            flush_error: written.flush_error,
            flush_blocked: written.flush_blocked,
            recorded,
            journal_findings_omitted: written.omissions.journal,
            pending_findings_omitted: written.omissions.pending,
        }
    }

    fn write_poll<T>(
        connection: &mut Connection,
        deferred: &mut BTreeMap<Check, VecDeque<DeferredLatch>>,
        update: &Update<'_, T>,
        payload: Result<Option<Vec<u8>>>,
        evidence: Option<&RevisionEvidence>,
    ) -> PollWrite {
        let (flush_error, mut omissions) =
            match Self::flush_deferred(connection, deferred, update.check) {
                DeferredFlush::Completed(first_error, omissions) => (first_error, omissions),
                DeferredFlush::Blocked(code, omissions) => {
                    return PollWrite {
                        flush_error: None,
                        flush_blocked: true,
                        observation: ObservationWrite::Deferred(code),
                        omissions,
                    };
                }
            };

        let result = if update.is_empty() {
            Ok(Omissions::default())
        } else {
            payload
                .map_err(WriteFailure::from)
                .and_then(|payload| Self::write_update(connection, update, payload, evidence))
        };
        let observation = match result {
            Ok(committed) => {
                omissions.merge(committed);
                ObservationWrite::Saved
            }
            Err(error) => {
                if !error.busy
                    && let Some(evidence) = evidence
                    && let Ok(committed) =
                        Self::write_latch(connection, update.check, evidence, error.code)
                {
                    omissions.merge(committed);
                    ObservationWrite::Latched(error.code)
                } else {
                    ObservationWrite::Deferred(error.code)
                }
            }
        };
        PollWrite {
            flush_error,
            flush_blocked: false,
            observation,
            omissions,
        }
    }

    fn defer_latch(
        entries: &mut VecDeque<DeferredLatch>,
        mut bounded: BoundedEvidence,
        code: &'static str,
    ) -> Result<()> {
        if let Some(index) = entries
            .iter()
            .position(|entry| entry.evidence.host == bounded.evidence.host)
        {
            let existing = &entries[index];
            bounded.carry_findings(existing.prior_findings);
            if existing.evidence.same_observation(&bounded.evidence) {
                return Ok(());
            }
            let prior_findings = existing
                .evidence
                .omitted_findings
                .saturating_add(existing.evidence.findings.len());
            bounded.carry_findings(prior_findings);
            let _replaced = entries.remove(index);
        }
        // An out-of-config host over the limit must leave existing latches intact.
        if entries.len() >= MAX_DOMAINS {
            return Err("state_deferred_limit");
        }
        entries.push_back(DeferredLatch {
            evidence: bounded.evidence,
            prior_findings: bounded.prior_findings,
            code,
        });
        Ok(())
    }

    fn poll_connection(&self) -> Result<MutexGuard<'_, Connection>> {
        let mut connection = self.connection.lock().map_err(|_| "state_lock")?;
        #[cfg(test)]
        let simulated_time = self.simulated_busy_time.clone();
        let now = move || {
            #[cfg(test)]
            if let Some(time) = &simulated_time {
                return time.start + time.elapsed();
            }
            Instant::now()
        };
        // SQLite can invoke its handler for several lock acquisitions in one poll.
        let deadline = now() + self.busy_timeout;
        #[cfg(test)]
        let busy_attempts = self.busy_attempts.clone();
        #[cfg(test)]
        let on_busy = self.on_busy.clone();
        #[cfg(test)]
        let simulated_time = self.simulated_busy_time.clone();
        connection
            .busy_handler(Some(move |_attempt| {
                let wait = deadline.saturating_duration_since(now()).min(BUSY_RETRY);
                #[cfg(test)]
                if _attempt == 0 {
                    busy_attempts.fetch_add(1, Ordering::Relaxed);
                    if let Some(probe) = &on_busy {
                        probe(deadline);
                    }
                }
                if wait.is_zero() {
                    return false;
                }
                #[cfg(test)]
                if let Some(time) = &simulated_time {
                    time.sleep(wait);
                } else {
                    thread::sleep(wait);
                }
                #[cfg(not(test))]
                thread::sleep(wait);
                // Retry the lock after waiting, even if this was the last interval.
                true
            }))
            .map_err(|_| "state_busy_timeout")?;
        Ok(connection)
    }

    fn flush_deferred(
        connection: &mut Connection,
        deferred: &mut BTreeMap<Check, VecDeque<DeferredLatch>>,
        check: Check,
    ) -> DeferredFlush {
        let mut omissions = Omissions::default();
        let Some(entries) = deferred.get_mut(&check) else {
            return DeferredFlush::Completed(None, omissions);
        };
        let mut first_error = None;
        let mut index = 0;
        while index < entries.len() {
            let latch = &entries[index];
            match Self::write_latch(connection, check, &latch.evidence, latch.code) {
                Ok(committed) => {
                    omissions.merge(committed);
                    let _flushed = entries.remove(index);
                }
                Err(error) => {
                    let first = *first_error.get_or_insert(error.code);
                    if error.busy {
                        return DeferredFlush::Blocked(first, omissions);
                    }
                    index += 1;
                }
            }
        }
        if entries.is_empty() {
            let _flushed = deferred.remove(&check);
        }
        DeferredFlush::Completed(first_error, omissions)
    }

    fn write_latch(
        connection: &mut Connection,
        check: Check,
        evidence: &RevisionEvidence,
        code: &'static str,
    ) -> WriteResult<Omissions> {
        Self::write_update(
            connection,
            &Update::<()> {
                target: None,
                check,
                host: Some(&evidence.host),
                at: evidence.at,
                previous: None,
                snapshot: None,
                findings: &[],
                errors: &[code],
            },
            None,
            Some(evidence),
        )
    }

    fn write_update<T>(
        connection: &mut Connection,
        update: &Update<'_, T>,
        payload: Option<Vec<u8>>,
        evidence: Option<&RevisionEvidence>,
    ) -> WriteResult<Omissions> {
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(WriteFailure::sqlite("state_transaction"))?;

        let extra_errors = update.errors.iter().filter(|code| {
            !update
                .findings
                .iter()
                .any(|finding| !finding.drift && finding.code.as_str() == **code)
        });
        let event_count = update
            .findings
            .len()
            .checked_add(extra_errors.clone().count())
            .ok_or("state_event_limit")?;
        let limit = HISTORY as usize;
        let omitted = if event_count > limit {
            // Reserve one row for the explicit omission count. Keep the newest
            // observations and any terminal coverage errors.
            event_count - (limit - 1)
        } else {
            0
        };
        let retained = event_count - omitted + usize::from(omitted > 0);
        let mut ids = reserve_journal_rows(&transaction, retained)?;

        if let Some(payload) = payload {
            save_snapshot(
                &transaction,
                update.check,
                update.host,
                update.previous,
                payload,
            )?;
        }
        let latch = evidence
            .map(|evidence| save_latch(&transaction, update.check, evidence))
            .transpose()?;
        let revision = latch.as_ref().map(|latch| latch.revision);
        if retained > 0 {
            let mut insert = transaction
                .prepare_cached("INSERT INTO events(id, payload) VALUES (?1, ?2)")
                .map_err(WriteFailure::sqlite("state_event_write"))?;
            let mut write = |finding: Finding, coverage_error| {
                // A latch-only update journals the write failure as its sole event.
                let latch_error = coverage_error && update.findings.is_empty();
                let event = Event {
                    target: update.target,
                    check: update.check.name().to_owned(),
                    host: update.host.map(str::to_owned),
                    at: update.at,
                    drift_revision: revision
                        .filter(|_| latch_error || sticky(update.check, &finding)),
                    finding,
                    coverage_error,
                };
                let payload = serde_json::to_vec(&event).map_err(|_| "state_event_encode")?;
                let id = ids.next().ok_or("state_event_limit")?;
                insert
                    .execute(params![id, payload])
                    .map_err(WriteFailure::sqlite("state_event_write"))?;
                Ok::<_, WriteFailure>(())
            };
            let findings = update
                .findings
                .iter()
                .skip(omitted)
                .cloned()
                .map(|finding| {
                    let coverage_error =
                        !finding.drift && update.errors.contains(&finding.code.as_str());
                    (finding, coverage_error)
                });
            let errors = extra_errors
                .skip(omitted.saturating_sub(update.findings.len()))
                .map(|code| (Finding::new(code, 1, false), true));
            for (finding, coverage_error) in findings.chain(errors) {
                write(finding, coverage_error)?;
            }
            if omitted > 0 {
                let code = if update.check == Check::Ct {
                    "ct_journal_findings_omitted"
                } else {
                    "journal_findings_omitted"
                };
                write(Finding::new(code, omitted, false), false)?;
            }
            assert!(ids.next().is_none());
        }
        transaction
            .commit()
            .map_err(WriteFailure::sqlite("state_commit"))?;
        Ok(Omissions {
            journal: omitted,
            pending: latch.map_or(0, |latch| latch.omitted_findings),
        })
    }

    #[cfg(test)]
    pub fn drift(&self, check: Check) -> Result<Option<Drift>> {
        Ok(self.status(check, false)?.drift)
    }

    pub fn cached_status_sample(&self, check: Check) -> Result<StorageStatus> {
        self.status(check, true)
    }

    fn status(&self, check: Check, immediate: bool) -> Result<StorageStatus> {
        let deferred = self.deferred.lock().map_err(|_| "state_lock")?;
        let deferred_entries = deferred.get(&check).map_or(0, VecDeque::len);
        let omissions = self
            .omission_totals
            .lock()
            .map_err(|_| "state_lock")?
            .get(&check)
            .copied()
            .unwrap_or_default();
        if deferred_entries > 0 {
            return Ok(StorageStatus {
                drift: Some(Drift {
                    revision: None,
                    pending: true,
                }),
                deferred_entries,
                journal_findings_omitted: omissions.journal,
                pending_findings_omitted: omissions.pending,
            });
        }
        let connection = self.connection.lock().map_err(|_| "state_lock")?;
        if immediate {
            connection
                .busy_timeout(Duration::ZERO)
                .map_err(|_| "state_busy_timeout")?;
        }
        let position = drift_position(&connection, check).map_err(|failure| failure.code);
        if immediate {
            connection
                .busy_timeout(self.busy_timeout)
                .map_err(|_| "state_busy_timeout")?;
        }
        Ok(StorageStatus {
            drift: position?.map(|(revision, acknowledged)| Drift {
                revision: Some(revision),
                pending: acknowledged < revision,
            }),
            deferred_entries,
            journal_findings_omitted: omissions.journal,
            pending_findings_omitted: omissions.pending,
        })
    }

    pub fn acknowledge(&self, check: Check, revision: i64) -> Result<()> {
        let mut connection = self.connection.lock().map_err(|_| "state_lock")?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "state_transaction")?;
        let changed = transaction
            .execute(
                "UPDATE drift SET acknowledged = revision WHERE check_name = ?1 AND revision = ?2",
                params![check.name(), revision],
            )
            .map_err(|_| "state_acknowledge")?;
        if changed != 1 {
            return Err("state_drift_revision_changed");
        }
        prune_pending(&transaction, check, revision).map_err(|failure| failure.code)?;
        transaction.commit().map_err(|_| "state_commit")
    }

    pub fn pending(path: &Path) -> Result<Vec<PendingReview>> {
        let mut connection = open_connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let transaction = connection.transaction().map_err(|_| "state_transaction")?;
        let version = schema_version(&transaction)?;
        LATCHED_CHECKS
            .into_iter()
            .map(|check| read_pending(&transaction, check, version))
            .collect()
    }

    pub fn findings(path: &Path) -> Result<Vec<Event>> {
        let mut connection = open_connection(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let transaction = connection.transaction().map_err(|_| "state_transaction")?;
        read_events(&transaction, schema_version(&transaction)?)
    }

    #[cfg(test)]
    pub fn events(&self) -> Result<Vec<Event>> {
        let connection = self.connection.lock().map_err(|_| "state_lock")?;
        read_events(&connection, 2)
    }

    #[cfg(test)]
    pub fn set_busy_timeout(&mut self, timeout: Duration) -> Result<()> {
        self.busy_timeout = timeout;
        self.connection
            .lock()
            .map_err(|_| "state_lock")?
            .busy_timeout(timeout)
            .map_err(|_| "state_busy_timeout")
    }
}

#[cfg(unix)]
pub fn create_private_file(path: &Path) -> io::Result<Option<File>> {
    const MODE: u32 = 0o600;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(MODE)
        .open(path)
    {
        Ok(file) => {
            // The process umask can also mask owner permissions.
            file.set_permissions(Permissions::from_mode(MODE))?;
            Ok(Some(file))
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(None),
        Err(error) => Err(error),
    }
}

fn open_connection(path: &Path, flags: OpenFlags) -> Result<Connection> {
    let connection = Connection::open_with_flags(path, flags).map_err(|_| "state_open")?;
    connection
        .busy_timeout(BUSY_TIMEOUT)
        .map_err(|_| "state_busy_timeout")?;
    connection
        .pragma_update(None, "trusted_schema", false)
        .map_err(|_| "state_schema")?;
    Ok(connection)
}

fn configure_writer(connection: &Connection) -> Result<()> {
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(|_| "state_schema")?;
    let limit: i64 = connection
        .pragma_update_and_check(None, "max_page_count", MAX_DATABASE_PAGES, |row| row.get(0))
        .map_err(|_| "state_schema")?;
    // SQLite cannot lower this limit below the file's current page count.
    if limit != MAX_DATABASE_PAGES {
        return Err("state_storage_limit");
    }
    Ok(())
}

// Release displaced rows before allocating replacements. This is inside the
// observation transaction, so all pruned rows survive a failed insertion or
// commit. Preassign IDs to preserve ordering even when the entire ring is
// replaced; SQLite's automatic rowid would restart at 1 on an empty table.
fn reserve_journal_rows(
    transaction: &Transaction<'_>,
    count: usize,
) -> WriteResult<std::ops::RangeInclusive<i64>> {
    assert!(count <= HISTORY as usize);
    if count == 0 {
        return Ok(std::ops::RangeInclusive::new(1, 0));
    }
    let previous: i64 = transaction
        .query_row("SELECT COALESCE(max(id), 0) FROM events", [], |row| {
            row.get(0)
        })
        .map_err(WriteFailure::sqlite("state_event_read"))?;
    let count = i64::try_from(count).map_err(|_| "state_event_limit")?;
    let last = previous.checked_add(count).ok_or("state_event_limit")?;
    if last > HISTORY {
        transaction
            .execute("DELETE FROM events WHERE id <= ?1", [last - HISTORY])
            .map_err(WriteFailure::sqlite("state_history_prune"))?;
    }
    Ok(previous + 1..=last)
}

fn read_events(connection: &Connection, version: i64) -> Result<Vec<Event>> {
    if version == 0 {
        let existing: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='events')",
                [],
                |row| row.get(0),
            )
            .map_err(|_| "state_event_read")?;
        if !existing {
            return Ok(Vec::new());
        }
    }
    let bytes = if version < 2 {
        V1_EVENT_BYTES
    } else {
        MAX_EVENT_BYTES as i64
    };
    let mut statement = connection
        .prepare(
            "SELECT CASE WHEN length(payload) <= ?1 THEN payload END
             FROM events ORDER BY id DESC LIMIT ?2",
        )
        .map_err(|_| "state_event_read")?;
    let rows = statement
        .query_map(
            params![bytes, if version < 2 { V1_HISTORY } else { HISTORY }],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .map_err(|_| "state_event_read")?;
    rows.map(|row| {
        let payload = row.map_err(|_| "state_event_read")?;
        serde_json::from_slice(&payload).map_err(|_| "state_event_invalid")
    })
    .collect()
}

fn drift_position(connection: &Connection, check: Check) -> WriteResult<Option<(i64, i64)>> {
    let position = connection
        .query_row(
            "SELECT revision, acknowledged FROM drift WHERE check_name = ?1",
            [check.name()],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()
        .map_err(WriteFailure::sqlite("state_drift_read"))?;
    if position.is_some_and(|(revision, ack)| revision <= 0 || !(0..=revision).contains(&ack)) {
        return Err("state_drift_invalid".into());
    }
    Ok(position)
}

fn read_pending(connection: &Connection, check: Check, version: i64) -> Result<PendingReview> {
    let (latest, ack) = drift_position(connection, check)
        .map_err(|failure| failure.code)?
        .unwrap_or_default();
    let mut review = PendingReview {
        check,
        acknowledged_through: ack,
        latest_revision: latest,
        pending_range: None,
        gaps: Vec::new(),
        revisions: Vec::new(),
    };
    if ack == latest {
        return Ok(review);
    }
    review.pending_range = Some(RevisionRange {
        first: ack + 1,
        last: latest,
    });
    let baseline = if version < 2 {
        latest
    } else {
        connection
            .query_row(
                "SELECT review_started_after FROM drift WHERE check_name = ?1",
                [check.name()],
                |row| row.get(0),
            )
            .map_err(|_| "state_pending_read")?
    };
    if !(0..=latest).contains(&baseline) {
        return Err("state_pending_invalid");
    }
    let legacy_through = ack.max(baseline);
    let excluded_through = legacy_through.max(latest.saturating_sub(PENDING_REVISIONS));
    for (after, through, reason) in [
        (ack, legacy_through, GapReason::Legacy),
        (legacy_through, excluded_through, GapReason::RetentionLimit),
    ] {
        if after < through {
            review.gaps.push(EvidenceGap {
                range: RevisionRange {
                    first: after + 1,
                    last: through,
                },
                reason,
            });
        }
    }
    if version >= 2 {
        review.revisions = read_revisions(connection, check, excluded_through, latest)?;
    }
    Ok(review)
}

fn read_revisions(
    connection: &Connection,
    check: Check,
    excluded_through: i64,
    latest: i64,
) -> Result<Vec<PendingRevision>> {
    let mut statement = connection
        .prepare(
            "SELECT revision, CASE WHEN length(payload) <= ?3 THEN payload END
             FROM pending_revisions WHERE check_name = ?1 AND revision > ?2
             ORDER BY revision LIMIT ?4",
        )
        .map_err(|_| "state_pending_read")?;
    let rows = statement
        .query_map(
            params![
                check.name(),
                excluded_through,
                MAX_PENDING_BYTES as i64,
                PENDING_REVISIONS + 1
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .map_err(|_| "state_pending_read")?;
    let mut revisions = Vec::new();
    let mut after = excluded_through;
    for row in rows {
        let (revision, payload) = row.map_err(|_| "state_pending_read")?;
        if after.checked_add(1) != Some(revision) || revision > latest {
            return Err("state_pending_revision_range");
        }
        let evidence = decode_evidence(check, &payload)?;
        revisions.push(PendingRevision { revision, evidence });
        after = revision;
    }
    if after != latest {
        return Err("state_pending_revision_range");
    }
    Ok(revisions)
}

fn decode_evidence(check: Check, payload: &[u8]) -> Result<RevisionEvidence> {
    let evidence: RevisionEvidence =
        serde_json::from_slice(payload).map_err(|_| "state_pending_invalid")?;
    if pending_host(Some(&evidence.host)).is_err()
        || (evidence.findings.is_empty() && evidence.omitted_findings == 0)
        || evidence.findings.len() > MAX_PENDING_FINDINGS
        || !evidence
            .findings
            .iter()
            .all(|finding| sticky(check, finding))
    {
        return Err("state_pending_invalid");
    }
    Ok(evidence)
}

fn pending_host(host: Option<&str>) -> Result<&str> {
    let host = host.ok_or("state_pending_host_missing")?;
    if dns_name(host, false).as_deref() != Ok(host) {
        return Err("state_pending_host_invalid");
    }
    Ok(host)
}

fn encode_snapshot<T: Serialize>(
    snapshot: Option<&T>,
    sticky: bool,
) -> (Result<Option<Vec<u8>>>, Option<ObservationBasis>) {
    let Some(snapshot) = snapshot else {
        return (Ok(None), None);
    };
    let Ok(encoded) = serde_json::to_vec(snapshot) else {
        return (Err("state_snapshot_encode"), None);
    };
    let basis = sticky.then(|| ObservationBasis {
        snapshot_sha256: Sha256::digest(&encoded).into(),
    });
    let payload = if encoded.len() > MAX_PAYLOAD {
        Err("state_snapshot_limit")
    } else {
        Ok(Some(encoded))
    };
    (payload, basis)
}

fn bounded_evidence<T>(
    update: &Update<'_, T>,
    host: &str,
    basis: Option<ObservationBasis>,
) -> BoundedEvidence {
    let sticky_findings = update
        .findings
        .iter()
        .filter(|finding| sticky(update.check, finding));
    let finding_count = sticky_findings.clone().count();
    let mut evidence = RevisionEvidence {
        host: host.to_owned(),
        at: update.at,
        findings: Vec::new(),
        omitted_findings: finding_count,
        basis,
    };
    // The empty array accounts for the envelope. The omission count can only shrink.
    let mut remaining = serde_json::to_vec(&evidence)
        .map_or(0, |header| MAX_PENDING_BYTES.saturating_sub(header.len()));
    for finding in sticky_findings.take(MAX_PENDING_FINDINGS) {
        let Ok(encoded) = serde_json::to_vec(finding) else {
            break;
        };
        let bytes = encoded.len() + usize::from(!evidence.findings.is_empty());
        let Some(left) = remaining.checked_sub(bytes) else {
            break;
        };
        remaining = left;
        evidence.findings.push(finding.clone());
    }
    evidence.omitted_findings = finding_count - evidence.findings.len();
    BoundedEvidence {
        evidence,
        finding_count,
        remaining_bytes: remaining,
        prior_findings: 0,
    }
}

struct SavedLatch {
    revision: i64,
    omitted_findings: usize,
}

fn save_latch(
    transaction: &Transaction<'_>,
    check: Check,
    evidence: &RevisionEvidence,
) -> WriteResult<SavedLatch> {
    if let Some(revision) = matching_revision(transaction, check, evidence)? {
        return Ok(SavedLatch {
            revision,
            omitted_findings: 0,
        });
    }
    let revision: i64 = transaction
        .query_row(
            "INSERT INTO drift(check_name, revision, acknowledged) VALUES (?1, 1, 0)
             ON CONFLICT(check_name) DO UPDATE SET revision = revision + 1
             RETURNING revision",
            [check.name()],
            |row| row.get(0),
        )
        .map_err(WriteFailure::sqlite("state_drift_write"))?;
    let payload = serde_json::to_vec(evidence).map_err(|_| "state_pending_encode")?;
    // Reuse displaced evidence pages at the storage cap. The surrounding
    // transaction restores them if the replacement or journal write fails.
    prune_pending(
        transaction,
        check,
        revision.saturating_sub(PENDING_REVISIONS),
    )?;
    transaction
        .execute(
            "INSERT INTO pending_revisions(check_name, revision, payload) VALUES (?1, ?2, ?3)",
            params![check.name(), revision, payload],
        )
        .map_err(WriteFailure::sqlite("state_pending_write"))?;
    Ok(SavedLatch {
        revision,
        omitted_findings: evidence.omitted_findings,
    })
}

fn matching_revision(
    transaction: &Transaction<'_>,
    check: Check,
    evidence: &RevisionEvidence,
) -> WriteResult<Option<i64>> {
    let Some((latest, acknowledged)) = drift_position(transaction, check)? else {
        return Ok(None);
    };
    if latest == acknowledged {
        return Ok(None);
    }
    let after = acknowledged.max(latest.saturating_sub(PENDING_REVISIONS));
    let mut statement = transaction
        .prepare_cached(
            "SELECT revision, CASE WHEN length(payload) <= ?4 THEN payload END
             FROM pending_revisions WHERE check_name = ?1 AND revision > ?2 AND revision <= ?3
             ORDER BY revision DESC LIMIT ?5",
        )
        .map_err(WriteFailure::sqlite("state_pending_read"))?;
    let mut rows = statement
        .query(params![
            check.name(),
            after,
            latest,
            MAX_PENDING_BYTES as i64,
            PENDING_REVISIONS
        ])
        .map_err(WriteFailure::sqlite("state_pending_read"))?;
    let mut expected = latest;
    while let Some(row) = rows
        .next()
        .map_err(WriteFailure::sqlite("state_pending_read"))?
    {
        let revision: i64 = row
            .get(0)
            .map_err(WriteFailure::sqlite("state_pending_read"))?;
        if revision != expected {
            return Ok(None);
        }
        expected = revision - 1;
        let ValueRef::Blob(payload) = row
            .get_ref(1)
            .map_err(WriteFailure::sqlite("state_pending_read"))?
        else {
            return Ok(None);
        };
        // An unreadable row may be the newest observation for this host.
        let Ok(existing) = decode_evidence(check, payload) else {
            return Ok(None);
        };
        if existing.host == evidence.host {
            return Ok(existing.same_observation(evidence).then_some(revision));
        }
    }
    Ok(None)
}

fn prune_pending(transaction: &Transaction<'_>, check: Check, through: i64) -> WriteResult<()> {
    transaction
        .execute(
            "DELETE FROM pending_revisions WHERE check_name = ?1 AND revision <= ?2",
            params![check.name(), through],
        )
        .map_err(WriteFailure::sqlite("state_pending_prune"))?;
    Ok(())
}

fn sticky(check: Check, finding: &Finding) -> bool {
    finding.drift
        && match check {
            Check::Dns => {
                finding.code.ends_with("_changed")
                    || matches!(
                        finding.code.as_str(),
                        "dns_cname_removed"
                            | "dnssec_validation_lost"
                            | "dnssec_validation_failed"
                            | "rdap_approval_mismatch"
                    )
            }
            Check::Security => finding.code == "mail_records_changed",
            Check::Ct => true,
            Check::Edge => false,
        }
}

fn save_snapshot(
    transaction: &Transaction<'_>,
    check: Check,
    host: Option<&str>,
    previous: Option<i64>,
    payload: Vec<u8>,
) -> WriteResult<()> {
    let host = host.ok_or("state_snapshot_host_missing")?;
    let changed = if let Some(previous) = previous {
        let next = previous.checked_add(1).ok_or("state_revision_limit")?;
        transaction.execute(
            "UPDATE snapshots SET revision = ?4, payload = ?5
             WHERE check_name = ?1 AND host = ?2 AND revision = ?3",
            params![check.name(), host, previous, next, payload],
        )
    } else {
        transaction.execute(
            "INSERT OR IGNORE INTO snapshots
             SELECT ?1, ?2, 1, ?3 WHERE (SELECT COUNT(*) FROM snapshots) < ?4",
            params![check.name(), host, payload, MAX_SNAPSHOTS as i64],
        )
    }
    .map_err(WriteFailure::sqlite("state_snapshot_write"))?;
    if changed != 1 {
        return Err("state_snapshot_conflict_or_limit".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn database_file_modes_are_private_for_new_files_only()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mode = |path: &Path| Ok::<_, io::Error>(path.metadata()?.permissions().mode() & 0o777);
        let store = Store::open(&path)?;
        assert_eq!(mode(&path)?, 0o600);
        {
            let mut connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let transaction = connection.transaction()?;
            transaction.execute("INSERT INTO drift VALUES ('dns', 1, 0, 0)", [])?;
            assert_eq!(mode(&directory.path().join("state.sqlite-journal"))?, 0o600);
            transaction.commit()?;
        }
        drop(store);
        std::fs::set_permissions(&path, Permissions::from_mode(0o644))?;
        let _existing = Store::open(&path)?;
        assert_eq!(mode(&path)?, 0o644);
        Ok(())
    }

    #[test]
    fn snapshot_admission_survives_restarts_and_returning_hosts()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut hosts: Vec<_> = (0..MAX_DOMAINS)
            .map(|id| format!("host{id}.test"))
            .collect();
        let finding = [Finding::new("ct_caa_mismatch", 1, true)];
        let mut original_events = Vec::new();
        let mut pending = Vec::new();
        for restart in 0..=40 {
            if restart > 0 {
                hosts[0] = format!("replacement{restart}.test");
            }
            let store = Store::open(&path)?;
            let active: Vec<_> = hosts.iter().map(String::as_str).collect();
            store.admit_domains(&active, restart)?;
            for host in &hosts {
                for check in LATCHED_CHECKS {
                    let (previous, snapshot) = store.snapshot::<i64>(check, host)?;
                    if restart > 0 && host != &hosts[0] {
                        assert_eq!(previous, Some(1), "active baseline lost: {host}");
                    }
                    if previous.is_some() {
                        assert_eq!(snapshot, Some(42));
                        continue;
                    }
                    store
                        .record_poll(Update {
                            target: None,
                            check,
                            host: Some(host),
                            at: restart,
                            previous,
                            snapshot: Some(&42),
                            findings: if restart == 0 && check == Check::Ct && host == "host0.test"
                            {
                                &finding
                            } else {
                                &[]
                            },
                            errors: &[],
                        })
                        .recorded?;
                }
            }
            if restart == 0 {
                original_events = serde_json::to_vec(&store.events()?)?;
                pending = serde_json::to_vec(&Store::pending(&path)?)?;
            }
            assert_eq!(serde_json::to_vec(&Store::pending(&path)?)?, pending);
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let count: i64 =
                connection.query_row("SELECT count(*) FROM snapshots", [], |row| row.get(0))?;
            assert!(count <= 128);
            if restart >= 11 {
                assert_eq!(count, 128);
            }
        }
        let store = Store::open(&path)?;
        let events = store.events()?;
        assert_eq!(
            serde_json::to_vec(&events[events.len() - 1..])?,
            original_events
        );
        assert!(
            events
                .iter()
                .any(|event| event.host.as_deref() == Some("host0.test")
                    && event.finding.code == "state_snapshot_retired")
        );
        // A recently retired host still has its baseline; an evicted one must
        // recapture it. Neither return clears the old host's pending evidence.
        hosts[0] = "replacement39.test".to_owned();
        store.admit_domains(&hosts.iter().map(String::as_str).collect::<Vec<_>>(), 41)?;
        for check in LATCHED_CHECKS {
            assert_eq!(
                store.snapshot::<i64>(check, &hosts[0])?,
                (Some(1), Some(42))
            );
        }
        hosts[0] = "host0.test".to_owned();
        store.admit_domains(&hosts.iter().map(String::as_str).collect::<Vec<_>>(), 42)?;
        for check in LATCHED_CHECKS {
            assert_eq!(store.snapshot::<i64>(check, &hosts[0])?, (None, None));
            store
                .record_poll(Update {
                    target: None,
                    check,
                    host: Some(&hosts[0]),
                    at: 42,
                    previous: None,
                    snapshot: Some(&43),
                    findings: &[],
                    errors: &[],
                })
                .recorded?;
        }
        assert_eq!(serde_json::to_vec(&Store::pending(&path)?)?, pending);
        Ok(())
    }

    #[test]
    fn snapshot_admission_rolls_back_if_retirement_cannot_be_journaled()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            for id in 0..128 {
                connection.execute(
                    "INSERT INTO snapshots VALUES ('dns', ?1, 7, X'3432')",
                    [format!("old{id}.test")],
                )?;
            }
            connection.execute_batch(
                "CREATE TRIGGER reject_retirement BEFORE INSERT ON events
                BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;",
            )?;
        }
        assert_eq!(
            store.admit_domains(&["new.test"], 1),
            Err("state_event_write")
        );
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let count: i64 = connection.query_row(
                "SELECT count(*) FROM snapshots WHERE revision = 7 AND payload = X'3432'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(count, 128);
            connection.execute_batch("DROP TRIGGER reject_retirement")?;
        }
        assert!(store.events()?.is_empty());
        store.admit_domains(&["new.test"], 1)?;
        assert_eq!(store.events()?.len(), 3);
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "old0.test")?,
            (None, None)
        );
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "old3.test")?,
            (Some(7), Some(42))
        );
        Ok(())
    }

    #[test]
    fn snapshot_admission_rejects_invalid_domain_sets() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        assert_eq!(
            store.admit_domains(&["a.test"; MAX_DOMAINS + 1], 0),
            Err("state_domain_limit")
        );
        assert_eq!(
            store.admit_domains(&["a.test", "a.test"], 0),
            Err("state_domain_duplicate")
        );
        assert_eq!(
            store.admit_domains(&["bad host"], 0),
            Err("state_pending_host_invalid")
        );
        store.admit_domains(&[], 0)?;
        assert!(store.events()?.is_empty());
        Ok(())
    }

    #[test]
    fn snapshot_admission_rejects_an_overfull_store_without_retiring_evidence()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let store = Store::open(Path::new(":memory:"))?;
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            for id in 0..=128 {
                connection.execute(
                    "INSERT INTO snapshots VALUES ('dns', ?1, 7, X'3432')",
                    [format!("old{id}.test")],
                )?;
            }
        }
        assert_eq!(
            store.admit_domains(&["new.test"], 1),
            Err("state_snapshot_limit")
        );
        assert!(store.events()?.is_empty());
        let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
        let count: i64 = connection.query_row(
            "SELECT count(*) FROM snapshots WHERE revision = 7 AND payload = X'3432'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(count, 129);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn database_requires_existing_symlink_target()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let target = directory.path().join("target.sqlite");
        std::os::unix::fs::symlink(&target, &path)?;
        assert_eq!(Store::open(&path).err(), Some("state_open"));
        assert!(!target.exists());

        let created = Store::open(&target)?;
        assert_eq!(target.metadata()?.permissions().mode() & 0o777, 0o600);
        drop(created);
        std::fs::set_permissions(&target, Permissions::from_mode(0o644))?;
        let _existing = Store::open(&path)?;
        assert_eq!(target.metadata()?.permissions().mode() & 0o777, 0o644);
        Ok(())
    }

    #[test]
    fn in_memory_stores_are_isolated() -> Result<()> {
        let first = Store::open(Path::new(":memory:"))?;
        let second = Store::open(Path::new(":memory:"))?;
        let host = "example.test";
        first
            .record_poll(Update {
                target: None,
                check: Check::Dns,
                host: Some(host),
                at: 1,
                previous: None,
                snapshot: Some(&"observed"),
                findings: &[],
                errors: &[],
            })
            .recorded?;
        assert_eq!(
            first.snapshot::<String>(Check::Dns, host)?,
            (Some(1), Some("observed".to_owned()))
        );
        assert_eq!(second.snapshot::<String>(Check::Dns, host)?, (None, None));
        Ok(())
    }

    const V1_EVENT: &[u8] = concat!(
        r#"{"check": "dns", "host": "example.test", "at": 1, "finding": {"code": "dns_record_sets_changed", "count": 1, "drift": true, "record_name": "#,
        r#""rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr."#,
        "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr.",
        "rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr.",
        r#"example.test"}, "coverage_error": false, "drift_revision": 10}"#,
    ).as_bytes();

    fn seed_v1(connection: &Connection) -> rusqlite::Result<()> {
        connection.pragma_update(None, "page_size", 4096)?;
        connection.pragma_update(None, "max_page_count", V1_DATABASE_PAGES)?;
        connection.execute_batch(SCHEMA_V1)?;
        connection
            .execute_batch("PRAGMA user_version = 1; INSERT INTO drift VALUES ('dns', 10, 5);")
    }

    #[test]
    fn legacy_edge_events_remain_readable_before_and_after_upgrade()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let connection = Connection::open(&path)?;
        seed_v1(&connection)?;
        let legacy = br#"{"check":"edge","host":"api.cloudflare.com","at":1,"finding":{"code":"cloudflare_digest_changed","count":1,"drift":true},"coverage_error":false,"drift_revision":null}"#;
        connection.execute("INSERT INTO events VALUES (1, ?1)", [legacy.as_slice()])?;
        drop(connection);
        let before = std::fs::read(&path)?;
        let events = Store::findings(&path)?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].target, None);
        assert_eq!(
            serde_json::to_value(&events[0])?,
            serde_json::from_slice::<serde_json::Value>(legacy)?
        );
        assert_eq!(std::fs::read(&path)?, before);

        let store = Store::open(&path)?;
        store
            .record_poll(Update::<()> {
                target: EdgeTarget::new("workers_routes", 31),
                check: Check::Edge,
                host: Some("api.cloudflare.com"),
                at: 2,
                previous: None,
                snapshot: None,
                findings: &[Finding::new("cloudflare_digest_changed", 1, true)],
                errors: &[],
            })
            .recorded?;
        drop(store);
        let events = Store::findings(&path)?;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].target, EdgeTarget::new("workers_routes", 31));
        assert_eq!(
            serde_json::to_value(&events[1])?,
            serde_json::from_slice::<serde_json::Value>(legacy)?
        );
        Ok(())
    }

    #[test]
    fn edge_target_metadata_has_bounded_kinds_and_positions() -> Result<()> {
        for kind in ["page", "workers_routes", "tunnel_config"] {
            let target = EdgeTarget::new(kind, 31).ok_or("missing_target")?;
            let encoded = serde_json::to_vec(&target).map_err(|_| "encode")?;
            assert_eq!(
                serde_json::from_slice::<EdgeTarget>(&encoded).ok(),
                Some(target)
            );
        }
        assert_eq!(EdgeTarget::new("manifest", 0), None);
        assert_eq!(EdgeTarget::new("https://private.test/path?query", 0), None);
        assert_eq!(EdgeTarget::new("page", 32), None);
        assert_eq!(EdgeTarget::new("page", 256), None);
        for invalid in [
            r#"{"kind":"private-identifier","position":0}"#,
            r#"{"kind":"page","position":32}"#,
            r#"{"kind":"page","position":256}"#,
            r#"{"kind":"page","position":-1}"#,
        ] {
            assert!(serde_json::from_str::<EdgeTarget>(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn upgrades_v1_databases_at_and_near_cap_with_full_event_rings()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let txt_sets = |owners, bytes| {
            let txt_tail = "41".repeat(bytes);
            (0..owners)
                .map(|owner| {
                    let values = (0..32)
                        .map(|value| format!("\"{value:04x}{txt_tail}\""))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("\"child{owner}.example.test. TXT\": [{values}]")
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let records = txt_sets(16, 497);
        let last_records = txt_sets(6, 473);
        let snapshot_payload = |records: &str| {
            format!(
                r#"{{"validation": "unsigned", "records": {{{records}}}, "authority": {{}}, "registration_skipped": true, "registration": null, "expiry_threshold": null}}"#
            )
        };
        let large_txt = format!("\"example.test:TXT\": [\"{}\"]", "F".repeat(512_000));
        for (records, pages, last_snapshot) in [
            (&large_txt, 16_237, None),
            (&records, 16_339, None),
            (
                &records,
                V1_DATABASE_PAGES,
                Some(snapshot_payload(&last_records)),
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("state.sqlite");
            let payload = snapshot_payload(records);
            let mut v1 = Connection::open(&path)?;
            seed_v1(&v1)?;
            let transaction = v1.transaction()?;
            {
                let mut snapshots =
                    transaction.prepare("INSERT INTO snapshots VALUES ('dns', ?1, 19, ?2)")?;
                for index in 0..128 {
                    snapshots
                        .execute(params![format!("domain{index}.test"), payload.as_bytes()])?;
                }
                let mut events = transaction.prepare("INSERT INTO events VALUES (?1, ?2)")?;
                for id in 1..=V1_HISTORY {
                    events.execute(params![id, V1_EVENT])?;
                }
            }
            transaction.commit()?;
            if let Some(extra) = &last_snapshot {
                v1.execute(
                    "INSERT INTO snapshots VALUES ('dns', 'one-more.test', 19, ?1)",
                    [extra.as_bytes()],
                )?;
            }
            let page_count = |db: &Connection| {
                db.pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0))
            };
            assert_eq!(page_count(&v1)?, pages);
            assert_eq!(
                v1.pragma_query_value(None, "freelist_count", |row| row.get::<_, i64>(0))?,
                0
            );
            let history_before = serde_json::to_vec(&Store::findings(&path)?)?;
            let pending_before = serde_json::to_vec(&Store::pending(&path)?)?;
            assert_eq!(schema_version(&v1)?, 1);
            drop(v1);

            let store = Store::open(&path)?;
            let review = &Store::pending(&path)?[0];
            assert_eq!(
                (review.latest_revision, review.acknowledged_through),
                (10, 5)
            );
            assert_eq!(review.gaps[0].reason, GapReason::Legacy);
            assert!(review.revisions.is_empty());
            {
                let database = store.connection.lock().map_err(|_| "fixture_lock")?;
                assert_eq!(schema_version(&database)?, 2);
                let cap: i64 =
                    database.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
                assert_eq!(cap, MAX_DATABASE_PAGES);
                assert_eq!(page_count(&database)?, pages + 1);
                let snapshots: i64 = database.query_row(
                    "SELECT count(*) FROM snapshots WHERE revision = 19 AND payload = ?1",
                    [payload.as_bytes()],
                    |row| row.get(0),
                )?;
                assert_eq!(snapshots, 128);
                let events = database.query_row(
                    "SELECT count(*), min(id), max(id) FROM events WHERE payload = ?1",
                    [V1_EVENT],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )?;
                assert_eq!(events, (V1_HISTORY, 1, V1_HISTORY));
                let integrity: String =
                    database.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
                assert_eq!(integrity, "ok");
            }
            drop(store);
            let reopened = Store::open(&path)?;
            assert_eq!(serde_json::to_vec(&reopened.events()?)?, history_before);
            assert_eq!(serde_json::to_vec(&Store::pending(&path)?)?, pending_before);
            if let Some(extra) = last_snapshot {
                check_full_upgrade_and_runtime_limit(&path, &reopened, &extra)?;
            }
        }
        Ok(())
    }

    fn check_full_upgrade_and_runtime_limit(
        path: &Path,
        store: &Store,
        payload: &str,
    ) -> std::result::Result<(), Box<dyn std::error::Error>> {
        let host = "one-more.test";
        let read_snapshot = || store.snapshot::<serde_json::Value>(Check::Dns, host);
        let original = (Some(19), Some(serde_json::from_str(payload)?));
        assert_eq!(read_snapshot()?, original);

        let findings = [Finding::new("dns_record_sets_changed", 1, true)];
        store
            .record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: Some(host),
                at: 2,
                previous: None,
                snapshot: None,
                findings: &findings,
                errors: &[],
            })
            .recorded?;
        let pending = &Store::pending(path)?[0];
        assert_eq!(
            (pending.latest_revision, pending.acknowledged_through),
            (11, 5)
        );
        assert_eq!(pending.gaps[0].range, RevisionRange { first: 6, last: 10 });
        assert_eq!(pending.revisions[0].evidence.findings, findings);
        let events = store.events()?;
        // The V2 ring can append without evicting any of the legacy evidence.
        assert_eq!(events.len(), V1_HISTORY as usize + 1);
        assert_eq!(events[0].drift_revision, Some(11));

        let too_large_for_database = "A".repeat(MAX_PAYLOAD - 2);
        assert_eq!(
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some(host),
                    at: 3,
                    previous: Some(19),
                    snapshot: Some(&too_large_for_database),
                    findings: &findings,
                    errors: &[],
                })
                .recorded,
            Err("state_snapshot_write")
        );
        assert_eq!(read_snapshot()?, original);
        let after = &Store::pending(path)?[0];
        assert_eq!(after.latest_revision, 12);
        assert_eq!(after.acknowledged_through, pending.acknowledged_through);
        assert_eq!(after.revisions.len(), 2);
        assert_eq!(
            serde_json::to_vec(&after.revisions[0])?,
            serde_json::to_vec(&pending.revisions[0])?
        );
        assert_eq!(after.revisions[1].evidence.findings, findings);
        let after_events = store.events()?;
        assert_eq!(after_events.len(), events.len() + 1);
        assert!(after_events[0].coverage_error);
        assert_eq!(after_events[0].finding.code, "state_snapshot_write");
        assert_eq!(after_events[0].drift_revision, Some(12));
        assert_eq!(
            serde_json::to_vec(&after_events[1..])?,
            serde_json::to_vec(&events)?
        );
        let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
        let pages: i64 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
        let limit: i64 = connection.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
        let integrity: String =
            connection.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
        assert_eq!(limit, MAX_DATABASE_PAGES);
        assert!(pages <= limit);
        assert_eq!(integrity, "ok");
        Ok(())
    }

    #[test]
    fn upgrade_fits_small_pages_with_auto_vacuum_metadata()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut v1 = Connection::open_in_memory()?;
        v1.execute_batch("PRAGMA page_size = 512; PRAGMA auto_vacuum = FULL;")?;
        v1.execute_batch(SCHEMA_V1)?;
        v1.pragma_update(None, "user_version", 1)?;
        for check in LATCHED_CHECKS {
            v1.execute(
                "INSERT INTO drift VALUES (?1, ?2, ?3)",
                params![check.name(), i64::MAX, i64::MAX - 1],
            )?;
        }
        let mut event = br#"{"check":"ct","host":"a.test","at":1,"finding":{"code":"ct_caa_mismatch","count":1,"drift":true},"coverage_error":false,"drift_revision":1}"#.to_vec();
        assert!(event.len() <= 140);
        event.resize(140, b' ');
        v1.execute(
            "WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?2)
             INSERT INTO events SELECT ?3 - ?2 + id, ?1 FROM ids",
            params![event, V1_HISTORY, i64::MAX],
        )?;
        let before: i64 = v1.pragma_query_value(None, "page_count", |row| row.get(0))?;
        assert_eq!(before, 722);
        let capped = before + (MAX_DATABASE_PAGES - V1_DATABASE_PAGES);
        v1.pragma_update(None, "max_page_count", capped)?;
        setup_schema(&mut v1)?;
        let after: i64 = v1.pragma_query_value(None, "page_count", |row| row.get(0))?;
        assert_eq!(after, capped);
        assert_eq!(read_events(&v1, 2)?.len(), V1_HISTORY as usize);
        Ok(())
    }

    #[test]
    fn file_above_runtime_page_cap_is_readable_but_refuses_writers()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut database = Connection::open(&path)?;
        database.pragma_update(None, "page_size", 512)?;
        setup_schema(&mut database)?;
        database.execute_batch("CREATE TABLE padding(payload BLOB);")?;
        database.execute(
            "INSERT INTO padding VALUES (zeroblob(?1))",
            [MAX_DATABASE_PAGES * 512],
        )?;
        let pages: i64 = database.pragma_query_value(None, "page_count", |row| row.get(0))?;
        assert!(pages > MAX_DATABASE_PAGES);
        drop(database);

        assert_eq!(Store::open(&path).err(), Some("state_storage_limit"));
        assert_eq!(
            Store::open_for_acknowledgment(&path).err(),
            Some("state_storage_limit")
        );
        assert!(Store::findings(&path)?.is_empty());
        assert_eq!(Store::pending(&path)?[0].latest_revision, 0);
        Ok(())
    }

    #[test]
    fn failed_upgrade_at_sqlite_page_limit_preserves_legacy_database()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut legacy = Connection::open(&path)?;
        seed_v1(&legacy)?;
        legacy.execute("INSERT INTO events VALUES (7, ?1)", [V1_EVENT])?;
        let before = std::fs::read(&path)?;
        let pages: i64 = legacy.pragma_query_value(None, "page_count", |row| row.get(0))?;
        legacy.pragma_update(None, "max_page_count", pages)?;
        assert_eq!(setup_schema(&mut legacy), Err("state_upgrade_storage_full"));
        assert_eq!(schema_version(&legacy)?, 1);
        assert_eq!(std::fs::read(&path)?, before);
        assert_eq!(read_events(&legacy, 1)?.len(), 1);
        drop(legacy);

        assert_eq!(Store::open(&path)?.events()?.len(), 1);
        assert_eq!(Store::pending(&path)?[0].latest_revision, 10);
        Ok(())
    }

    #[test]
    fn upgrade_rejects_an_overfull_v1_ring_without_losing_events()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let mut legacy = Connection::open_in_memory()?;
        seed_v1(&legacy)?;
        legacy.execute(
            "WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?2)
             INSERT INTO events SELECT id, ?1 FROM ids",
            params![V1_EVENT, V1_HISTORY + 1],
        )?;
        assert_eq!(setup_schema(&mut legacy), Err("state_upgrade_event_limit"));
        assert_eq!(schema_version(&legacy)?, 1);
        assert_eq!(
            legacy.query_row("SELECT count(*) FROM events", [], |row| row
                .get::<_, i64>(0))?,
            V1_HISTORY + 1
        );
        Ok(())
    }

    #[test]
    fn journal_rollover_at_sqlite_page_limit_is_atomic()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let page_size = 512;
        let mut seed = Connection::open(&path)?;
        seed.pragma_update(None, "page_size", page_size)?;
        setup_schema(&mut seed)?;
        drop(seed);

        let store = Store::open(&path)?;
        let host = "rollover.test";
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
        let sticky = [Finding::new("dns_record_sets_changed", 1, true)];
        store.record_poll(update(1, &sticky)).recorded?;
        store.acknowledge(Check::Dns, 1)?;
        store.record_poll(update(2, &sticky)).recorded?;

        let journal_finding = |sequence, details| {
            let mut finding = Finding::new("dns_authority_ttl_changed", sequence, false);
            for index in 0..details {
                finding.add_detail(crate::report::Evidence::TtlChange {
                    server: format!("ns{index}.rollover.test"),
                    owner: "zone.rollover.test".to_owned(),
                    record_type: "AAAA".to_owned(),
                    before: vec![300, 600, 900],
                    after: vec![60, 120, 300],
                });
            }
            finding
        };
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let mut payload = serde_json::to_vec(&Event {
                target: None,
                check: Check::Dns.name().to_owned(),
                host: Some(host.to_owned()),
                at: 2,
                drift_revision: None,
                finding: journal_finding(1, 10),
                coverage_error: false,
            })?;
            // Trailing JSON whitespace fixes packed record size independent of
            // optional fixture evidence fields. The old rows must release
            // enough pages for the bounded replacement batch.
            let seed_event_bytes = 1700;
            assert!(payload.len() <= seed_event_bytes && seed_event_bytes <= MAX_EVENT_BYTES);
            payload.resize(seed_event_bytes, b' ');
            connection.execute(
                "WITH RECURSIVE ids(id) AS (VALUES(3) UNION ALL SELECT id + 1 FROM ids WHERE id < ?2)
                 INSERT INTO events SELECT id, ?1 FROM ids",
                params![payload, HISTORY],
            ).map_err(|error| format!("seed {}-byte events: {error}", payload.len()))?;
            connection.execute_batch(&format!(
                "CREATE TABLE padding(payload BLOB);
                 CREATE TRIGGER reject_second_replacement BEFORE INSERT ON events
                 WHEN NEW.id = {} BEGIN SELECT RAISE(ABORT, 'fixture rollback'); END;",
                HISTORY + 2
            ))?;
            let pages =
                || connection.pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0));
            let spare = MAX_DATABASE_PAGES - pages()?;
            assert!(spare > 8);
            // Overflow pages carry four fewer bytes than the page size. Leave
            // room for the row header and finish with a strictly bounded loop.
            connection
                .execute(
                    "INSERT INTO padding VALUES (zeroblob(?1))",
                    [(spare - 8) * (page_size - 4)],
                )
                .map_err(|error| format!("seed bulk padding with {spare} spare pages: {error}"))?;
            for bytes in [page_size, 64] {
                for _ in 0..64 {
                    if pages()? == MAX_DATABASE_PAGES {
                        break;
                    }
                    match connection.execute("INSERT INTO padding VALUES (zeroblob(?1))", [bytes]) {
                        Ok(_) => {}
                        Err(error) if error.sqlite_error_code() == Some(ErrorCode::DiskFull) => {
                            break;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            assert_eq!(pages()?, MAX_DATABASE_PAGES);
            assert_eq!(
                connection
                    .pragma_query_value(None, "freelist_count", |row| row.get::<_, i64>(0))?,
                0
            );
        }

        let before = serde_json::to_vec(&store.events()?)?;
        let pending_before = serde_json::to_vec(&Store::pending(&path)?)?;
        let replacements: Vec<_> = (10..26)
            .map(|sequence| journal_finding(sequence, 8))
            .collect();
        {
            let mut connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let outcome =
                Store::write_update(&mut connection, &update(3, &replacements), None, None);
            assert!(matches!(
                outcome,
                Err(WriteFailure {
                    code: "state_event_write",
                    ..
                })
            ));
            // The first insert succeeded before the fixture aborted the second.
            // SQLite retains this connection-local value even after rollback.
            assert_eq!(connection.last_insert_rowid(), HISTORY + 1);
        }
        assert_eq!(serde_json::to_vec(&store.events()?)?, before);
        assert_eq!(serde_json::to_vec(&Store::pending(&path)?)?, pending_before);
        assert!(
            store
                .drift(Check::Dns)?
                .is_some_and(|drift| drift.pending && drift.revision == Some(2))
        );

        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            connection.execute_batch("DROP TRIGGER reject_second_replacement")?;
        }
        let rollover = store.record_poll(update(4, &replacements));
        assert_eq!(rollover, PollOutcome::from_write(Ok(())));
        let events = store.events()?;
        assert_eq!(events.len(), HISTORY as usize);
        for (event, expected) in events.iter().zip(replacements.iter().rev()) {
            assert_eq!(&event.finding, expected);
        }
        assert_eq!(serde_json::to_vec(&Store::pending(&path)?)?, pending_before);
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let bounds =
                connection.query_row("SELECT min(id), max(id) FROM events", [], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                })?;
            let added = i64::try_from(replacements.len())?;
            assert_eq!(bounds, (1 + added, HISTORY + added));
            let integrity: String =
                connection.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
            assert_eq!(integrity, "ok");
        }
        store.acknowledge(Check::Dns, 2)?;
        assert!(store.drift(Check::Dns)?.is_some_and(|drift| !drift.pending));
        Ok(())
    }

    #[test]
    fn ct_journal_limit_marks_the_exact_omission_at_first_overflow() -> Result<()> {
        let path = Path::new(":memory:");
        for extra in [0, 1] {
            let store = Store::open(path)?;
            let findings: Vec<_> = (0..HISTORY as usize + extra)
                .map(|index| {
                    let mut finding = Finding::new("ct_new_certificate", 1, true);
                    finding.certificate = Some(format!("{index:064x}"));
                    finding
                })
                .collect();
            let outcome = store.record_poll(Update::<()> {
                target: None,
                check: Check::Ct,
                host: Some("example.test"),
                at: 1,
                previous: None,
                snapshot: None,
                findings: &findings,
                errors: &[],
            });
            outcome.recorded?;
            let omitted = if extra == 0 { 0 } else { 2 };
            assert_eq!(outcome.journal_findings_omitted, omitted);
            assert_eq!(
                outcome.pending_findings_omitted,
                findings.len() - MAX_PENDING_FINDINGS
            );
            let events = store.events()?;
            assert_eq!(events.len(), HISTORY as usize);
            if extra == 0 {
                assert_eq!(events.last().map(|event| &event.finding), findings.first());
            } else {
                assert_eq!(events[0].finding.code, "ct_journal_findings_omitted");
                assert_eq!(events[0].finding.count, 2);
                assert_eq!(events.last().map(|event| &event.finding), findings.get(2));
            }
        }
        Ok(())
    }

    #[test]
    fn pending_preserves_a_change_and_reversal_after_history_eviction() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = dir.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let host = "example.test";
        let child = "dashboard.example.test";
        let mut removed = Finding::new("dns_cname_removed", 1, true);
        removed.record_name = Some(child.to_owned());
        let mut restored = Finding::new("dns_cname_changed", 1, true);
        restored.record_name = Some(child.to_owned());
        for (previous, at, snapshot, findings) in [
            (None, 1, "approved", &[][..]),
            (Some(1), 2, "absent", std::slice::from_ref(&removed)),
            (Some(2), 3, "approved", std::slice::from_ref(&restored)),
            (Some(3), 4, "approved", &[][..]),
        ] {
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some(host),
                    at,
                    previous,
                    snapshot: Some(&snapshot),
                    findings,
                    errors: &[],
                })
                .recorded?;
        }
        store
            .record_poll(Update::<()> {
                target: None,
                check: Check::Edge,
                host: None,
                at: 5,
                previous: None,
                snapshot: None,
                findings: &[],
                errors: &vec!["fixture_error"; HISTORY as usize + 1],
            })
            .recorded?;
        drop(store);
        let store = Store::open(&path)?;
        let events = store.events()?;
        assert_eq!(events.len(), HISTORY as usize);
        assert!(events.iter().all(|event| event.check == "edge"));
        assert_eq!(
            store.snapshot::<String>(Check::Dns, host)?,
            (Some(4), Some("approved".to_owned()))
        );

        let review = &Store::pending(&path)?[0];
        assert_eq!(review.acknowledged_through, 0);
        assert_eq!(review.latest_revision, 2);
        assert_eq!(
            review.pending_range,
            Some(RevisionRange { first: 1, last: 2 })
        );
        assert!(review.gaps.is_empty());
        assert_eq!(review.revisions.len(), 2);
        for (index, finding) in [removed, restored].into_iter().enumerate() {
            let revision = &review.revisions[index];
            assert_eq!(revision.revision, index as i64 + 1);
            assert_eq!(revision.evidence.at, index as i64 + 2);
            assert_eq!(revision.evidence.host, host);
            assert_eq!(revision.evidence.findings, [finding]);
            assert_eq!(revision.evidence.omitted_findings, 0);
        }
        Ok(())
    }

    #[test]
    fn repeated_drift_preserves_other_hosts_and_restarts_after_acknowledgment() -> Result<()> {
        let directory = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let host_a = "a.example.test";
        let host_b = "b.example.test";
        let condition_a = [Finding::new("rdap_approval_mismatch", 1, true)];
        let condition_b = [Finding::new("dns_record_sets_changed", 1, true)];
        let record = |host, at, findings| {
            let (previous, _) = store.snapshot::<String>(Check::Dns, host)?;
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some(host),
                    at,
                    previous,
                    snapshot: Some(&"observed"),
                    findings,
                    errors: &[],
                })
                .recorded
        };
        record(host_b, 1, &condition_b)?;
        for at in 2..=66 {
            record(host_a, at, &condition_a)?;
        }
        let review = &Store::pending(&path)?[0];
        assert!(review.gaps.is_empty());
        assert_eq!(review.latest_revision, 2);
        assert_eq!(review.revisions.len(), 2);
        assert_eq!(review.revisions[0].evidence.host, host_b);
        assert_eq!(review.revisions[1].evidence.host, host_a);
        assert_eq!(review.revisions[1].evidence.at, 2);
        let events = store.events()?;
        assert_eq!(events.len(), 66);
        for event in &events[..65] {
            assert_eq!(event.host.as_deref(), Some(host_a));
            assert_eq!(event.drift_revision, Some(2));
        }
        record(host_b, 67, &condition_b)?;
        assert_eq!(store.events()?[0].drift_revision, Some(1));

        store.acknowledge(Check::Dns, 2)?;
        for at in 68..=70 {
            record(host_a, at, &condition_a)?;
        }
        let review = &Store::pending(&path)?[0];
        assert_eq!(review.acknowledged_through, 2);
        assert_eq!(review.latest_revision, 3);
        assert_eq!(review.revisions.len(), 1);
        assert_eq!(review.revisions[0].evidence.at, 68);
        assert_eq!(store.events()?[0].drift_revision, Some(3));
        Ok(())
    }

    #[test]
    fn a_return_to_older_evidence_creates_a_revision() -> Result<()> {
        let directory = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        for (at, code) in [
            (1, "dnssec_validation_failed"),
            (2, "rdap_approval_mismatch"),
            (3, "dnssec_validation_failed"),
        ] {
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some("example.test"),
                    at,
                    previous: (at > 1).then_some(at - 1),
                    snapshot: Some(&"observed"),
                    findings: &[Finding::new(code, 1, true)],
                    errors: &[],
                })
                .recorded?;
        }
        let review = &Store::pending(&path)?[0];
        assert_eq!(review.latest_revision, 3);
        assert_eq!(review.revisions.len(), 3);
        assert_eq!(
            review.revisions[0].evidence.findings,
            review.revisions[2].evidence.findings
        );
        assert_ne!(
            review.revisions[1].evidence.findings,
            review.revisions[2].evidence.findings
        );
        Ok(())
    }

    #[test]
    fn equal_findings_for_a_new_snapshot_invalidate_the_previous_acknowledgment() -> Result<()> {
        let directory = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let findings = [Finding::new("dns_record_sets_changed", 1, true)];
        let record = |previous, snapshot, findings, at| {
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some("example.test"),
                    at,
                    previous,
                    snapshot: Some(snapshot),
                    findings,
                    errors: &[],
                })
                .recorded
        };
        record(None, &"A", &[], 1)?;
        record(Some(1), &"B", &findings, 2)?;
        assert_eq!(Store::pending(&path)?[0].latest_revision, 1);
        record(Some(2), &"C", &findings, 3)?;
        assert_eq!(Store::pending(&path)?[0].latest_revision, 2);
        assert_eq!(
            store.acknowledge(Check::Dns, 1),
            Err("state_drift_revision_changed")
        );

        record(Some(3), &"C", &findings, 4)?;
        let review = &Store::pending(&path)?[0];
        assert_eq!(review.latest_revision, 2);
        assert_eq!(review.revisions[1].evidence.at, 3);
        assert_eq!(store.events()?[0].drift_revision, Some(2));
        Ok(())
    }

    #[test]
    fn snapshotless_polls_reject_a_stale_acknowledgment() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        let record = |previous, snapshot, findings, at| {
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some("example.test"),
                    at,
                    previous,
                    snapshot,
                    findings,
                    errors: &[],
                })
                .recorded
        };
        record(None, Some(&"A"), &[], 1)?;
        for (at, expected) in [(2, 1), (3, 2)] {
            record(Some(1), None, &findings, at)?;
            assert_eq!(
                store.drift(Check::Dns)?.and_then(|drift| drift.revision),
                Some(expected)
            );
        }
        assert_eq!(
            store.acknowledge(Check::Dns, 1),
            Err("state_drift_revision_changed")
        );
        assert_eq!(
            store.snapshot::<String>(Check::Dns, "example.test")?,
            (Some(1), Some("A".to_owned()))
        );
        Ok(())
    }

    #[test]
    fn snapshot_encoding_failures_do_not_reuse_revisions() -> Result<()> {
        struct Unencodable;
        impl Serialize for Unencodable {
            fn serialize<S: serde::Serializer>(
                &self,
                _serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("fixture_encode"))
            }
        }

        let store = Store::open(Path::new(":memory:"))?;
        let findings = [Finding::new("dns_record_sets_changed", 1, true)];
        for at in 1..=2 {
            assert_eq!(
                store.record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some("example.test"),
                    at,
                    previous: None,
                    snapshot: Some(&Unencodable),
                    findings: &findings,
                    errors: &[],
                }),
                PollOutcome::from_write(Err("state_snapshot_encode")),
            );
            assert_eq!(
                store.drift(Check::Dns)?.and_then(|drift| drift.revision),
                Some(at)
            );
        }
        Ok(())
    }

    #[test]
    fn snapshot_retry_reuses_the_revision_raised_by_the_fallback() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let finding = [Finding::new("dns_record_sets_changed", 1, true)];
        let update = |previous, at| Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at,
            previous,
            snapshot: Some(&"B"),
            findings: &finding,
            errors: &[],
        };
        assert_eq!(
            store.record_poll(update(Some(1), 1)).recorded,
            Err("state_snapshot_conflict_or_limit")
        );
        assert_eq!(
            store.drift(Check::Dns)?.and_then(|drift| drift.revision),
            Some(1)
        );
        store.record_poll(update(None, 2)).recorded?;
        assert_eq!(
            store.drift(Check::Dns)?.and_then(|drift| drift.revision),
            Some(1)
        );
        assert_eq!(store.events()?[0].drift_revision, Some(1));
        assert_eq!(
            store
                .snapshot::<String>(Check::Dns, "example.test")?
                .1
                .as_deref(),
            Some("B")
        );
        Ok(())
    }

    #[test]
    fn a_pending_revision_without_a_basis_is_replaced_once() -> Result<()> {
        let directory = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let findings = [Finding::new("rdap_approval_mismatch", 1, true)];
        let update = |previous, at| Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at,
            previous,
            snapshot: Some(&"observed"),
            findings: &findings,
            errors: &[],
        };
        store.record_poll(update(None, 1)).recorded?;
        let mut legacy = Store::pending(&path)?
            .remove(0)
            .revisions
            .remove(0)
            .evidence;
        legacy.basis = None;
        let payload = serde_json::to_vec(&legacy).map_err(|_| "fixture_encode")?;
        store
            .connection
            .lock()
            .map_err(|_| "fixture_lock")?
            .execute("UPDATE pending_revisions SET payload = ?1", [payload])
            .map_err(|_| "fixture_write")?;
        drop(store);
        let store = Store::open(&path)?;
        store.record_poll(update(Some(1), 2)).recorded?;
        store.record_poll(update(Some(2), 3)).recorded?;
        let review = &Store::pending(&path)?[0];
        assert_eq!(review.latest_revision, 2);
        assert_eq!(review.revisions.len(), 2);
        assert!(review.revisions[0].evidence.basis.is_none());
        assert!(review.revisions[1].evidence.basis.is_some());
        assert_eq!(review.revisions[1].evidence.at, 2);
        Ok(())
    }

    #[test]
    fn unreadable_or_missing_pending_row_stops_matching()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for (case, edit, read_error) in [
            (
                "malformed",
                "UPDATE pending_revisions SET payload = x'7b' WHERE revision = 2",
                "state_pending_invalid",
            ),
            (
                "oversized",
                "UPDATE pending_revisions SET payload = zeroblob(?1) WHERE revision = 2",
                "state_pending_read",
            ),
            (
                "missing",
                "DELETE FROM pending_revisions WHERE revision = 2",
                "state_pending_revision_range",
            ),
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("state.sqlite");
            let store = Store::open(&path)?;
            let findings = [Finding::new("dns_record_sets_changed", 1, true)];
            let update = |host, previous, at| Update {
                target: None,
                check: Check::Dns,
                host: Some(host),
                at,
                previous,
                snapshot: Some(&"observed"),
                findings: &findings,
                errors: &[],
            };
            let earlier = "earlier.example.test";
            store.record_poll(update(earlier, None, 1)).recorded?;
            store
                .record_poll(update("second.example.test", None, 2))
                .recorded?;
            store
                .record_poll(update("third.example.test", None, 3))
                .recorded?;

            let editor = Connection::open(&path)?;
            editor.execute_batch("PRAGMA ignore_check_constraints = ON")?;
            let changed = if case == "oversized" {
                editor.execute(edit, [(MAX_PENDING_BYTES + 1) as i64])?
            } else {
                editor.execute(edit, [])?
            };
            assert_eq!(changed, 1, "{case}");
            assert_eq!(Store::pending(&path).err(), Some(read_error), "{case}");
            assert_eq!(
                store.record_poll(update(earlier, Some(1), 4)),
                PollOutcome::from_write(Ok(())),
                "{case}"
            );
            assert_eq!(store.events()?[0].drift_revision, Some(4), "{case}");
            assert_eq!(
                store.drift(Check::Dns)?.and_then(|drift| drift.revision),
                Some(4),
                "{case}"
            );
            assert_eq!(Store::pending(&path).err(), Some(read_error), "{case}");
        }
        Ok(())
    }

    #[test]
    fn invalid_drift_position_rejects_reads_and_defers_sticky_writes()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        for (revision, acknowledged) in [(1, 2), (0, 0)] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("state.sqlite");
            let store = Store::open(&path)?;
            let editor = Connection::open(&path)?;
            editor.execute_batch("PRAGMA ignore_check_constraints = ON")?;
            assert_eq!(
                editor.execute(
                    "INSERT INTO drift(check_name, revision, acknowledged) VALUES ('dns', ?1, ?2)",
                    params![revision, acknowledged],
                )?,
                1
            );

            assert_eq!(store.drift(Check::Dns).err(), Some("state_drift_invalid"));
            assert_eq!(Store::pending(&path).err(), Some("state_drift_invalid"));
            assert_eq!(
                store.record_poll(timed_update(&findings)),
                PollOutcome::from_write(Err("state_drift_invalid"))
            );
            let deferred = store.drift(Check::Dns)?.ok_or("missing_deferred_latch")?;
            assert!(deferred.pending);
            assert_eq!(deferred.revision, None);
            assert!(store.events()?.is_empty());
            assert_eq!(
                store.snapshot::<i64>(Check::Dns, "example.test")?,
                (None, None)
            );
        }
        Ok(())
    }

    #[test]
    fn unavailable_connection_defers_the_observation() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(_guard) = store.connection.lock() {
                std::panic::resume_unwind(Box::new("fixture poison"));
            }
        }));
        assert!(poisoned.is_err());
        assert!(store.connection.is_poisoned());

        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        assert_eq!(
            store.record_poll(timed_update(&findings)),
            PollOutcome::from_write(Err("state_lock"))
        );
        let deferred = store.drift(Check::Dns)?.ok_or("missing_deferred_latch")?;
        assert!(deferred.pending);
        assert_eq!(deferred.revision, None);
        let queue = store.deferred.lock().map_err(|_| "fixture_lock")?;
        let entries = queue.get(&Check::Dns).ok_or("missing_deferred_latch")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].evidence.findings, findings);
        Ok(())
    }

    #[test]
    fn invalid_pending_evidence_is_rejected_by_readers_and_ends_matching()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let valid = Finding::new("dns_record_sets_changed", 1, true);
        let not_sticky = Finding::new("dns_record_sets_changed", 1, false);
        for (case, host, invalid_findings) in [
            ("host", "bad host", vec![valid.clone()]),
            ("empty", "other.example.test", vec![]),
            (
                "count",
                "other.example.test",
                vec![valid.clone(); MAX_PENDING_FINDINGS + 1],
            ),
            ("sticky", "other.example.test", vec![not_sticky]),
        ] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("state.sqlite");
            let store = Store::open(&path)?;
            let update = |host, previous| Update {
                target: None,
                check: Check::Dns,
                host: Some(host),
                at: 1,
                previous,
                snapshot: Some(&42),
                findings: std::slice::from_ref(&valid),
                errors: &[],
            };
            let earlier = "earlier.example.test";
            store.record_poll(update(earlier, None)).recorded?;
            store
                .record_poll(update("other.example.test", None))
                .recorded?;
            let invalid = RevisionEvidence {
                host: host.to_owned(),
                at: 1,
                findings: invalid_findings,
                omitted_findings: 0,
                basis: None,
            };
            {
                let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
                assert_eq!(
                    connection.execute(
                        "UPDATE pending_revisions SET payload = ?1 WHERE revision = 2",
                        [serde_json::to_vec(&invalid)?],
                    )?,
                    1
                );
            }
            assert_eq!(
                Store::pending(&path).err(),
                Some("state_pending_invalid"),
                "{case}"
            );
            assert_eq!(
                store.record_poll(update(earlier, Some(1))),
                PollOutcome::from_write(Ok(())),
                "{case}"
            );
            assert_eq!(store.events()?[0].drift_revision, Some(3), "{case}");
            assert_eq!(
                store.drift(Check::Dns)?.and_then(|drift| drift.revision),
                Some(3),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_sticky_hosts_are_rejected_without_deferral() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        for (host, code) in [
            (None, "state_pending_host_missing"),
            (Some("bad host"), "state_pending_host_invalid"),
        ] {
            assert_eq!(
                store.record_poll(Update::<()> {
                    target: None,
                    check: Check::Dns,
                    host,
                    at: 1,
                    previous: None,
                    snapshot: None,
                    findings: &findings,
                    errors: &[],
                }),
                PollOutcome::from_write(Err(code))
            );
            assert!(
                store
                    .deferred
                    .lock()
                    .map_err(|_| "fixture_lock")?
                    .is_empty()
            );
            assert!(store.drift(Check::Dns)?.is_none());
            assert!(store.events()?.is_empty());
        }
        Ok(())
    }

    fn queue_fixture_hosts(store: &Store, host_count: usize) -> Vec<String> {
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        let mut accepted = Vec::new();
        for index in 0..host_count {
            let host = format!("host-{index}.example.test");
            let outcome = store.record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: Some(&host),
                at: index as i64,
                previous: None,
                snapshot: None,
                findings: &findings,
                errors: &[],
            });
            assert_eq!(outcome.flush_error, None);
            match index {
                0..MAX_DOMAINS => {
                    assert_eq!(outcome.recorded, Err("state_transaction"));
                    accepted.push(host);
                }
                _ => assert_eq!(outcome.recorded, Err("state_deferred_limit")),
            }
        }
        accepted
    }

    #[test]
    fn a_check_queues_32_distinct_hosts() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN IMMEDIATE")?;
        let expected = queue_fixture_hosts(&store, 32);
        {
            let queue = store.deferred.lock().map_err(|_| "fixture_lock")?;
            let entries = queue.get(&Check::Dns).ok_or("missing_deferred_latches")?;
            let hosts: Vec<_> = entries.iter().map(|latch| &latch.evidence.host).collect();
            assert_eq!(hosts.len(), 32);
            assert!(hosts.into_iter().eq(&expected));
        }
        Ok(())
    }

    #[test]
    fn rejecting_host_33_preserves_all_queued_latches()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN IMMEDIATE")?;
        let expected = queue_fixture_hosts(&store, 33);
        assert_eq!(expected.len(), 32);
        lock.execute_batch("ROLLBACK")?;

        assert_eq!(
            store.record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: None,
                at: 34,
                previous: None,
                snapshot: None,
                findings: &[],
                errors: &[],
            }),
            PollOutcome::from_write(Ok(()))
        );
        let pending = &Store::pending(&path)?[0];
        assert!(
            pending
                .revisions
                .iter()
                .map(|revision| &revision.evidence.host)
                .eq(&expected)
        );
        assert!(
            store
                .deferred
                .lock()
                .map_err(|_| "fixture_lock")?
                .is_empty()
        );
        Ok(())
    }

    fn timed_update(findings: &[Finding]) -> Update<'_, i64> {
        Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at: 1,
            previous: None,
            snapshot: Some(&42),
            findings,
            errors: &[],
        }
    }

    #[test]
    fn held_lock_consumes_exactly_one_busy_budget()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let budget = BUSY_RETRY * 2 + Duration::from_millis(1);
        store.set_busy_timeout(budget)?;
        let clock = Arc::new(SimulatedBusyTime::new(None));
        store.simulated_busy_time = Some(clock.clone());
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;

        assert_eq!(
            store.record_poll(timed_update(&[])),
            PollOutcome::from_write(Err("state_transaction"))
        );
        assert_eq!(clock.elapsed(), budget);
        assert_eq!(clock.waits.load(Ordering::Relaxed), 3);
        Ok(())
    }

    fn release_writer_during_wait(writer: Connection) -> Arc<SimulatedBusyTime> {
        let writer = Mutex::new(Some(writer));
        Arc::new(SimulatedBusyTime::new(Some(Box::new(move || {
            if let Ok(mut writer) = writer.lock() {
                drop(writer.take());
            }
        }))))
    }

    #[test]
    fn early_lock_release_is_retried_after_one_interval()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let clock = release_writer_during_wait(writer);
        store.simulated_busy_time = Some(clock.clone());

        assert_eq!(
            store.record_poll(timed_update(&[])),
            PollOutcome::from_write(Ok(()))
        );
        assert_eq!(clock.elapsed(), BUSY_RETRY);
        assert_eq!(clock.waits.load(Ordering::Relaxed), 1);
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test")?,
            (Some(1), Some(42))
        );
        Ok(())
    }

    #[test]
    fn lock_released_during_final_interval_is_retried()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let budget = BUSY_RETRY;
        store.set_busy_timeout(budget)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let clock = release_writer_during_wait(writer);
        store.simulated_busy_time = Some(clock.clone());

        assert_eq!(
            store.record_poll(timed_update(&[])),
            PollOutcome::from_write(Ok(()))
        );
        assert_eq!(clock.elapsed(), budget);
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test")?,
            (Some(1), Some(42))
        );
        Ok(())
    }

    #[test]
    fn read_after_poll_uses_restored_busy_timeout()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let budget = Duration::from_millis(25);
        store.set_busy_timeout(budget)?;
        let clock = Arc::new(SimulatedBusyTime::new(None));
        store.simulated_busy_time = Some(clock.clone());
        assert_eq!(
            store.record_poll(timed_update(&[])),
            PollOutcome::from_write(Ok(()))
        );
        clock.advance(budget);

        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN EXCLUSIVE")?;
        let started = Instant::now();
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test"),
            Err("state_snapshot_read")
        );
        assert!(started.elapsed() >= budget);
        // The read used SQLite's timeout without invoking the poll handler.
        assert_eq!(store.busy_attempts.load(Ordering::Relaxed), 0);
        writer.execute_batch("ROLLBACK")?;
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test")?,
            (Some(1), Some(42))
        );
        Ok(())
    }

    #[test]
    fn default_busy_budget_retries_after_the_writer_releases_the_lock()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let writer = Mutex::new(Some(writer));
        store.on_busy = Some(Arc::new(move |_| {
            if let Ok(mut writer) = writer.lock() {
                drop(writer.take());
            }
        }));

        let started = Instant::now();
        assert_eq!(
            store.record_poll(timed_update(&[])),
            PollOutcome::from_write(Ok(()))
        );
        assert!(started.elapsed() >= BUSY_RETRY);
        assert_eq!(store.busy_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test")?,
            (Some(1), Some(42))
        );
        Ok(())
    }

    #[test]
    fn writer_held_past_the_busy_budget_defers_the_observation()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let budget = Duration::from_millis(25);
        store.set_busy_timeout(budget)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];

        let started = Instant::now();
        assert_eq!(
            store.record_poll(timed_update(&findings)),
            PollOutcome::from_write(Err("state_transaction"))
        );
        assert!(started.elapsed() >= budget);
        assert_eq!(store.busy_attempts.load(Ordering::Relaxed), 1);
        let drift = store.drift(Check::Dns)?.ok_or("missing_deferred_latch")?;
        assert!(drift.pending);
        assert_eq!(drift.revision, None);
        assert!(Store::findings(&path)?.is_empty());
        Ok(())
    }

    #[test]
    fn busy_begin_and_commit_use_the_same_deadline_and_roll_back()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        let budget = Duration::from_millis(100);
        store.set_busy_timeout(budget)?;
        let reader = Connection::open(&path)?;
        reader.execute_batch("BEGIN; SELECT count(*) FROM snapshots;")?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let writer = Mutex::new(Some(writer));
        let deadlines = Arc::new(Mutex::new(Vec::new()));
        let observed = deadlines.clone();
        store.on_busy = Some(Arc::new(move |deadline| {
            if let Ok(mut deadlines) = observed.lock() {
                deadlines.push(deadline);
            }
            if let Ok(mut writer) = writer.lock() {
                drop(writer.take());
            }
        }));
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];

        let started = Instant::now();
        assert_eq!(
            store.record_poll(timed_update(&findings)),
            PollOutcome::from_write(Err("state_commit"))
        );
        assert!(started.elapsed() >= budget);
        let deadlines = deadlines.lock().map_err(|_| "fixture_lock")?;
        assert_eq!(deadlines.len(), 2);
        assert_eq!(deadlines[0], deadlines[1]);
        let drift = store.drift(Check::Dns)?.ok_or("missing_deferred_latch")?;
        assert!(drift.pending);
        assert_eq!(drift.revision, None);

        reader.execute_batch("ROLLBACK")?;
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test")?,
            (None, None)
        );
        assert!(Store::findings(&path)?.is_empty());
        let pending = &Store::pending(&path)?[0];
        assert!(pending.revisions.is_empty());
        let queue = store.deferred.lock().map_err(|_| "fixture_lock")?;
        let entries = queue.get(&Check::Dns).ok_or("missing_deferred_latch")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].code, "state_commit");
        assert_eq!(entries[0].evidence.findings, findings);
        Ok(())
    }

    #[test]
    fn repeating_a_replaced_deferred_entry_keeps_its_omissions()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let initial = [Finding::new("dnssec_validation_failed", 1, true)];
        let replacement = [Finding::new("dns_record_sets_changed", 1, true)];
        for (at, snapshot, findings) in [
            (1, &41, &initial),
            (2, &42, &replacement),
            (3, &42, &replacement),
        ] {
            let mut update = timed_update(findings);
            update.at = at;
            update.snapshot = Some(snapshot);
            assert_eq!(
                store.record_poll(update),
                PollOutcome {
                    flush_blocked: at > 1,
                    ..PollOutcome::from_write(Err("state_transaction"))
                }
            );
        }
        writer.execute_batch("ROLLBACK")?;
        assert_eq!(
            store.record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: None,
                at: 4,
                previous: None,
                snapshot: None,
                findings: &[],
                errors: &[],
            }),
            PollOutcome {
                pending_findings_omitted: 1,
                ..PollOutcome::from_write(Ok(()))
            }
        );
        let pending = &Store::pending(&path)?[0];
        assert_eq!(pending.revisions.len(), 1);
        let evidence = &pending.revisions[0].evidence;
        assert_eq!(evidence.at, 2);
        assert_eq!(evidence.findings, replacement);
        assert_eq!(evidence.omitted_findings, 1);
        Ok(())
    }

    #[test]
    fn deferred_omission_digits_keep_evidence_within_the_byte_limit()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;

        let mut findings = [Finding::new("dns_record_sets_changed", 1, true)];
        findings[0].record_name = Some(String::new());
        let exact = RevisionEvidence {
            host: "example.test".to_owned(),
            at: 1,
            findings: findings.to_vec(),
            omitted_findings: 0,
            basis: Some(ObservationBasis {
                snapshot_sha256: Sha256::digest(b"42").into(),
            }),
        };
        findings[0].record_name =
            Some("a".repeat(MAX_PENDING_BYTES - serde_json::to_vec(&exact)?.len()));
        let earlier = vec![Finding::new("dnssec_validation_failed", 1, true); 9];
        for (index, current) in [&earlier[..], &findings, &findings].into_iter().enumerate() {
            assert_eq!(
                store.record_poll(timed_update(current)),
                PollOutcome {
                    flush_blocked: index > 0,
                    ..PollOutcome::from_write(Err("state_transaction"))
                }
            );
        }
        writer.execute_batch("ROLLBACK")?;
        assert_eq!(
            store.record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: None,
                at: 2,
                previous: None,
                snapshot: None,
                findings: &[],
                errors: &[],
            }),
            PollOutcome {
                pending_findings_omitted: 10,
                ..PollOutcome::from_write(Ok(()))
            }
        );
        let pending = &Store::pending(&path)?[0];
        assert_eq!(pending.revisions.len(), 1);
        assert!(pending.revisions[0].evidence.findings.is_empty());
        assert_eq!(pending.revisions[0].evidence.omitted_findings, 10);
        Ok(())
    }

    #[test]
    fn busy_observation_and_busy_flush_each_make_one_attempt_and_preserve_host_order()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN EXCLUSIVE")?;
        let finding = [Finding::new("dnssec_validation_failed", 1, true)];
        let hosts = ["z.example.test", "a.example.test"];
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
        for (index, host) in hosts.into_iter().enumerate() {
            assert_eq!(
                store.record_poll(update(host, index as i64, &finding)),
                PollOutcome {
                    flush_blocked: index > 0,
                    ..PollOutcome::from_write(Err("state_transaction"))
                }
            );
            assert_eq!(store.busy_attempts.load(Ordering::Relaxed), index + 1);
            assert!(store.drift(Check::Dns)?.is_some_and(|drift| drift.pending));
        }
        lock.execute_batch("ROLLBACK")?;
        assert!(Store::findings(&path)?.is_empty());
        assert_eq!(
            store.record_poll(update(hosts[0], 2, &[])),
            PollOutcome::from_write(Ok(()))
        );
        let review = &Store::pending(&path)?[0];
        assert_eq!(review.revisions.len(), 2);
        assert_eq!(review.revisions[0].evidence.host, hosts[0]);
        assert_eq!(review.revisions[1].evidence.host, hosts[1]);
        Ok(())
    }

    #[test]
    fn non_busy_deferred_failure_does_not_block_other_hosts()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let lock = Connection::open(&path)?;
        lock.execute_batch(
            "CREATE TRIGGER block_one_host BEFORE INSERT ON pending_revisions
             WHEN instr(CAST(NEW.payload AS TEXT), 'blocked.example.test') > 0
             BEGIN SELECT RAISE(ABORT, 'fixture_write'); END;
             BEGIN IMMEDIATE;",
        )?;
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        let blocked = "blocked.example.test";
        let available = "available.example.test";
        let later = "later.example.test";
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
        for (host, at) in [(blocked, 1), (available, 2), (later, 3)] {
            assert_eq!(
                store.record_poll(update(host, at, &findings)),
                PollOutcome {
                    flush_blocked: at > 1,
                    ..PollOutcome::from_write(Err("state_transaction"))
                }
            );
        }
        lock.execute_batch("ROLLBACK")?;

        // Readers allow a write transaction to begin and can block its commit.
        lock.execute_batch("BEGIN; SELECT count(*) FROM pending_revisions;")?;
        assert_eq!(
            store.record_poll(update(available, 4, &[])),
            PollOutcome {
                flush_blocked: true,
                ..PollOutcome::from_write(Err("state_pending_write"))
            }
        );
        assert_eq!(store.busy_attempts.load(Ordering::Relaxed), 4);
        lock.execute_batch("ROLLBACK")?;

        assert_eq!(
            store.record_poll(update(available, 5, &[])),
            PollOutcome {
                flush_error: Some("state_pending_write"),
                ..PollOutcome::from_write(Ok(()))
            }
        );
        let pending = &Store::pending(&path)?[0];
        assert_eq!(pending.revisions.len(), 2);
        assert_eq!(pending.revisions[0].evidence.host, available);
        assert_eq!(pending.revisions[1].evidence.host, later);
        {
            let queue = store.deferred.lock().map_err(|_| "fixture_lock")?;
            let entries = queue.get(&Check::Dns).ok_or("missing_deferred_latch")?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].evidence.host, blocked);
        }

        lock.execute_batch("DROP TRIGGER block_one_host")?;
        assert_eq!(
            store.record_poll(update(available, 6, &[])),
            PollOutcome::from_write(Ok(()))
        );
        let pending = &Store::pending(&path)?[0];
        assert_eq!(pending.revisions.len(), 3);
        assert_eq!(pending.revisions[2].evidence.host, blocked);
        Ok(())
    }

    #[test]
    fn busy_latch_retry_defers_oversized_snapshot_until_next_poll()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let lock = Connection::open(&path)?;
        lock.execute_batch("BEGIN IMMEDIATE")?;
        let host = "example.test";
        let oversized = "x".repeat(MAX_PAYLOAD - 1);
        let findings = [Finding::new("dns_record_sets_changed", 1, true)];
        let update = |at, snapshot, findings| Update {
            target: None,
            check: Check::Dns,
            host: Some(host),
            at,
            previous: None,
            snapshot,
            findings,
            errors: &[],
        };
        assert_eq!(
            store.record_poll(update(1, Some(&oversized), &findings)),
            PollOutcome::from_write(Err("state_snapshot_limit"))
        );
        assert_eq!(store.busy_attempts.load(Ordering::Relaxed), 1);
        {
            let deferred = store.deferred.lock().map_err(|_| "fixture_lock")?;
            let entries = deferred.get(&Check::Dns).ok_or("missing_deferred_latch")?;
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].code, "state_snapshot_limit");
            assert_eq!(entries[0].evidence.findings, findings);
            assert!(entries[0].evidence.basis.is_some());
        }
        let drift = store.drift(Check::Dns)?.ok_or("missing_deferred_drift")?;
        assert!(drift.pending);
        assert_eq!(drift.revision, None);

        lock.execute_batch("ROLLBACK")?;
        assert_eq!(
            store.record_poll(update(2, None, &[])),
            PollOutcome::from_write(Ok(()))
        );
        assert!(
            store
                .deferred
                .lock()
                .map_err(|_| "fixture_lock")?
                .is_empty()
        );
        let pending = &Store::pending(&path)?[0];
        assert_eq!(pending.latest_revision, 1);
        assert_eq!(pending.revisions[0].evidence.findings, findings);
        assert!(pending.revisions[0].evidence.basis.is_some());
        let event = &store.events()?[0];
        assert_eq!(event.finding.code, "state_snapshot_limit");
        assert!(event.coverage_error);
        assert_eq!(event.drift_revision, Some(1));
        assert_eq!(event.at, 1);
        Ok(())
    }

    #[test]
    fn latch_only_evidence_keeps_the_exact_byte_limit_and_omits_one_byte_over()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let small = Finding::new("dnssec_validation_failed", 1, true);
        for leading in [vec![], vec![small.clone()]] {
            for extra in [0, 1] {
                let directory = tempfile::tempdir()?;
                let path = directory.path().join("state.sqlite");
                let store = Store::open(&path)?;
                let mut large = Finding::new("dns_record_sets_changed", 1, true);
                large.record_name = Some(String::new());
                let mut findings = leading.clone();
                findings.push(large.clone());
                let exact = RevisionEvidence {
                    host: "example.test".to_owned(),
                    at: 1,
                    findings: findings.clone(),
                    omitted_findings: 0,
                    basis: Some(ObservationBasis {
                        snapshot_sha256: Sha256::digest(b"42").into(),
                    }),
                };
                let pad = MAX_PENDING_BYTES - serde_json::to_vec(&exact)?.len();
                large.record_name = Some("a".repeat(pad + extra));
                findings[leading.len()] = large;
                assert_eq!(
                    store.record_poll(timed_update(&findings)),
                    PollOutcome {
                        pending_findings_omitted: extra,
                        ..PollOutcome::from_write(Err("state_event_write"))
                    }
                );
                let pending = &Store::pending(&path)?[0];
                assert_eq!(pending.revisions.len(), 1);
                let retained = &pending.revisions[0].evidence;
                assert_eq!(retained.omitted_findings, extra);
                if extra == 0 {
                    assert_eq!(retained.findings, findings);
                    let reader = Connection::open(&path)?;
                    let bytes: i64 = reader.query_row(
                        "SELECT length(payload) FROM pending_revisions",
                        [],
                        |row| row.get(0),
                    )?;
                    assert_eq!(bytes, MAX_PENDING_BYTES as i64);
                } else {
                    assert_eq!(retained.findings, leading);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn pending_rollover_at_sqlite_page_limit_is_atomic()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let mut finding = Finding::new("ct_caa_mismatch", 1, true);
        finding.certificate = Some("ab".repeat(32));
        let evidence = |revision, count| RevisionEvidence {
            host: "rollover.test".to_owned(),
            at: revision,
            findings: vec![finding.clone(); count],
            omitted_findings: 0,
            basis: None,
        };
        {
            let mut connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let page_size: i64 =
                connection.pragma_query_value(None, "page_size", |row| row.get(0))?;
            assert_eq!(page_size, 4096);
            for revision in 1..=64 {
                Store::write_latch(
                    &mut connection,
                    Check::Ct,
                    &evidence(revision, if revision == 64 { 1 } else { 64 }),
                    "state_snapshot_limit",
                )
                .map_err(|error| error.code)?;
            }
            connection.execute_batch(
                "CREATE TABLE failure(mode TEXT);
                 INSERT INTO failure VALUES ('success');
                 CREATE TRIGGER reject_pending BEFORE INSERT ON pending_revisions
                 WHEN NEW.revision = 65 AND (SELECT mode FROM failure) = 'pending'
                 BEGIN SELECT RAISE(ABORT, 'fixture pending rollback'); END;
                 CREATE TRIGGER reject_marker BEFORE INSERT ON events
                 WHEN (SELECT mode FROM failure) = 'journal'
                 BEGIN SELECT RAISE(ABORT, 'fixture journal rollback'); END;
                 CREATE TABLE padding(payload BLOB);
                 CREATE TABLE padding_tail(payload BLOB);",
            )?;
            let pages =
                || connection.pragma_query_value(None, "page_count", |row| row.get::<_, i64>(0));
            let spare = MAX_DATABASE_PAGES - pages()?;
            assert!(spare > 8);
            connection.execute(
                "INSERT INTO padding VALUES (zeroblob(?1))",
                [(spare - 8) * (page_size - 4)],
            )?;
            for bytes in [page_size, 64] {
                for _ in 0..64 {
                    if pages()? == MAX_DATABASE_PAGES {
                        break;
                    }
                    match connection.execute("INSERT INTO padding VALUES (zeroblob(?1))", [bytes]) {
                        Ok(_) => {}
                        Err(error) if error.sqlite_error_code() == Some(ErrorCode::DiskFull) => {
                            break;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            // The main padding b-tree may need two pages to split its root.
            // An empty leaf can consume the final overflow page independently.
            if pages()? < MAX_DATABASE_PAGES {
                connection.execute(
                    "INSERT INTO padding_tail VALUES (zeroblob(?1))",
                    [page_size],
                )?;
            }
            assert_eq!(pages()?, MAX_DATABASE_PAGES);
            let free: i64 =
                connection.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
            assert_eq!(free, 0);
        }
        let before = serde_json::to_vec(&Store::pending(&path)?)?;
        let journal_before = serde_json::to_vec(&store.events()?)?;
        let replacement = evidence(65, 40);
        {
            let mut connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let transaction = connection.transaction()?;
            let error = transaction
                .execute(
                    "INSERT INTO pending_revisions VALUES ('ct', 65, ?1)",
                    [serde_json::to_vec(&replacement)?],
                )
                .err()
                .ok_or("fixture_insert_fits_without_retirement")?;
            assert_eq!(error.sqlite_error_code(), Some(ErrorCode::DiskFull));
        }
        // Abort both immediately after retirement and after the replacement
        // was inserted. Neither failure may advance drift or discard evidence.
        for (mode, expected) in [
            ("pending", "state_pending_write"),
            ("journal", "state_event_write"),
        ] {
            {
                let mut connection = store.connection.lock().map_err(|_| "fixture_lock")?;
                connection.execute("UPDATE failure SET mode = ?1", [mode])?;
                let result = Store::write_latch(
                    &mut connection,
                    Check::Ct,
                    &replacement,
                    "state_snapshot_limit",
                );
                assert_eq!(
                    result.err().map(|error| error.code),
                    Some(expected),
                    "{mode}"
                );
                assert!(connection.is_autocommit());
            }
            assert_eq!(serde_json::to_vec(&Store::pending(&path)?)?, before);
            assert_eq!(serde_json::to_vec(&store.events()?)?, journal_before);
            assert!(
                store
                    .drift(Check::Ct)?
                    .is_some_and(|drift| drift.revision == Some(64) && drift.pending)
            );
        }
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            connection.execute("UPDATE failure SET mode = 'success'", [])?;
        }
        // Exercise the real latch-only fallback, including its journal marker
        // and deferral decision. No journal row can retire in this fixture.
        let oversized = "x".repeat(MAX_PAYLOAD);
        assert_eq!(
            store.record_poll(Update {
                target: None,
                check: Check::Ct,
                host: Some(&replacement.host),
                at: 65,
                previous: None,
                snapshot: Some(&oversized),
                findings: &replacement.findings,
                errors: &[],
            }),
            PollOutcome::from_write(Err("state_snapshot_limit"))
        );
        let status = store.cached_status_sample(Check::Ct)?;
        assert_eq!(status.deferred_entries, 0);
        assert!(
            status
                .drift
                .is_some_and(|drift| drift.revision == Some(65) && drift.pending)
        );
        let review = &Store::pending(&path)?[1];
        assert_eq!(review.revisions.len(), 64);
        assert_eq!(review.revisions[0].revision, 2);
        assert_eq!(review.revisions[63].revision, 65);
        assert_eq!(review.revisions[63].evidence.findings, replacement.findings);
        // Compare the surviving payloads with the pre-rollover review.
        let before_review: serde_json::Value = serde_json::from_slice(&before)?;
        let after_review = serde_json::to_value(review)?;
        assert_eq!(
            after_review["revisions"]
                .as_array()
                .ok_or("fixture_revisions")?[..63],
            before_review[1]["revisions"]
                .as_array()
                .ok_or("fixture_revisions")?[1..]
        );
        assert_eq!(review.gaps.len(), 1);
        assert_eq!(review.gaps[0].range, RevisionRange { first: 1, last: 1 });
        assert_eq!(review.gaps[0].reason, GapReason::RetentionLimit);
        let journal = store.events()?;
        assert_eq!(journal.len(), 65);
        assert_eq!(serde_json::to_vec(&journal[1..])?, journal_before);
        assert_eq!(journal[0].drift_revision, Some(65));
        assert_eq!(journal[0].finding.code, "state_snapshot_limit");
        {
            let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
            let bounds: (i64, i64, i64) = connection.query_row("SELECT count(*), min(revision), max(revision) FROM pending_revisions WHERE check_name = 'ct'", [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            assert_eq!(bounds, (64, 2, 65));
            let pages: i64 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
            assert_eq!(pages, MAX_DATABASE_PAGES);
            let integrity: String =
                connection.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
            assert_eq!(integrity, "ok");
        }
        drop(store);
        let reopened = Store::open(&path)?;
        assert!(
            reopened
                .drift(Check::Ct)?
                .is_some_and(|drift| drift.revision == Some(65))
        );
        reopened.acknowledge(Check::Ct, 65)?;
        assert!(Store::pending(&path)?[1].revisions.is_empty());
        Ok(())
    }

    #[test]
    fn pending_table_physically_keeps_the_latest_64_revisions()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let store = Store::open(Path::new(":memory:"))?;
        let findings = [Finding::new("dnssec_validation_failed", 1, true)];
        for at in 1..=66 {
            let mut update = timed_update(&findings);
            update.at = at;
            update.snapshot = None;
            assert_eq!(store.record_poll(update), PollOutcome::from_write(Ok(())));
        }
        let reader = store.connection.lock().map_err(|_| "fixture_lock")?;
        let stored: (i64, i64, i64) = reader.query_row(
            "SELECT count(*), min(revision), max(revision) FROM pending_revisions",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        assert_eq!(stored, (64, 3, 66));
        Ok(())
    }

    #[test]
    fn replaced_deferred_host_moves_to_the_back_of_the_queue()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("state.sqlite");
        let mut store = Store::open(&path)?;
        store.set_busy_timeout(Duration::ZERO)?;
        let writer = Connection::open(&path)?;
        writer.execute_batch("BEGIN IMMEDIATE")?;
        let initial = [Finding::new("dnssec_validation_failed", 1, true)];
        let replacement = [Finding::new("dns_record_sets_changed", 1, true)];
        let first = "a.example.test";
        let second = "b.example.test";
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
        for (host, at, findings) in [
            (first, 1, &initial),
            (second, 2, &initial),
            (first, 3, &replacement),
        ] {
            assert_eq!(
                store.record_poll(update(host, at, findings)),
                PollOutcome {
                    flush_blocked: at > 1,
                    ..PollOutcome::from_write(Err("state_transaction"))
                }
            );
        }
        writer.execute_batch("ROLLBACK")?;
        assert_eq!(
            store.record_poll(update(first, 4, &[])),
            PollOutcome {
                pending_findings_omitted: 1,
                ..PollOutcome::from_write(Ok(()))
            }
        );
        let pending = &Store::pending(&path)?[0];
        let order: Vec<_> = pending
            .revisions
            .iter()
            .map(|item| {
                (
                    item.evidence.host.as_str(),
                    item.evidence.at,
                    item.evidence.omitted_findings,
                )
            })
            .collect();
        assert_eq!(order, [(second, 2, 0), (first, 3, 1)]);
        assert_eq!(pending.revisions[1].evidence.findings, replacement);
        Ok(())
    }

    #[test]
    fn pending_limits_keep_latest_revisions_and_mark_omitted_findings() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = dir.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let record = |findings: &[Finding]| {
            let (previous, _) = store.snapshot::<String>(Check::Ct, "example.test")?;
            let outcome = store.record_poll(Update {
                target: None,
                check: Check::Ct,
                host: Some("example.test"),
                at: 1,
                previous,
                snapshot: Some(&"observed"),
                findings,
                errors: &[],
            });
            outcome.recorded?;
            Ok::<_, &'static str>(outcome.pending_findings_omitted)
        };
        let small = Finding::new("ct_caa_mismatch", 1, true);
        let exact = vec![small.clone(); MAX_PENDING_FINDINGS];
        assert_eq!(record(&exact)?, 0);
        let mut excess = exact;
        excess.push(small.clone());
        assert_eq!(record(&excess)?, 1);
        assert_eq!(record(&excess)?, 0, "a reused revision adds no omissions");

        let mut large = small.clone();
        large.certificate = Some("a".repeat(4096));
        assert_eq!(record(&vec![large; 8])?, 1);
        for count in 4..=PENDING_REVISIONS {
            record(&[Finding::new("ct_caa_mismatch", count as usize, true)])?;
        }
        let full = &Store::pending(&path)?[1];
        assert!(full.gaps.is_empty());
        assert_eq!(full.revisions.len(), PENDING_REVISIONS as usize);
        assert_eq!(
            full.revisions[0].evidence.findings.len(),
            MAX_PENDING_FINDINGS
        );
        assert_eq!(full.revisions[0].evidence.omitted_findings, 0);
        assert_eq!(
            full.revisions[1].evidence.findings.len(),
            MAX_PENDING_FINDINGS
        );
        assert_eq!(full.revisions[1].evidence.omitted_findings, 1);
        assert_eq!(full.revisions[2].evidence.findings.len(), 7);
        assert_eq!(full.revisions[2].evidence.omitted_findings, 1);

        record(&[Finding::new(
            "ct_caa_mismatch",
            PENDING_REVISIONS as usize + 1,
            true,
        )])?;
        let overflow = &Store::pending(&path)?[1];
        assert_eq!(overflow.gaps.len(), 1);
        assert_eq!(overflow.gaps[0].reason, GapReason::RetentionLimit);
        assert_eq!(overflow.gaps[0].range, RevisionRange { first: 1, last: 1 });
        assert_eq!(overflow.revisions.len(), PENDING_REVISIONS as usize);
        assert_eq!(
            overflow
                .revisions
                .first()
                .ok_or("fixture_pending")?
                .revision,
            2
        );
        assert_eq!(
            overflow.revisions.last().ok_or("fixture_pending")?.revision,
            PENDING_REVISIONS + 1
        );
        let connection = store.connection.lock().map_err(|_| "fixture_lock")?;
        connection
            .execute(
                "DELETE FROM pending_revisions WHERE check_name = 'ct' AND revision = 3",
                [],
            )
            .map_err(|_| "fixture_delete")?;
        assert_eq!(
            Store::pending(&path).err(),
            Some("state_pending_revision_range")
        );
        Ok(())
    }

    #[test]
    fn snapshot_payload_accepts_exactly_512_kib() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let host = "example.test";
        let record = |previous, snapshot: &String| {
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Dns,
                    host: Some(host),
                    at: 1,
                    previous,
                    snapshot: Some(snapshot),
                    findings: &[],
                    errors: &[],
                })
                .recorded
        };
        let exact = "x".repeat(MAX_PAYLOAD - 2);
        record(None, &exact)?;
        assert_eq!(
            record(Some(1), &format!("{exact}x")),
            Err("state_snapshot_limit")
        );
        assert_eq!(
            store.snapshot::<String>(Check::Dns, host)?,
            (Some(1), Some(exact))
        );
        Ok(())
    }

    #[test]
    fn oversized_event_rolls_back_observation_and_commits_latch_only() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = dir.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let host = "example.test";
        let mut finding = Finding::new("ct_caa_mismatch", 1, true);
        finding.certificate = Some("a".repeat(MAX_EVENT_BYTES));
        assert_eq!(
            store
                .record_poll(Update {
                    target: None,
                    check: Check::Ct,
                    host: Some(host),
                    at: 1,
                    previous: None,
                    snapshot: Some(&42),
                    findings: std::slice::from_ref(&finding),
                    errors: &[],
                })
                .recorded,
            Err("state_event_write")
        );
        let events = store.events()?;
        assert_eq!(events.len(), 1);
        assert!(events[0].coverage_error);
        assert_eq!(events[0].finding.code, "state_event_write");
        assert_eq!(events[0].at, 1);
        assert_eq!(events[0].drift_revision, Some(1));
        let drift = store.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert!(drift.pending);
        assert_eq!(drift.revision, Some(1));
        assert_eq!(store.snapshot::<i64>(Check::Ct, host)?, (None, None));
        let pending = Store::pending(&path)?;
        assert_eq!(pending[1].revisions.len(), 1);
        assert_eq!(pending[1].revisions[0].evidence.findings, [finding]);

        store
            .record_poll(Update {
                target: None,
                check: Check::Ct,
                host: Some(host),
                at: 2,
                previous: None,
                snapshot: Some(&43),
                findings: &[Finding::new("ct_caa_mismatch", 1, true)],
                errors: &[],
            })
            .recorded?;
        assert_eq!(Store::pending(&path)?[1].revisions.len(), 2);
        assert_eq!(store.snapshot::<i64>(Check::Ct, host)?, (Some(1), Some(43)));
        Ok(())
    }

    #[test]
    fn coverage_findings_replace_matching_bare_errors() -> Result<()> {
        let store = Store::open(Path::new(":memory:"))?;
        let mut finding = Finding::new("fixture_error", 1, false);
        finding.record_name = Some("diagnostic.example.test".to_owned());
        store
            .record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: Some("example.test"),
                at: 1,
                previous: None,
                snapshot: None,
                findings: std::slice::from_ref(&finding),
                errors: &["fixture_error", "other_error"],
            })
            .recorded?;
        let events = store.events()?;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].finding.code, "other_error");
        assert_eq!(events[1].finding, finding);
        assert!(events.iter().all(|event| event.coverage_error));
        assert!(store.drift(Check::Dns)?.is_none());
        Ok(())
    }

    #[test]
    fn child_cname_removal_stays_pending_after_a_clean_poll_and_restart() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = dir.path().join("state.sqlite");
        let store = Store::open(&path)?;
        let mut removed = Finding::new("dns_cname_removed", 1, true);
        removed.record_name = Some("dashboard.example.test".to_owned());
        let update = |previous, findings| Update {
            target: None,
            check: Check::Dns,
            host: Some("example.test"),
            at: 1,
            previous,
            snapshot: Some(&42),
            findings,
            errors: &[],
        };
        store
            .record_poll(update(None, std::slice::from_ref(&removed)))
            .recorded?;
        store.record_poll(update(Some(1), &[])).recorded?;
        drop(store);
        let store = Store::open(&path)?;
        let events = store.events()?;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].finding, removed);
        let drift = store.drift(Check::Dns)?.ok_or("fixture_drift")?;
        assert!(drift.pending);
        assert_eq!(events[0].drift_revision, drift.revision);
        store.acknowledge(Check::Dns, drift.revision.ok_or("fixture_drift_revision")?)
    }

    #[test]
    fn migration_preserves_existing_revisions_and_enables_security_snapshots() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = dir.path().join("state.sqlite");
        let db = Connection::open(&path).map_err(|_| "fixture_db")?;
        db.execute_batch("CREATE TABLE snapshots(check_name TEXT CHECK(check_name IN ('dns','ct')), host TEXT, revision INTEGER, payload BLOB);
            CREATE TABLE drift(check_name TEXT CHECK(check_name IN ('dns','ct')), revision INTEGER, acknowledged INTEGER);
            INSERT INTO snapshots VALUES('dns','example.test',4,CAST('42' AS BLOB));
            INSERT INTO drift VALUES('dns',8,7);").map_err(|_| "fixture_schema")?;
        drop(db);
        let store = Store::open(&path)?;
        assert_eq!(
            store.snapshot::<i64>(Check::Dns, "example.test")?,
            (Some(4), Some(42))
        );
        let drift = store.drift(Check::Dns)?.ok_or("fixture_drift")?;
        assert!(drift.pending);
        assert_eq!(drift.revision, Some(8));
        let pending = &Store::pending(&path)?[0];
        assert_eq!(
            pending.pending_range,
            Some(RevisionRange { first: 8, last: 8 })
        );
        assert_eq!(pending.gaps.len(), 1);
        assert_eq!(pending.gaps[0].reason, GapReason::Legacy);
        assert!(pending.revisions.is_empty());
        store
            .record_poll(Update::<()> {
                target: None,
                check: Check::Dns,
                host: Some("other.example.test"),
                at: 1,
                previous: None,
                snapshot: None,
                findings: &[Finding::new("dns_record_sets_changed", 1, true)],
                errors: &[],
            })
            .recorded?;
        store
            .record_poll(Update {
                target: None,
                check: Check::Security,
                host: Some("example.test"),
                at: 0,
                previous: None,
                snapshot: Some(&12),
                findings: &[Finding::new("mail_records_changed", 1, true)],
                errors: &[],
            })
            .recorded?;
        drop(store);
        let reopened = Store::open(&path)?;
        let pending = &Store::pending(&path)?[0];
        assert_eq!(
            pending.pending_range,
            Some(RevisionRange { first: 8, last: 9 })
        );
        assert_eq!(pending.gaps.len(), 1);
        assert_eq!(pending.gaps[0].range, RevisionRange { first: 8, last: 8 });
        assert_eq!(pending.revisions.len(), 1);
        assert_eq!(pending.revisions[0].revision, 9);
        assert_eq!(pending.revisions[0].evidence.host, "other.example.test");
        assert_eq!(
            reopened.snapshot::<i64>(Check::Security, "example.test")?,
            (Some(1), Some(12))
        );
        assert!(
            reopened
                .drift(Check::Security)?
                .ok_or("fixture_drift")?
                .pending
        );
        Ok(())
    }

    #[test]
    fn atomic_cursor_and_persistent_drift() -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("observations.sqlite");
        let host = "example.test";
        let update = |previous, snapshot, findings, errors| Update {
            target: None,
            check: Check::Ct,
            host: Some(host),
            at: 1,
            previous,
            snapshot,
            findings,
            errors,
        };
        let store = Store::open(&path)?;
        store
            .record_poll(update(None, Some(&"cursor one"), &[], &[]))
            .recorded?;
        let (revision, cursor) = store.snapshot::<String>(Check::Ct, host)?;
        assert_eq!(cursor.as_deref(), Some("cursor one"));
        let findings = [Finding::new("ct_caa_mismatch", 1, true)];
        let errors = ["fixture_failed"];
        store
            .record_poll(update(revision, None, &findings, &errors))
            .recorded?;
        assert_eq!(
            store.snapshot::<String>(Check::Ct, host)?,
            (revision, cursor.clone())
        );
        assert_eq!(
            store
                .record_poll(update(None, Some(&"unexpected cursor"), &findings, &[]))
                .recorded,
            Err("state_snapshot_conflict_or_limit")
        );
        drop(store);
        let reopened = Store::open(&path)?;
        let reviewed = reopened.drift(Check::Ct)?.ok_or("fixture_drift")?;
        assert!(reviewed.pending);
        let reviewed_revision = reviewed.revision.ok_or("fixture_drift_revision")?;
        assert_eq!(reviewed_revision, 2);
        assert_eq!(
            reopened.snapshot::<String>(Check::Ct, host)?,
            (revision, cursor)
        );
        let events = reopened.events()?;
        assert_eq!(events.len(), 3);
        assert!(events[0].coverage_error);
        assert_eq!(events[0].finding.code, "state_snapshot_conflict_or_limit");
        assert_eq!(events[0].drift_revision, Some(reviewed_revision));
        assert!(events[1].coverage_error);
        assert_eq!(events[1].finding.code, "fixture_failed");
        assert_eq!(events[2].finding, findings[0]);
        assert_eq!(events[2].drift_revision, Some(1));
        let pending = Store::pending(&path)?;
        assert_eq!(pending[1].latest_revision, reviewed_revision);
        let later = [Finding::new("ct_unexpected_wildcard", 1, true)];
        let writer = Store::open(&path)?;
        writer
            .record_poll(update(revision, None, &later, &[]))
            .recorded?;
        let latest = reopened.drift(Check::Ct)?.ok_or("fixture_later_drift")?;
        let latest_revision = latest.revision.ok_or("fixture_later_revision")?;
        assert_eq!(latest_revision, reviewed_revision + 1);
        assert_eq!(
            reopened.acknowledge(Check::Ct, reviewed_revision),
            Err("state_drift_revision_changed")
        );
        assert!(
            reopened
                .drift(Check::Ct)?
                .is_some_and(|drift| drift.pending)
        );
        assert_eq!(Store::pending(&path)?[1].revisions.len(), 3);
        reopened.acknowledge(Check::Ct, latest_revision)?;
        assert!(
            reopened
                .drift(Check::Ct)?
                .is_some_and(|drift| !drift.pending)
        );
        let cleared = &Store::pending(&path)?[1];
        assert_eq!(cleared.acknowledged_through, latest_revision);
        assert_eq!(cleared.latest_revision, latest_revision);
        assert!(cleared.pending_range.is_none());
        assert!(cleared.revisions.is_empty());
        assert!(cleared.gaps.is_empty());
        let connection = reopened.connection.lock().map_err(|_| "fixture_lock")?;
        let retained: i64 =
            connection.query_row("SELECT count(*) FROM pending_revisions", [], |row| {
                row.get(0)
            })?;
        assert_eq!(retained, 0);
        drop(connection);
        assert_eq!(reopened.events()?.len(), 4);
        Ok(())
    }
}
