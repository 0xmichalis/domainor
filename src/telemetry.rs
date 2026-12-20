use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::{Client, Url, redirect};
use serde_json::{Value, json};
use tokio::time::{Instant, MissedTickBehavior, interval};
use url::Host;

use crate::config::{Check, Config};
use crate::input::Result;
use crate::persistence::Persistence;

const ENDPOINT_ENV: &str = "DOMAINOR_OTLP_METRICS_ENDPOINT";
const EXPORT_INTERVAL: Duration = Duration::from_secs(30);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(3);
const BOUNDS: [f64; 8] = [0.01, 0.1, 0.5, 1.0, 5.0, 30.0, 60.0, 240.0];

#[derive(Default)]
struct Series {
    covered: u64,
    failed: u64,
    losses: u64,
    recoveries: u64,
    duration_sum: f64,
    buckets: [u64; BOUNDS.len() + 1],
    last_poll: Option<Instant>,
    last_covered: Option<Instant>,
    coverage_lost: bool,
    baselines_pending: Option<usize>,
    in_flight_deadline: Option<Instant>,
    drift_findings: usize,
    drift_polls: u64,
    events: PollEvents,
}

impl Series {
    fn record(&mut self, poll: Poll) {
        let duration = poll.elapsed.as_secs_f64();
        self.duration_sum += duration;
        let bucket = &mut self.buckets[BOUNDS.partition_point(|upper| duration > *upper)];
        *bucket = bucket.saturating_add(1);
        self.last_poll = Some(poll.completed);
        self.in_flight_deadline = None;
        self.drift_findings = poll.drift_findings;
        self.drift_polls = self
            .drift_polls
            .saturating_add(u64::from(poll.drift_findings > 0));
        self.events.merge(poll.events);
        self.baselines_pending = poll.baselines_pending;
        if poll.covered {
            self.covered = self.covered.saturating_add(1);
            self.recoveries = self
                .recoveries
                .saturating_add(u64::from(self.coverage_lost));
            self.last_covered = Some(poll.completed);
        } else {
            self.failed = self.failed.saturating_add(1);
            self.losses = self.losses.saturating_add(u64::from(!self.coverage_lost));
        }
        self.coverage_lost = !poll.covered;
    }
}

#[derive(Clone, Copy, Default)]
pub struct PollEvents {
    pub observation: u64,
    pub deferred_flush: u64,
    pub persist: u64,
}

impl PollEvents {
    pub fn merge(&mut self, other: Self) {
        self.observation = self.observation.saturating_add(other.observation);
        self.deferred_flush = self.deferred_flush.saturating_add(other.deferred_flush);
        self.persist = self.persist.saturating_add(other.persist);
    }
}

pub struct Poll {
    pub check: Check,
    pub completed: Instant,
    pub elapsed: Duration,
    pub covered: bool,
    pub baselines_pending: Option<usize>,
    pub drift_findings: usize,
    pub events: PollEvents,
}

pub struct Telemetry {
    client: Client,
    endpoint: Url,
    intervals: BTreeMap<Check, Duration>,
    start: Instant,
    started_at: u64,
    series: Mutex<BTreeMap<Check, Series>>,
}

impl Telemetry {
    pub fn from_env(config: &Config) -> Result<Option<Self>> {
        match std::env::var(ENDPOINT_ENV) {
            Ok(raw) => Self::new(
                &raw,
                Check::ALL
                    .into_iter()
                    .filter_map(|check| config.interval(check).map(|duration| (check, duration)))
                    .collect(),
            )
            .map(Some),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err("telemetry_invalid_endpoint"),
        }
    }

    fn new(raw: &str, intervals: BTreeMap<Check, Duration>) -> Result<Self> {
        let endpoint = parse_endpoint(raw)?;
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .no_proxy()
            .timeout(EXPORT_TIMEOUT)
            .build()
            .map_err(|_| "telemetry_client")?;
        Ok(Self {
            client,
            endpoint,
            start: Instant::now(),
            started_at: unix_nanos(),
            series: Mutex::new(
                intervals
                    .keys()
                    .map(|check| (*check, Series::default()))
                    .collect(),
            ),
            intervals,
        })
    }

    pub fn started(&self, check: Check, deadline: Instant) {
        if let Ok(mut series) = self.series.lock()
            && let Some(entry) = series.get_mut(&check)
        {
            entry.in_flight_deadline = Some(deadline);
        }
    }

    pub fn record(&self, poll: Poll) {
        if let Ok(mut series) = self.series.lock()
            && let Some(entry) = series.get_mut(&poll.check)
        {
            entry.record(poll);
        }
    }

    pub async fn run(&self, store: &Persistence) -> ! {
        let mut tick = interval(EXPORT_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let _elapsed = tick.tick().await;
            let _exported = self.export(store).await;
        }
    }

    async fn export(&self, store: &Persistence) -> bool {
        self.export_with_clock(store, || (Instant::now(), unix_nanos()))
            .await
    }

    async fn export_with_clock(
        &self,
        store: &Persistence,
        clock: impl FnOnce() -> (Instant, u64),
    ) -> bool {
        let (now, timestamp) = clock();
        let body = self.payload(store, now, timestamp);
        self.client
            .post(self.endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }

    fn payload(&self, store: &Persistence, now: Instant, timestamp: u64) -> Value {
        // A backward wall step may precede startup. Keep cumulative ranges valid
        // without changing their counts or the monotonic poll clocks.
        let started_at = self.started_at.min(timestamp);
        let mut out = MetricSet::default();
        if let Ok(series) = self.series.lock() {
            for (check, entry) in series.iter() {
                let name = check.name();
                let sample = Sample {
                    name,
                    timestamp,
                    started_at,
                };
                let last = entry.last_poll.unwrap_or(self.start);
                let stale = self.intervals.get(check).is_some_and(|interval| {
                    crate::poll_clock::is_stale(now, last, *interval, entry.in_flight_deadline)
                });
                out.polls.push(sample.sum("covered", entry.covered));
                out.polls.push(sample.sum("coverage_lost", entry.failed));
                out.losses.push(sample.sum("coverage_lost", entry.losses));
                out.recoveries.push(sample.sum("covered", entry.recoveries));
                out.stale.push(sample.gauge(u64::from(stale)));
                out.in_flight
                    .push(sample.gauge(u64::from(entry.in_flight_deadline.is_some())));
                if let Some(completed) = entry.last_poll {
                    out.poll_age
                        .push(sample.gauge(now.saturating_duration_since(completed).as_secs()));
                    out.coverage_lost
                        .push(sample.gauge(u64::from(entry.coverage_lost)));
                    out.drift_current
                        .push(sample.gauge(entry.drift_findings as u64));
                }
                if let Some(pending) = entry.baselines_pending {
                    out.baseline_pending.push(sample.gauge(pending as u64));
                }
                out.drift_polls
                    .push(sample.counter(None, entry.drift_polls));
                for (stage, count) in [
                    ("observation", entry.events.observation),
                    ("deferred_flush", entry.events.deferred_flush),
                    ("persist", entry.events.persist),
                ] {
                    out.coverage_failures
                        .push(sample.counter(Some(("stage", stage)), count));
                }
                out.coverage_known
                    .push(sample.gauge(u64::from(entry.last_covered.is_some())));
                if let Some(covered) = entry.last_covered {
                    out.coverage_age
                        .push(sample.gauge(now.saturating_duration_since(covered).as_secs()));
                }
                out.duration.push(json!({
                    "attributes": [attribute("check", name)],
                    "startTimeUnixNano": started_at.to_string(),
                    "timeUnixNano": timestamp.to_string(),
                    "count": entry.covered.saturating_add(entry.failed).to_string(),
                    "sum": entry.duration_sum,
                    "bucketCounts": entry.buckets.map(|value| value.to_string()),
                    "explicitBounds": BOUNDS,
                }));
            }
        }
        // The SQLite worker refreshes acknowledgements between poll cycles.
        // Missing or stale storage is not a confirmed zero.
        for check in self.intervals.keys() {
            if let Ok(status) = store.status(*check, now) {
                let sample = Sample {
                    name: check.name(),
                    timestamp,
                    started_at,
                };
                out.drift
                    .push(sample.gauge(u64::from(status.drift.is_some_and(|d| d.pending))));
                out.evidence_deferred
                    .push(sample.gauge(status.deferred_entries as u64));
                for (sink, count) in [
                    ("journal", status.journal_findings_omitted),
                    ("pending", status.pending_findings_omitted),
                ] {
                    out.evidence_omitted
                        .push(sample.counter(Some(("sink", sink)), count as u64));
                }
            }
        }
        out.payload()
    }
}

fn parse_endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| "telemetry_invalid_endpoint")?;
    let scheme_allowed = match (url.scheme(), url.host()) {
        ("https", Some(_)) => true,
        ("http", Some(Host::Ipv4(addr))) => addr.is_loopback(),
        ("http", Some(Host::Ipv6(addr))) => addr.is_loopback(),
        _ => false,
    };
    if raw.len() > 2048
        || !scheme_allowed
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/v1/metrics"
    {
        return Err("telemetry_invalid_endpoint");
    }
    Ok(url)
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_nanos()).ok())
        .unwrap_or_default()
}

fn attribute(key: &str, value: &str) -> Value {
    json!({"key": key, "value": {"stringValue": value}})
}

struct Sample {
    name: &'static str,
    timestamp: u64,
    started_at: u64,
}

impl Sample {
    fn gauge(&self, value: u64) -> Value {
        json!({
            "attributes": [attribute("check", self.name)],
            "timeUnixNano": self.timestamp.to_string(),
            "asInt": value.min(i64::MAX as u64).to_string(),
        })
    }

    fn sum(&self, outcome: &str, value: u64) -> Value {
        self.counter(Some(("outcome", outcome)), value)
    }

    fn counter(&self, label: Option<(&str, &str)>, value: u64) -> Value {
        let mut attributes = vec![attribute("check", self.name)];
        if let Some((key, value)) = label {
            attributes.push(attribute(key, value));
        }
        json!({
            "attributes": attributes,
            "startTimeUnixNano": self.started_at.to_string(),
            "timeUnixNano": self.timestamp.to_string(),
            "asInt": value.min(i64::MAX as u64).to_string(),
        })
    }
}

#[derive(Default)]
struct MetricSet {
    polls: Vec<Value>,
    losses: Vec<Value>,
    recoveries: Vec<Value>,
    duration: Vec<Value>,
    stale: Vec<Value>,
    coverage_lost: Vec<Value>,
    coverage_known: Vec<Value>,
    coverage_age: Vec<Value>,
    baseline_pending: Vec<Value>,
    drift: Vec<Value>,
    in_flight: Vec<Value>,
    poll_age: Vec<Value>,
    drift_current: Vec<Value>,
    drift_polls: Vec<Value>,
    coverage_failures: Vec<Value>,
    evidence_deferred: Vec<Value>,
    evidence_omitted: Vec<Value>,
}

impl MetricSet {
    fn payload(self) -> Value {
        let sum = |name, unit, data| {
            json!({"name": name, "unit": unit,
            "sum": {"dataPoints": data, "aggregationTemporality": 2, "isMonotonic": true}})
        };
        let gauge = |name, unit, data| {
            json!({"name": name, "unit": unit,
            "gauge": {"dataPoints": data}})
        };
        let metrics = [
            sum("domainor.polls", "{event}", self.polls),
            sum("domainor.coverage.losses", "{event}", self.losses),
            sum("domainor.coverage.recoveries", "{event}", self.recoveries),
            json!({"name": "domainor.poll.duration", "unit": "s",
                "histogram": {"dataPoints": self.duration, "aggregationTemporality": 2}}),
            gauge("domainor.poll.stale", "1", self.stale),
            gauge("domainor.coverage.lost", "1", self.coverage_lost),
            gauge("domainor.coverage.established", "1", self.coverage_known),
            gauge("domainor.coverage.age", "s", self.coverage_age),
            gauge(
                "domainor.baselines.pending",
                "{baseline}",
                self.baseline_pending,
            ),
            gauge("domainor.drift.unacknowledged", "1", self.drift),
            gauge("domainor.poll.in_flight", "1", self.in_flight),
            gauge("domainor.poll.age", "s", self.poll_age),
            gauge("domainor.drift.current", "{finding}", self.drift_current),
            sum("domainor.drift.polls", "{poll}", self.drift_polls),
            sum(
                "domainor.coverage.failures",
                "{failure}",
                self.coverage_failures,
            ),
            gauge(
                "domainor.evidence.deferred",
                "{entry}",
                self.evidence_deferred,
            ),
            sum(
                "domainor.evidence.omitted",
                "{finding}",
                self.evidence_omitted,
            ),
        ];
        json!({"resourceMetrics": [{
            "resource": {"attributes": [attribute("service.name", "domainor")]},
            "scopeMetrics": [{"scope": {"name": "domainor"}, "metrics": metrics}]
        }]})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Finding;
    use crate::state::{Store, Update};
    use std::sync::Arc;

    fn point<'a>(
        payload: &'a Value,
        name: &str,
        kind: &str,
        outcome: Option<&str>,
    ) -> Option<&'a Value> {
        payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()?
            .iter()
            .find(|metric| metric["name"] == name)?[kind]["dataPoints"]
            .as_array()?
            .iter()
            .find(|point| {
                outcome.is_none_or(|value| point["attributes"][1]["value"]["stringValue"] == value)
            })
    }

    fn gauge<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
        point(payload, name, "gauge", None)?["asInt"].as_str()
    }

    fn test_telemetry() -> Result<Telemetry> {
        Telemetry::new(
            "http://127.0.0.1:4318/v1/metrics",
            [(Check::Dns, Duration::from_secs(10))].into(),
        )
    }

    #[tokio::test]
    async fn exports_follow_wall_steps_and_keep_monotonic_durations() -> Result<()> {
        use crate::test_http::{Fixture, Request};

        let fixture = Fixture::start(&["collector.test"], |_| {
            Ok(Request::response("200 OK", "", b"{}"))
        })
        .await?;
        let store = Persistence::direct(Arc::new(Store::open(std::path::Path::new(":memory:"))?));
        let mut telemetry = Telemetry::new(
            "https://collector.test/v1/metrics",
            [(Check::Dns, Duration::from_secs(10))].into(),
        )?;
        telemetry.client = fixture.client.clone();
        telemetry.started_at = 100_000_000_000;
        telemetry.start = Instant::now() - Duration::from_secs(5);
        telemetry.record(Poll {
            check: Check::Dns,
            completed: telemetry.start,
            elapsed: Duration::from_millis(125),
            covered: true,
            baselines_pending: Some(0),
            drift_findings: 0,
            events: PollEvents::default(),
        });
        // Normal time, a 60s forward step, a 60s backward step past startup,
        // recovery, and the representable lower boundary.
        for (index, timestamp) in [
            105_000_000_000,
            165_000_000_000,
            105_000_000_000,
            45_000_000_000,
            106_000_000_000,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            let age = 5 + index as u64;
            assert!(
                telemetry
                    .export_with_clock(&store, || (
                        telemetry.start + Duration::from_secs(age),
                        timestamp
                    ))
                    .await
            );
            let requests = fixture.requests.lock().map_err(|_| "fixture_lock")?;
            let body = &requests.last().ok_or("fixture_request")?.body;
            let payload: Value = serde_json::from_slice(body).map_err(|_| "fixture_json")?;
            let metrics = payload["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
                .as_array()
                .ok_or("fixture_metrics")?;
            for metric in metrics {
                for kind in ["sum", "gauge", "histogram"] {
                    if let Some(points) = metric[kind]["dataPoints"].as_array() {
                        for point in points {
                            assert_eq!(point["timeUnixNano"], timestamp.to_string());
                            if kind != "gauge" {
                                assert_eq!(
                                    point["startTimeUnixNano"],
                                    telemetry.started_at.min(timestamp).to_string()
                                );
                            }
                        }
                    }
                }
            }
            assert_eq!(
                gauge(&payload, "domainor.poll.age"),
                Some(age.to_string().as_str())
            );
            assert_eq!(
                gauge(&payload, "domainor.coverage.age"),
                Some(age.to_string().as_str())
            );
            assert_eq!(gauge(&payload, "domainor.poll.stale"), Some("0"));
            let histogram = point(&payload, "domainor.poll.duration", "histogram", None)
                .ok_or("fixture_histogram")?;
            assert_eq!(histogram["count"], "1");
            assert_eq!(histogram["sum"], 0.125);
            assert_eq!(
                histogram["bucketCounts"],
                json!(["0", "0", "1", "0", "0", "0", "0", "0", "0"])
            );
        }
        Ok(())
    }

    #[test]
    fn metrics_keep_transitions_between_exports_and_read_acknowledgement()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("test.sqlite");
        let store = Arc::new(Store::open(&path)?);
        let persistence = Persistence::direct(store.clone());
        let telemetry = test_telemetry()?;
        let start = telemetry.start;
        let payload =
            |seconds| telemetry.payload(&persistence, start + Duration::from_secs(seconds), 42);

        let startup = payload(0);
        assert_eq!(gauge(&startup, "domainor.coverage.established"), Some("0"));
        assert_eq!(gauge(&startup, "domainor.coverage.age"), None);
        assert_eq!(gauge(&startup, "domainor.coverage.lost"), None);
        assert_eq!(gauge(&startup, "domainor.baselines.pending"), None);
        assert_eq!(gauge(&startup, "domainor.poll.age"), None);
        assert_eq!(gauge(&startup, "domainor.drift.current"), None);
        assert_eq!(gauge(&payload(19), "domainor.poll.stale"), Some("0"));
        assert_eq!(gauge(&payload(20), "domainor.poll.stale"), Some("1"));

        for (elapsed, covered, baselines_pending) in [(1, false, 1), (2, false, 1), (3, true, 0)] {
            telemetry.record(Poll {
                check: Check::Dns,
                completed: start + Duration::from_secs(elapsed),
                elapsed: Duration::from_millis(100),
                covered,
                baselines_pending: Some(baselines_pending),
                drift_findings: usize::from(elapsed == 1),
                events: if elapsed == 1 {
                    PollEvents {
                        observation: 2,
                        deferred_flush: 1,
                        persist: 1,
                    }
                } else {
                    PollEvents::default()
                },
            });
            if elapsed == 1 {
                let pending = payload(elapsed);
                assert_eq!(gauge(&pending, "domainor.coverage.lost"), Some("1"));
                assert_eq!(gauge(&pending, "domainor.drift.current"), Some("1"));
                assert_eq!(gauge(&pending, "domainor.baselines.pending"), Some("1"));
            }
        }

        let findings = [Finding::new("dns_record_sets_changed", 1, true)];
        let snapshot = 41_u64;
        let update = Update {
            target: None,
            check: Check::Dns,
            host: Some("private-fixture.example"),
            at: 1,
            previous: None,
            snapshot: Some(&snapshot),
            findings: &findings,
            errors: &[],
        };
        let report = store.record_poll(update);
        assert_eq!(report.recorded, Ok(()));
        let current = payload(5);
        let count = |name, outcome| {
            point(&current, name, "sum", Some(outcome)).and_then(|value| value["asInt"].as_str())
        };
        assert_eq!(count("domainor.polls", "coverage_lost"), Some("2"));
        assert_eq!(count("domainor.polls", "covered"), Some("1"));
        assert_eq!(
            count("domainor.coverage.losses", "coverage_lost"),
            Some("1")
        );
        assert_eq!(count("domainor.coverage.recoveries", "covered"), Some("1"));
        assert_eq!(gauge(&current, "domainor.coverage.lost"), Some("0"));
        assert_eq!(gauge(&current, "domainor.coverage.age"), Some("2"));
        assert_eq!(gauge(&current, "domainor.coverage.established"), Some("1"));
        assert_eq!(gauge(&current, "domainor.baselines.pending"), Some("0"));
        assert_eq!(gauge(&current, "domainor.drift.unacknowledged"), Some("1"));
        assert_eq!(gauge(&current, "domainor.drift.current"), Some("0"));
        assert_eq!(gauge(&current, "domainor.poll.age"), Some("2"));
        assert_eq!(gauge(&current, "domainor.evidence.deferred"), Some("0"));
        assert_eq!(
            point(&current, "domainor.drift.polls", "sum", None).map(|p| &p["asInt"]),
            Some(&json!("1"))
        );
        let metrics = current["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            .as_array()
            .ok_or("no metrics")?;
        for (name, label, expected) in [
            (
                "domainor.coverage.failures",
                "stage",
                [
                    ("observation", "2"),
                    ("deferred_flush", "1"),
                    ("persist", "1"),
                ]
                .as_slice(),
            ),
            (
                "domainor.evidence.omitted",
                "sink",
                [("journal", "0"), ("pending", "0")].as_slice(),
            ),
        ] {
            let metric = metrics
                .iter()
                .find(|m| m["name"] == name)
                .ok_or("no counter")?;
            let points = metric["sum"]["dataPoints"].as_array().ok_or("no points")?;
            assert_eq!(points.len(), expected.len());
            for (value, count) in expected {
                let point = points
                    .iter()
                    .find(|p| p["attributes"][1] == attribute(label, value))
                    .ok_or("no label")?;
                assert_eq!(point["asInt"], *count);
            }
        }
        let histogram =
            point(&current, "domainor.poll.duration", "histogram", None).ok_or("no durations")?;
        assert_eq!(histogram["count"], "3");
        assert_eq!(
            histogram["bucketCounts"],
            json!(["0", "3", "0", "0", "0", "0", "0", "0", "0"])
        );
        assert_eq!(gauge(&payload(22), "domainor.poll.stale"), Some("0"));
        assert_eq!(gauge(&payload(23), "domainor.poll.stale"), Some("1"));
        telemetry.started(Check::Dns, start + Duration::from_secs(30));
        assert_eq!(gauge(&payload(23), "domainor.poll.in_flight"), Some("1"));
        assert_eq!(gauge(&payload(23), "domainor.poll.stale"), Some("0"));
        assert_eq!(gauge(&payload(30), "domainor.poll.stale"), Some("1"));
        assert!(!current.to_string().contains("private-fixture"));
        assert!(!current.to_string().contains("dns_record_sets_changed"));
        let revision = store
            .drift(Check::Dns)?
            .and_then(|entry| entry.revision)
            .ok_or("no revision")?;
        Store::open(&path)?.acknowledge(Check::Dns, revision)?;
        assert_eq!(
            gauge(&payload(5), "domainor.drift.unacknowledged"),
            Some("0")
        );
        Ok(())
    }

    #[test]
    fn endpoints_are_operator_configured_and_reject_secrets() {
        for endpoint in [
            "https://collector.example/v1/metrics",
            "http://[::1]:4318/v1/metrics",
            "http://127.0.0.1:4318/v1/metrics",
        ] {
            assert!(parse_endpoint(endpoint).is_ok());
        }
        for endpoint in [
            "http://collector.example/v1/metrics",
            "https://user:sentinel@collector.example/v1/metrics",
            "https://collector.example/v1/metrics?token=sentinel",
            "https://collector.example/v1/metrics#sentinel",
            "https://collector.example/",
        ] {
            assert_eq!(parse_endpoint(endpoint), Err("telemetry_invalid_endpoint"));
        }
    }
}
