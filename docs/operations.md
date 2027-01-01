# Running domainor

Build from the repository root. Rustup selects Rust 1.100.1. Cargo requires newly resolved registry releases to be at least seven days old. Locked builds reuse the reviewed versions. [Cargo publish-age policy](https://doc.rust-lang.org/cargo/reference/config.html#registryglobal-min-publish-age)

Save the configuration as `config.toml` and supply independent evidence for each enabled domain check. [Reference formats and provenance](verification.md)

```toml
database = "domainor.sqlite"
dns_interval_seconds = 900
# ct_interval_seconds = 3600
# edge_interval_seconds = 900
# edge_manifest = "edge-manifest.json"

[health]
kind = "http"
listen = "127.0.0.1:8787"

[[domains]]
name = "example.com"
rdap_base = "https://rdap.verisign.com/com/v1/"
rdap_approval = "approved-registration.json"
# ct_reference = { file = "independent-ct-inventory.json" }
dns = true
ct = false
subdomains = ["dashboard.example.com", "api.eu.example.com"]
txt_names = []
allowed_wildcards = []
```

Repeat `[[domains]]` for each additional domain. Supply the public mail and issuance settings that apply to each one. [Domain review](domain-security.md)

```sh
GIT_COMMIT="$(git rev-parse --short HEAD)" cargo build --release --locked
```

```sh
./target/release/domainor serve config.toml
```

```sh
curl --include --max-time 3 http://127.0.0.1:8787/healthz
```

The public security check runs for every configured domain. Set `security_interval_seconds` to choose its interval. By default it follows the DNS interval, then the CT interval, or uses 900 seconds if both are absent. Omit the DNS, CT or edge interval to disable that check. DNS defaults on and CT defaults off within each domain. Use the registered zone apex and its public registry's RDAP base, before the `domain/` component. Use ASCII DNS names, including Punycode and fully qualified TXT names served by the watched zone. Relative paths resolve beside the config. The `database` setting requires a filesystem path. It rejects `:memory:` and any configured value or resolved path beginning with `file:`. Intervals range from 1 to 86,400 seconds and run from check completion.

To opt a domain into protective DNS reputation monitoring, add `quad9_reputation = true` under its `[domains.security]` table. This sends the apex and configured subdomains to Quad9's threat-blocking resolver without changing DNS quorum or network DNS settings. The queries share the 40-second security poll budget. [Reputation evidence and limits](domain-security.md#optional-protective-dns-reputation)

To monitor [HSTS](domain-security.md#optional-hsts-monitoring), set `hsts = true` under `[domains.security]` for domains whose apex and listed subdomains should all serve HTTPS. These requests share the same 40-second budget per domain.

On Unix, domainor creates the database and its `.serve.lock` file with mode `0600`. SQLite gives its journal the database's mode. Domainor preserves existing file modes. A database or lock symlink needs an existing target before startup. Missing targets report `state_open` for the database or `state_lock_open` for the lock. Tighten the database, lock file and any journal in an existing deployment to `0600` while the service is stopped.

DNS compares unordered apex A, AAAA, NS, MX, TXT, CNAME and CAA sets. It checks DNSSEC validation, authoritative TTLs and DNSKEYs. Registry checks cover delegation, DS, status, registrar, lifecycle events and expiration thresholds of 90, 60, 30 and 7 days and expiration itself. A failed check, including failure to reach DNS quorum, preserves the last complete domain snapshot, with one exception: when only apex A answers or their authoritative TTLs disagree, `dns_apex_a_sources_disagree` reports lost coverage while independently corroborated records advance. The watcher retains the last corroborated apex IPv4 records and TTLs for comparison when agreement returns. [DNS verification](verification.md)

Omit `rdap_base` and `rdap_approval` to monitor public DNS, DNSSEC and email authentication without registration evidence. DNS then tracks the published DS set directly. Configure a registry endpoint and approval together when monitoring registration, expiration and transfer locks.

If the registry omits expiry, the security check can monitor the registrar's expiry alone. Review the date against the registrar account and add the following setting under the domain's `[domains.security]` table. Leave the domain's registry fields unset and omit `registry_lock_required`. [Registrar expiry evidence](verification.md#registrar-expiry-only)

```toml
registrar_expiry = { rdap_base = "https://registrar.example.com/rdap/", approved = "2028-08-03T23:59:59Z" }
```

Enable both the CT interval and the domain’s `ct` flag for Cert Spotter. Its optional scoped bearer comes from `CERT_SPOTTER_TOKEN`. List approved wildcards explicitly, such as `"*.example.com"`. Effective CAA follows aliases and DNS parents, using `issuewild` with `issue` fallback.

The first complete scan counts unexpired certificates and surfaces recent (within 14 days) and flagged entries. It must reach an empty page, agree with the reference inventory, and have unexpired coverage before saving a baseline. Each listing allows at most 12 page requests, including the final empty page for a complete scan, with 1,000 rows per page and 2,048 active certificates. A post-baseline poll may make a second listing to revalidate changed claims; both listings share the same 45-second domain deadline. An incomplete first scan journals flagged certificates and coverage errors and starts over on the next poll. A complete first scan saves the baseline and latches the flags it reports. After the baseline, a poll that stops early saves any progress through confirmed certificates along with the coverage error. The next poll resumes after that saved prefix.

If an existing fingerprint’s claims change in the independent inventory but no new feed row relists it, the watcher tries a fresh primary listing after finishing the incremental scan. It makes at most 12 extra page requests under the same 45-second domain deadline. Only a fresh primary row that also matches the independent inventory can update an existing claim. The incremental cursor and acknowledgements stay in place, and the same fingerprint does not trigger a new issuance alert. If disagreement persists or the fresh listing times out, coverage stays degraded for unresolved fingerprints. Use `findings` to identify them and independently compare the primary listing and reference exports (including issuer CAA metadata and timestamps). Correct an incorrect reference at its source, then let the next poll retry; do not delete the database or rebaseline to clear the error.

A confirmed certificate whose assessment is incomplete produces one `ct_assessment_incomplete` finding with its SHA-256 fingerprint and the reason in the finding’s `outcome` detail. Examples include missing issuer CAA domains, a failed CAA lookup, the 96-lookup budget, and certificate names the watcher cannot assess. The watcher continues the scan and records the certificate as seen. The finding latches when the first baseline is saved or when a domain already has a baseline. Use `pending` to review its fingerprint and reason, verify the issuance and applicable CAA policy independently, and acknowledge the CT revision once you can account for the pending findings.

If the reference later changes the claims for a stored fingerprint, such as adding previously unknown issuer CAA domains, a completed post-baseline incremental scan can trigger the fresh primary listing described above. After revalidation, only unresolved disagreement reports `ct_sources_disagree` and names the affected fingerprints in `ct_unconfirmed_certificate`. New confirmed certificates and successfully revalidated claims are still saved. Unresolved disagreement persists until the sources agree or the affected certificate expires.

## Monitoring subdomains

In `serve` mode, enable `dns_interval_seconds` and list each hostname in `subdomains` under its registered zone with `dns = true`. Specify up to 16 fully qualified names within that zone, including nested names. A delegation starts a separate zone and ends the parent zone's coverage. List each name explicitly. Keep the registration and RDAP settings on the parent `[[domains]]` entry.

The first complete poll establishes each hostname's baseline. Later polls track its public A and AAAA records and its CNAME target. Keep a name on the list after deleting its DNS record so domainor can observe the removal. A `dns_cname_removed` finding includes the hostname in `record_name` and stays pending under the `dns` check until acknowledged. The `txt_names` list tracks TXT records and owner CNAMEs and may overlap with `subdomains`.

All names in a zone share its 40-second DNS poll deadline. A slow or incomplete poll reports lost coverage and preserves the last complete baseline, except when only apex A answers or their authoritative TTLs disagree: the watcher retains their last corroborated values and advances independently corroborated records, including configured subdomains. If a provider flattens a CNAME into addresses, domainor can observe changes to those published addresses. An identical wildcard response can also mask deletion of an explicit record.

## Container

CI builds the Linux AMD64 image only on pushes to `main`. Pull requests run code checks without building or publishing an image. The build reuses cached builder layers, runs the local container smoke test, and hands that same image to the signing job after the other CI checks pass. The signed GHCR tag is `sha-` followed by the full commit hash. Use the registry verification job to confirm that the exact digest passed the second smoke test. Only then can that digest become `latest`, and only if its revision is still the head of `main`. If verification fails or `main` advances, the published commit tag may exist but `latest` is not moved by that run.

The image runs as UID and GID 65532 on distroless Debian 13 and starts `serve /etc/domainor/config.toml`. License notices are in `/usr/share/doc/domainor/`.

From a checkout of the published revision, log in with package read access and verify the image with Cosign.

```sh
docker login ghcr.io
```

```sh
cosign verify --key cosign.pub "ghcr.io/0xmichalis/domainor:sha-$(git rev-parse HEAD)"
```

Save the configuration as `config/config.toml` and put its evidence files beside it. Make them readable by the container user. Set `database = "/var/lib/domainor/domainor.sqlite"` so observations and cursors persist in the named volume.

```sh
docker run --detach --name domainor --restart unless-stopped --read-only \
  --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,src=$(pwd)/config,dst=/etc/domainor,readonly" \
  --mount type=volume,src=domainor-data,dst=/var/lib/domainor \
  "ghcr.io/0xmichalis/domainor:sha-$(git rev-parse HEAD)"
```

Health listens on loopback inside the container’s network namespace. To read the journal from the host, invoke the binary inside the running container.

```sh
docker exec domainor /usr/local/bin/domainor findings /etc/domainor/config.toml
```

## Health and findings

`serve` logs the embedded Git commit at startup. Builds without a commit identifier report `unknown`. Each enabled check logs its first poll, changes in the number of domains still waiting for a baseline, and transitions into or out of coverage errors or current drift findings. A ready baseline means every domain has a saved snapshot, including snapshots loaded after a restart. A check can have a saved baseline and still report a coverage error or drift. Edge compares against its configured manifest.

Scheduled checks prioritize targets skipped by the previous round's deadline, then interrupted targets, then completed attempts. The 240-second check budget and concurrency limits still apply. Edge reports retain manifest order, and one-shot commands start in manifest order. A skipped snapshot read reports `check_deadline` without a storage failure. If a baseline read or first-snapshot write is unconfirmed, logs report `baseline=unknown`, `baselines_pending=unknown` and the number of `baselines_unknown`; coverage failure remains visible.

`GET /healthz` returns loopback-only JSON for each enabled check when the HTTP health adapter is configured. Omit `[health]` to run without an adapter. While a check is idle, `stale` means it missed its scheduled start and one interval of grace (two intervals since the last completion, or service start). While a check is `in_flight`, it reports stale only after its poll deadline. An in-budget poll does not clear a prior coverage failure or drift. Current findings or a pending latch report `drifted`, including a pending latch before the first completion. The remaining statuses are `starting` before the first completion, `coverage_lost` on errors and `clean` otherwise. HTTP 200 requires every check to be `clean`. Each check reports its latest completion time, whether a poll is in flight, error and drift counts, `unacknowledged_drift` even when stale, and the current `drift_revision` for acknowledgement. Missing unexpired CT coverage and unpublished RDAP expiry are coverage failures.

For HSTS alerts, read `checks.security.hsts` from the latest completed security poll. Require fresh results and check that `hosts` matches the expected number of monitored hosts. `failures` counts missing, invalid, disabled or unverifiable policies. `warnings` counts positive lifetimes below one year. `min_age_seconds` is the lowest valid lifetime, or `null` if no valid lifetime was observed. Use `findings` to identify affected hosts.

Health and metrics read a small status snapshot published by the SQLite worker rather than querying SQLite themselves. The worker refreshes it after writes and periodically even when idle, so an acknowledgement from the CLI becomes visible without waiting for another poll. Health reports `storage_available` and, when available, `deferred_evidence_entries`. An unreadable or expired snapshot does not report clean; a last-known pending latch remains visible until a fresh read confirms it cleared.

View the most recent 4,096 local findings and coverage errors, newest first (2,048 in a legacy database). When an observation alone exceeds the ring, the newest events remain and `journal_findings_omitted` (or `ct_journal_findings_omitted` for CT) gives the number omitted to fit the ring and marker. The database makes room for retained events before inserting them, in the same transaction. If the write fails, the previous journal and pending evidence remain intact. Pending revisions have their own bounded evidence and omission counts. The command reads the existing database without upgrading it. Scheduled edge drift clears after a clean comparison with the approved manifest. Edge target events include `target.kind` (`page`, `workers_routes` or `tunnel_config`) and `target.position`, the zero-based manifest position across pages followed by Cloudflare entries, including clean entries. These fields identify an entry in the manifest used for that poll without exposing paths, queries, resource identifiers or raw URLs. Manifest-level errors and older events omit `target`.

```sh
./target/release/domainor findings config.toml
```

## Reviewing pending revisions

Read the pending evidence from the service's SQLite database. The command works during `serve` and leaves the database untouched. Before the database is initialized it exits with `state_open`. In an initialized database each check starts with revision zero and an empty pending range.

```sh
./target/release/domainor pending config.toml
```

```sh
docker exec domainor /usr/local/bin/domainor pending /etc/domainor/config.toml
```

Review every revision from `acknowledged_through + 1` through `latest_revision` for each pending check. `revisions` lists retained changes in ascending revision order, with the affected domain, Unix observation time and findings. Deferred evidence can commit later than an observation made after it. A change and a later correction can appear as separate revisions even after the latest poll is clean. A later poll reuses the domain's newest pending revision only when its snapshot bytes, retained findings and omission count match. Domainor uses the SHA-256 of the encoded snapshot, including snapshots over the size limit. A poll with sticky findings and no encodable snapshot, for example while a registration lookup fails, creates a new revision each time. The next poll can make `acknowledge` return `state_drift_revision_changed`. Run `pending` again to review the new revision. Repeats continue to appear in the journal. A missing or unreadable pending row stops the search for a matching revision, so the writer appends a new one. `pending` still reports these evidence errors. The first repeat after acknowledgment or after upgrading from a revision without a digest creates a new revision. Compare the retained details with approved DNS, mail or issuance records to establish whether a correction restored the intended state.

Committed evidence survives restarts and eviction from `findings`. The database keeps the latest 64 unacknowledged revisions per check and up to 64 findings and 32 KiB per revision. Check `gaps` for ranges marked `legacy` (recorded before pending evidence was retained) or `retention_limit` (aged out of the pending evidence), and `omitted_findings` for how many findings could not be retained. Any gap or omission means the retained evidence is incomplete. Use surviving journal entries and independent change records to investigate missing evidence before acknowledging.

Leave an unexpected revision pending while you investigate and correct its cause. Verify the intended state independently and wait for a fresh service poll. With HTTP health enabled, check that `last_completed_unix` advanced and `coverage_errors` and `drift_findings` are zero for the affected check. The pending latch can still keep health at 503. Run `pending` again to review any revisions caused by the correction. If you can account for the full pending range, acknowledge that check's `latest_revision`. Each acknowledgment clears the entire range through that revision. If a newer revision arrives first, the command returns `state_drift_revision_changed` and leaves the range pending. Read `pending` again to verify the acknowledgment or review the new revision.

These commands apply when the reviewed latest revision for the named check is 1.

```sh
./target/release/domainor acknowledge config.toml dns 1
```

```sh
./target/release/domainor acknowledge config.toml ct 1
```

```sh
./target/release/domainor acknowledge config.toml security 1
```

SQLite storage is bounded to 16,387 pages. A failed observation write rolls back its transaction. Each update shares a two-second SQLite busy timeout across the deferred flush, observation write and latch-only retry. If the flush or observation write finds the database busy, domainor defers sticky evidence in memory immediately. For other observation write failures, it retries with only the latch, bounded pending evidence and a journal entry for the write error that references the resulting revision. If that write also fails, it defers the evidence. A deferred latch sets `unacknowledged_drift` without a revision number. The running process retains one entry per check and domain, up to 96 entries, and retries it before the next update for that check, including a clean poll. A non-busy failure leaves that entry queued and allows the remaining entries one attempt each. A busy failure stops the flush. The first failure is reported. A repeat with a matching snapshot digest and evidence keeps its deferred entry. A different observation replaces the entry and adds its finding count to `omitted_findings`, including when a poll has no encodable snapshot. A restart loses entries still held in memory. If an existing database exceeds the page limit, `serve` reports `state_storage_limit` and the inspection commands can still read it.

At startup, Domainor reserves room within the 128-snapshot limit for DNS, CT and security baselines for every configured domain, including disabled checks. It keeps inactive baselines in spare slots and evicts the oldest inserted inactive snapshots only when admission needs room. Each eviction adds a `state_snapshot_retired` journal entry naming the check and host; deletion and journaling commit together or both roll back. Active baselines, pending evidence and acknowledgments are preserved. Existing journal entries follow the usual 4,096-entry retention limit. A returning host reuses any retained baselines; evicted checks capture new baselines, so changes during that absence may not be detected. Review surviving journal entries and pending evidence for the host.

The SQLite worker accepts at most ten queued operations. Snapshot reads have the poll deadline; accepted writes run once even if the caller's 30-second wait expires. `state_worker_write_unknown` means the outcome was not confirmed, not that it rolled back. Check the saved evidence before taking action. On an orderly interrupt the worker drains accepted operations and keeps the service lock until it closes.

`state_drift_invalid` means the stored revision or acknowledgment counter is inconsistent. Keep a copy of the database and recover from a known-good backup. Review the surviving evidence and independently verify the affected check before acknowledging any revision.

Only sticky evidence with a valid domain can enter the queue. If an update would exceed the 32-domain queue limit for a check, it reports `state_deferred_limit` and preserves the queued latches.

The watcher bounds inputs and state. Key limits are 32 domains, 32 edge targets, 128 scripts per page, eight concurrent asset requests, 512 KiB per HTML page, 4 MiB per script, and 12 CT page requests per listing. After the baseline, a poll may make a second listing to revalidate changed claims; both share the same 45-second domain deadline. HTTP requests and whole checks also have deadlines.

## Optional OpenTelemetry metrics

Set `DOMAINOR_OTLP_METRICS_ENDPOINT` on `serve` to an operator-controlled OTLP
HTTP/JSON metrics receiver, for example:

```sh
DOMAINOR_OTLP_METRICS_ENDPOINT=http://127.0.0.1:4318/v1/metrics \
  ./target/release/domainor serve config.toml
```

Omit the variable to disable metrics. The endpoint must be HTTPS, or HTTP to a
loopback IP, with the exact `/v1/metrics` path. Userinfo, query strings and
fragments are not accepted. Use a local OpenTelemetry Collector or sidecar to
supply authentication and custom routing when required. Configure its OTLP
HTTP receiver to accept JSON. No proxy or redirects are used by the watcher.

The service sends one bounded cumulative snapshot at startup and every 30
seconds, with up to 3 seconds per request and no export queue. Failed exports
do not block polls, health responses or persistence and are not logged with
collector details. The next export contains cumulative counts from this
process, including transitions between exports. Shutdown cancels an active
request without waiting to flush. Counters reset on process restart; the
SQLite findings journal and health endpoint remain authoritative. Configure
your collector to keep streams for different watcher processes separate.

| Metric | Unit | Meaning |
| --- | --- | --- |
| `domainor.polls` | events | Completed polls with outcomes `covered` and `coverage_lost` |
| `domainor.coverage.losses`, `domainor.coverage.recoveries` | events | Transitions into coverage loss and back to full coverage |
| `domainor.poll.duration` | seconds | Cumulative poll duration histogram with fixed buckets |
| `domainor.coverage.established` | 0/1 | A complete covered poll has occurred in this process |
| `domainor.coverage.lost` | 0/1 | Latest completed poll had incomplete coverage; absent before completion |
| `domainor.coverage.age` | seconds | Time since the last covered completion; absent until the first covered poll |
| `domainor.poll.stale` | 0/1 | Same idle-start grace and in-flight deadline as health |
| `domainor.poll.in_flight` | 0/1 | A poll started and has not completed |
| `domainor.poll.age` | seconds | Time since the latest completion; absent before the first completion |
| `domainor.baselines.pending` | baselines | Targets confirmed to have no persisted baseline at the latest poll; absent before completion, for edge, or when any baseline read or first-snapshot write is unconfirmed |
| `domainor.drift.current` | findings | Confirmed findings in the latest completed poll; absent before completion |
| `domainor.drift.polls` | polls | Cumulative completed polls containing confirmed drift; not a unique-incident count |
| `domainor.drift.unacknowledged` | 0/1 | Outstanding persisted or deferred drift; absent when state is unavailable |
| `domainor.coverage.failures` | failures | Cumulative failures by stage: `observation`, `deferred_flush`, or `persist` (includes snapshot reads) |
| `domainor.evidence.deferred` | entries | Outstanding in-memory evidence entries; absent when state is unavailable |
| `domainor.evidence.omitted` | findings | Cumulative omissions recorded on commit by sink: `journal` or `pending`. Excludes routine journal aging, acknowledgment, and expired pending ranges (inspect those gaps in SQLite). |

Labels are limited to the configured check kinds `dns`, `ct`, `edge` and
`security`, and the fixed outcomes, stages and sinks above. No domain, endpoint, fingerprint,
credential or raw error is exported. A pending baseline is not itself a
coverage error. For alerting, use increments in `coverage.losses` to catch
brief outages and `coverage.lost` for current loss; alert separately on
`poll.stale`, on a sustained high coverage age, and on missing telemetry (for
example, no samples for 90 seconds). Use `drift.polls` to catch transient findings
even when the current count is zero. Rising `evidence.deferred` means evidence is
still held only in memory; investigate increases in `evidence.omitted` before
acknowledging the affected check. Missing telemetry is unknown coverage,
not a clean poll. During onboarding, use `coverage.established` and
`baselines.pending` rather than treating an absent age as zero.
