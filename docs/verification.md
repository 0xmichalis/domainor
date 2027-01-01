# What a healthy result verifies

The watcher trusts the operator’s configuration, approved local files, system clock, local SQLite state and TLS trust roots. Treat each provider’s response as a claim. Source independence depends on who controls the data. Two hostnames, API clients or exports of the same database can share the same failure. Never derive an approval by automatically copying the response under test.

| Check | Evidence required for a clean result |
| --- | --- |
| Recursive DNS | The watcher queries Google Public DNS, Quad9 and Cloudflare in parallel. It accepts the first two replies that agree on the response code, authentication bit, requested record set and CNAME target. Each provider gets one vote. Without a matching pair the check reports lost coverage. Two matching SERVFAIL replies report a resolver failure. Each CNAME hop is queried again. Cached TTLs, answer order and TXT chunk boundaries are ignored. Duplicate TXT records affect agreement. |
| Protective DNS reputation (optional) | A separate TLS-authenticated Quad9 threat-blocking endpoint reports policy blocks for configured names. Explicit provider markers count as a finding; ambiguous responses or provider failure report lost coverage. This is one provider's policy observation, never an independent DNS vote or proof of domain safety. |
| [HSTS](domain-security.md#optional-hsts-monitoring) (optional) | Each host serves one active policy on the first HTTPS response to `GET /`. A clean result can include short lifetimes or an apex policy without subdomain coverage. Other paths, HTTP redirects and browser preload status remain unverified. |
| Authoritative DNS | All advertised nameservers must respond over TCP, with at least two distinct responding IP addresses. Each must agree with recursive answers for the monitored records and DNSKEYs, and with the other authorities on TTLs and keys. Servers under one operator can share a fault. For signed zones the watcher checks the validating resolvers’ SOA authentication results. |
| Registration | The configured registry must agree with the independent RDAP reference on every monitored field. Published nameservers and DS information must also agree with DNS. Without published DS data, the DNS baseline tracks the DS record set. Registration failures still allow independently corroborated DNS changes to be recorded. A registry-only field, such as a private lifecycle detail, needs an independently approved local reference. |
| Certificate transparency | Cert Spotter’s unexpired inventory must match a fresh independent inventory, including fingerprints, validity, in-scope names and issuer CAA domains. A certificate present on only one side prevents a clean result even when Cert Spotter returns an empty incremental page. |
| Pages and private provider APIs | The observed script inventory, asset bytes or reported configuration must match the operator’s local manifest. This verifies the response seen from this network against approved contents. Private configuration can still be misreported and responses can vary by client. [Manifest and fingerprint formats](edge.md) |

Every outbound HTTPS hostname lookup also requires corroborated public A and AAAA answers. The DoH endpoints bootstrap from their operators’ published IPs and verify TLS hostnames. Legitimate propagation, geo-dependent answers and divergent caches can cause coverage loss. Agreement can miss a fault shared by the sources. [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/migration) · [Quad9](https://quad9.net/news/blog/quad9-enables-dnssec-on-all-service-endpoints/) · [Cloudflare DNS](https://developers.cloudflare.com/1.1.1.1/ip-addresses/)

When only the apex A answers or their authoritative TTLs disagree, DNS status reports lost coverage with `dns_apex_a_sources_disagree`. The watcher keeps the last corroborated apex IPv4 records and TTLs and advances the baseline for independently corroborated records, including configured subdomains. Once the apex A answers and TTLs agree again, they are compared with the last corroborated apex A baseline.

## Record evidence provenance

The optional source IDs describe the lineage that matters for your threat model, not the URL or filename. Use a short private label (1–64 ASCII letters, digits, hyphens or underscores) for the operator and collection pipeline. If two frontends use the same upstream database or operator in the scope you care about, use the same label. Labels are compared without regard to case. Do not put credentials in the labels or add them to reports.

```toml
# Optional top-level metadata. Set operator_verified only after independent review.
edge_evidence_sources = { observation = "live-service", corroboration = "reviewed-build" }

[[domains]]
name = "example.com"
evidence_sources.dns = { observation = "public-resolvers", corroboration = "zone-authority" }
evidence_sources.ct = { observation = "cert-primary", corroboration = "independent-inventory" }
```

- **DNS:** Identify each recursive operator and the authoritative operator from delegation and service records. Check forwarding arrangements, shared infrastructure and DNSSEC trust roots. Corroboration through separate resolvers is useful, but they still query the published zone; it does not independently verify the zone operator's intent. Distinct nameserver IPs do not establish distinct administrative control.
- **CT:** Check who runs reference collection, whether it polls CT logs directly, and whether it uses a different collection and normalization pipeline. Different hostnames and local files can still reuse the issuance provider's data. The existing same-host reference rejection stays in place. The other CT logs or collectors in scope must independently discover unexpected issuances; sharing globally published CT logs is expected and is not the same as reusing one provider's processed inventory.
- **Approved edge manifest:** Record the exact reviewed deployment, artifact or infrastructure revision and confirm approval against that source outside the observed page or private API. A checked-in manifest copied from a live response, or a moving deploy alias controlled by the edge provider, does not independently approve the observed result. For a manifest with several targets, only attest it if the workflow is independent for all of them.

`domainor review` reports `evidence_sources` per domain. `source_reused` flags matching labels even if the configuration also says `operator_verified = true`. `unknown` covers missing metadata and independently named sources not yet verified by an operator. `operator_verified` means the operator asserted that they checked the distinct pipelines; the watcher does not validate their ownership or upstream dependencies. The report never prints source labels, reference URLs, approval paths or credentials.

The DNS entry covers public security lookups, not the continuous authoritative baseline poll. Its source assessment is separate from the actual findings and coverage errors. CT and edge entries, when configured, carry `configuration_only`: a public security review does not run either check. Source metadata does not modify comparisons, stored baselines, health or exit codes. A clean comparison, including in an existing config with no metadata, is evidence of agreement within the check's scope, not proof of independent sources.

## Registration evidence

Set `rdap_approval = "approved-registration.json"` beside the domain’s `rdap_base`. Supply a standard RDAP domain object with the monitored fields for that exact domain. Use independently reviewed registrar records, delegation instructions and registration dates to approve its contents. The watcher normalizes names, DS digests, sets and event times. It ignores the registry database refresh timestamp. A locally approved RDAP error object with `"errorCode": 404` can corroborate a registry 404. Leave both fields unset for zones where you only monitor public DNS and mail settings.

A registry approval mismatch is recorded as drift and preserves the last verified snapshot. If the registration check fails, the watcher still records changes to corroborated DNS records, authoritative TTLs and DNSKEYs. When the registry omits `dsData`, the watcher tracks DS changes through DNS, even if the registry publishes other DNSSEC fields. After a legitimate change, review it against independent records and update the approval file.

### Registrar expiry only

`security.registrar_expiry` compares the reviewed RFC 3339 instant with the registrar's `registrar expiration` event for the exact domain. An `expiration` event describes registry expiry and cannot substitute for it. A different instant raises `rdap_registrar_expiry_mismatch`. After a renewal, verify the new deadline against the registrar account before changing the approved value.

The security check warns at 90, 60, 30 and 7 days and at expiry using the earlier of the two dates. A failed lookup, missing event or conflicting dates report lost coverage. The approved deadline still triggers warnings during that gap. The DNS check continues tracking delegation and DS through DNS. Full registration and lock checks remain unavailable. JSON reviews identify this scope with `"registration_scope": "registrar_expiry_only"`.

## Certificate evidence

Set `ct_reference = { file = "independent-ct-inventory.json" }` to a JSON file from a second CT monitor, or use `ct_reference = { url = "https://monitor.example.net/inventories/example.com.json" }` for an independently operated HTTPS inventory. The source must independently discover issuances, including unexpected ones, and identify issuer CAA domains. A list of certificates you intended to issue would omit the very certificates the check is meant to find. The watcher rejects a reference URL on the configured primary hostname. The operator verifies who runs it and where its data comes from.

The following illustrates the inventory format; the timestamp and fingerprint represent fixture data.

```json
{
  "domain": "example.com",
  "observed_at": "2026-12-09T00:00:00Z",
  "issuances": [{
    "cert_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "dns_names": ["example.com", "*.example.com"],
    "not_before": "2026-12-01T00:00:00Z",
    "not_after": "2027-03-01T00:00:00Z",
    "issuer": { "caa_domains": ["issuer.example"] }
  }]
}
```

Use the DER SHA-256 fingerprint of the certificate or precertificate, consistent with Cert Spotter’s reported fingerprint. Include the entire domain and its subdomains. Publish local inventories atomically after a successful collection. Their observation time must be less than 24 hours old and cannot be in the future. The watcher compares normalized timestamps, sets of in-scope names including wildcard scope, and issuer identifiers. It detects additions and omissions in either direction. It can only detect issuances visible to at least one source. [Cert Spotter issuance fields](https://sslmate.com/help/reference/ct_search_api_v1)
