use hickory_proto::rr::{Name, RecordType};
use std::collections::{BTreeMap, BTreeSet};

use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::time::Instant;

use crate::config::{Domain, dns_name};
use crate::http;
use crate::input::{Result, file, https};

const MAX_RDAP_BODY: usize = 384 * 1024;
const MAX_RDAP_ITEMS: usize = 128;

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct Registration {
    pub nameservers: Option<BTreeSet<String>>,
    secure_dns: Option<SecureDns>,
    pub(super) status: Option<BTreeSet<String>>,
    registrar: Option<BTreeSet<Registrar>>,
    events: Option<BTreeSet<Event>>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct SecureDns {
    delegation_signed: Option<bool>,
    zone_signed: Option<bool>,
    #[serde(default)]
    ds_data: Option<BTreeSet<Ds>>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase")]
struct Ds {
    key_tag: u16,
    algorithm: u8,
    digest_type: u8,
    digest: String,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Ord, PartialOrd, Serialize)]
struct Registrar {
    handle: Option<String>,
    public_ids: BTreeSet<PublicId>,
    names: BTreeSet<String>,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Ord, PartialOrd, Serialize)]
struct PublicId {
    #[serde(rename = "type")]
    kind: String,
    identifier: String,
}

#[derive(Clone, Deserialize, PartialEq, Eq, Ord, PartialOrd, Serialize)]
struct Event {
    action: String,
    instant: (i64, u32),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DomainResponse {
    object_class_name: String,
    ldh_name: String,
    nameservers: Option<Vec<Nameserver>>,
    #[serde(rename = "secureDNS")]
    secure_dns: Option<SecureDns>,
    status: Option<Vec<String>>,
    entities: Option<Vec<Entity>>,
    events: Option<Vec<RawEvent>>,
    #[serde(default)]
    notices: Vec<Notice>,
    #[serde(default)]
    remarks: Vec<Notice>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Nameserver {
    ldh_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entity {
    #[serde(default)]
    roles: Vec<String>,
    handle: Option<String>,
    #[serde(default)]
    public_ids: BTreeSet<PublicId>,
    vcard_array: Option<Value>,
}

#[derive(Deserialize)]
struct Notice {
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawEvent {
    event_action: String,
    event_date: String,
}

pub enum Observation {
    Skipped,
    Absent,
    Registered(Registration),
}

pub async fn observe(client: &Client, domain: &Domain, deadline: Instant) -> Result<Observation> {
    let Some(base) = &domain.rdap_base else {
        return Ok(Observation::Skipped);
    };
    let path = domain
        .rdap_approval
        .as_ref()
        .ok_or("rdap_approval_missing")?;
    let bytes = file(path, MAX_RDAP_BODY).map_err(|_| "rdap_approval_unavailable")?;
    let value = crate::strict_json::parse(&bytes)?;
    let status = if value.get("errorCode").and_then(Value::as_u64) == Some(404) {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    let approved = decode_value(&domain.name, status, value)?;
    let live = fetch_domain(client, base, &domain.name, deadline).await?;
    if live != approved {
        return Err("rdap_approval_mismatch");
    }
    Ok(live.map_or(Observation::Absent, Observation::Registered))
}

pub(super) async fn registrar_expiry(
    client: &Client,
    base: &str,
    name: &str,
    deadline: Instant,
) -> Result<(i64, u32)> {
    let record = fetch_domain(client, base, name, deadline).await?;
    let mut dates = record
        .and_then(|registration| registration.events)
        .into_iter()
        .flatten()
        .filter(|event| event.action == "registrar expiration");
    let expiry = dates.next().ok_or("rdap_registrar_expiry_unpublished")?;
    if dates.next().is_some() {
        return Err("rdap_registrar_expiry_ambiguous");
    }
    Ok(expiry.instant)
}

async fn fetch_domain(
    client: &Client,
    base: &str,
    name: &str,
    deadline: Instant,
) -> Result<Option<Registration>> {
    let mut url = https(base)?;
    url.path_segments_mut()
        .map_err(|_| "invalid_rdap_base")?
        .pop_if_empty()
        .push("domain")
        .push(name);
    let request = client.get(url).header(
        reqwest::header::ACCEPT,
        "application/rdap+json, application/json",
    );
    let response = http::read(request, MAX_RDAP_BODY, deadline, true).await?;
    let (mime, _) = response.content_type()?;
    if !mime.eq_ignore_ascii_case("application/rdap+json")
        && !mime.eq_ignore_ascii_case("application/json")
    {
        return Err("rdap_content_type");
    }
    decode(name, response.status, &response.bytes)
}

fn decode(name: &str, status: StatusCode, bytes: &[u8]) -> Result<Option<Registration>> {
    let value = crate::strict_json::parse(bytes).map_err(|_| "rdap_invalid_json")?;
    decode_value(name, status, value)
}

fn decode_value(name: &str, status: StatusCode, value: Value) -> Result<Option<Registration>> {
    if status == StatusCode::NOT_FOUND {
        return if value.get("errorCode").and_then(Value::as_u64) == Some(404) {
            Ok(None)
        } else {
            Err("rdap_unconfirmed_absence")
        };
    }
    let raw: DomainResponse = serde_json::from_value(value).map_err(|_| "rdap_invalid_domain")?;
    if raw.object_class_name != "domain" || dns_name(&raw.ldh_name, false)? != name {
        return Err("rdap_wrong_domain");
    }
    checked_len(raw.notices.len() + raw.remarks.len())?;
    if raw.notices.iter().chain(&raw.remarks).any(|notice| {
        notice
            .kind
            .as_ref()
            .is_some_and(|kind| kind.to_ascii_lowercase().contains("truncated"))
    }) {
        return Err("rdap_truncated");
    }
    let secure_dns = raw.secure_dns.map(normalize_ds).transpose()?;
    let nameservers = raw
        .nameservers
        .map(|values| {
            checked_len(values.len())?;
            values
                .into_iter()
                .map(|entry| dns_name(&entry.ldh_name, false))
                .collect::<Result<_>>()
        })
        .transpose()?;
    let status = raw
        .status
        .map(|values| {
            checked_len(values.len())?;
            values
                .into_iter()
                .map(|value| normalized(&value))
                .collect::<Result<_>>()
        })
        .transpose()?;
    let registrar = raw
        .entities
        .map(|values| {
            checked_len(values.len())?;
            values
                .into_iter()
                .filter(|entity| {
                    entity
                        .roles
                        .iter()
                        .any(|role| role.eq_ignore_ascii_case("registrar"))
                })
                .map(registrar)
                .collect::<Result<_>>()
        })
        .transpose()?;
    let events = raw
        .events
        .map(|values| {
            checked_len(values.len())?;
            values
                .into_iter()
                .filter(|event| {
                    !event
                        .event_action
                        .eq_ignore_ascii_case("last update of RDAP database")
                })
                .map(event)
                .collect::<Result<_>>()
        })
        .transpose()?;
    Ok(Some(Registration {
        nameservers,
        secure_dns,
        status,
        registrar,
        events,
    }))
}

/// Returns whether a published DS record set was compared.
pub(super) fn verify_delegation(
    registration: Option<&Registration>,
    records: &BTreeMap<String, BTreeSet<String>>,
    apex: &Name,
    validation: super::Validation,
) -> Result<bool> {
    let Some(registration) = registration else {
        return if validation == super::Validation::Absent {
            Ok(false)
        } else {
            Err("rdap_dns_disagree")
        };
    };
    let ns = records
        .get(&super::question_key(apex, RecordType::NS))
        .ok_or("dns_missing_ns_observation")?;
    if let Some(registered) = &registration.nameservers {
        let names: BTreeSet<_> = registered.iter().map(|name| format!("{name}.")).collect();
        if names != *ns {
            return Err("rdap_dns_disagree");
        }
    }
    let ds = records
        .get(&super::question_key(apex, RecordType::DS))
        .ok_or("dns_missing_ds_observation")?;
    if let Some(secure) = &registration.secure_dns {
        if secure
            .delegation_signed
            .is_some_and(|signed| signed == ds.is_empty())
        {
            return Err("rdap_dns_disagree");
        }
        if let Some(registered) = &secure.ds_data {
            let expected: BTreeSet<_> = registered
                .iter()
                .map(|r| {
                    format!(
                        "{} {} {} {}",
                        r.key_tag,
                        r.algorithm,
                        r.digest_type,
                        r.digest.to_ascii_uppercase()
                    )
                })
                .collect();
            if expected != *ds {
                return Err("rdap_dns_disagree");
            }
            return Ok(true);
        }
    }
    Ok(false)
}

fn normalize_ds(mut secure: SecureDns) -> Result<SecureDns> {
    if let Some(records) = secure.ds_data.take() {
        checked_len(records.len())?;
        let mut canonical = BTreeSet::new();
        for mut record in records {
            if record.digest.is_empty()
                || record.digest.len() > 512
                || !record.digest.len().is_multiple_of(2)
                || !record.digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err("rdap_invalid_ds");
            }
            record.digest.make_ascii_lowercase();
            canonical.insert(record);
        }
        secure.ds_data = Some(canonical);
    }
    Ok(secure)
}

fn registrar(entity: Entity) -> Result<Registrar> {
    checked_len(entity.public_ids.len())?;
    for id in &entity.public_ids {
        bounded(&id.kind)?;
        bounded(&id.identifier)?;
    }
    if let Some(handle) = &entity.handle {
        bounded(handle)?;
    }
    let mut names = BTreeSet::new();
    if let Some(vcard) = entity.vcard_array {
        let properties = vcard
            .get(1)
            .and_then(Value::as_array)
            .ok_or("rdap_invalid_registrar")?;
        checked_len(properties.len())?;
        for property in properties {
            if matches!(property.get(0).and_then(Value::as_str), Some("fn" | "org")) {
                let value = property.get(3).ok_or("rdap_invalid_registrar")?;
                if let Some(parts) = value.as_array() {
                    checked_len(parts.len())?;
                    for part in parts {
                        let name = part.as_str().ok_or("rdap_invalid_registrar")?;
                        bounded(name)?;
                        names.insert(name.trim().to_owned());
                    }
                } else {
                    let name = value.as_str().ok_or("rdap_invalid_registrar")?;
                    bounded(name)?;
                    names.insert(name.trim().to_owned());
                }
            }
        }
    }
    Ok(Registrar {
        handle: entity.handle,
        public_ids: entity.public_ids,
        names,
    })
}

fn event(raw: RawEvent) -> Result<Event> {
    let action = normalized(&raw.event_action)?;
    let date = OffsetDateTime::parse(&raw.event_date, &Rfc3339).map_err(|_| "rdap_invalid_date")?;
    Ok(Event {
        action,
        instant: (date.unix_timestamp(), date.nanosecond()),
    })
}

fn bounded(value: &str) -> Result<()> {
    if value.len() > 512 {
        return Err("rdap_field_limit");
    }
    Ok(())
}

fn normalized(value: &str) -> Result<String> {
    bounded(value)?;
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Err("rdap_invalid_field");
    }
    Ok(value)
}

fn checked_len(count: usize) -> Result<()> {
    if count > MAX_RDAP_ITEMS {
        return Err("rdap_item_limit");
    }
    Ok(())
}

impl Registration {
    pub fn changes(&self, previous: &Self) -> [(&'static str, bool); 5] {
        [
            (
                "rdap_delegation_changed",
                self.nameservers != previous.nameservers,
            ),
            ("rdap_ds_changed", self.secure_dns != previous.secure_dns),
            ("rdap_status_changed", self.status != previous.status),
            (
                "rdap_registrar_changed",
                self.registrar != previous.registrar,
            ),
            ("rdap_events_changed", self.events != previous.events),
        ]
    }

    pub fn expiry(&self) -> Option<i64> {
        self.events
            .as_ref()?
            .iter()
            .filter(|event| event.action == "expiration")
            .map(|event| event.instant.0)
            .min()
    }
}

pub fn expiry_threshold(expiration: i64, now: i64) -> Option<&'static str> {
    let seconds = expiration.saturating_sub(now);
    if seconds <= 0 {
        return Some("rdap_expired");
    }
    [
        (7, "rdap_expires_7d"),
        (30, "rdap_expires_30d"),
        (60, "rdap_expires_60d"),
        (90, "rdap_expires_90d"),
    ]
    .into_iter()
    .find(|(days, _)| seconds <= days * 86_400)
    .map(|(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_needs_independent_support_for_positive_and_negative_claims() -> Result<()> {
        use crate::test_http::{Fixture, Request};
        use std::time::Duration;
        let positive =
            br#"{"objectClassName":"domain","ldhName":"example.test","status":["active"]}"#;
        let negative = br#"{"errorCode":404}"#;
        let fixture = Fixture::start(&["registry.test"], move |request| {
            assert!(request.authorization.is_none());
            Ok(if request.target.starts_with("/gone/") {
                Request::response(
                    "404 Not Found",
                    "Content-Type: application/rdap+json\r\n",
                    negative,
                )
            } else {
                Request::response(
                    "200 OK",
                    "Content-Type: application/rdap+json\r\n",
                    positive,
                )
            })
        })
        .await?;
        let tmp = tempfile::tempdir().map_err(|_| "fixture_dir")?;
        let path = tmp.path().join("approved.json");
        let mut domain = Domain {
            name: "example.test".into(),
            rdap_base: None,
            rdap_approval: None,
            security: Default::default(),
            evidence_sources: Default::default(),
            ct_reference: None,
            dns: true,
            ct: false,
            txt_names: Vec::new(),
            subdomains: Vec::new(),
            allowed_wildcards: BTreeSet::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(3);
        assert!(matches!(
            observe(&fixture.client, &domain, deadline).await?,
            Observation::Skipped
        ));
        domain.rdap_base = Some("https://registry.test/".into());
        assert_eq!(
            observe(&fixture.client, &domain, deadline).await.err(),
            Some("rdap_approval_missing")
        );
        domain.rdap_approval = Some(path.clone());
        std::fs::write(&path, positive).map_err(|_| "fixture_write")?;
        assert!(matches!(
            observe(&fixture.client, &domain, deadline).await?,
            Observation::Registered(_)
        ));
        domain.rdap_base = Some("https://registry.test/gone/".into());
        assert_eq!(
            observe(&fixture.client, &domain, deadline).await.err(),
            Some("rdap_approval_mismatch")
        );
        std::fs::write(&path, negative).map_err(|_| "fixture_write")?;
        assert!(matches!(
            observe(&fixture.client, &domain, deadline).await?,
            Observation::Absent
        ));
        Ok(())
    }

    #[test]
    fn delegation_and_ds_must_match_dns_even_after_local_approval() -> Result<()> {
        use crate::dns::Validation;
        let name = crate::dns::name("example.test")?;
        let data = br#"{"objectClassName":"domain","ldhName":"example.test",
          "nameservers":[{"ldhName":"ns.example.test"}],
          "secureDNS":{"delegationSigned":true,"dsData":[{"keyTag":42,"algorithm":13,"digestType":2,"digest":"abababababababababababababababababababababababababababababababab"}]}}"#;
        let registered = decode("example.test", StatusCode::OK, data)?;
        let mut facts = BTreeMap::from([
            (
                "example.test. NS".to_owned(),
                BTreeSet::from(["ns.example.test.".to_owned()]),
            ),
            (
                "example.test. DS".to_owned(),
                BTreeSet::from([
                    "42 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB"
                        .to_owned(),
                ]),
            ),
        ]);
        let check = |records: &BTreeMap<_, _>| {
            verify_delegation(
                registered.as_ref(),
                records,
                &name,
                Validation::Authenticated,
            )
        };
        assert_eq!(check(&facts), Ok(true));
        facts.insert(
            "example.test. DS".into(),
            BTreeSet::from([
                "42 13 2 CDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCD".into(),
            ]),
        );
        assert_eq!(check(&facts), Err("rdap_dns_disagree"));
        facts.insert(
            "example.test. DS".into(),
            BTreeSet::from([
                "42 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB".into(),
            ]),
        );
        facts.insert("example.test. NS".into(), BTreeSet::new());
        assert_eq!(check(&facts), Err("rdap_dns_disagree"));
        assert_eq!(
            verify_delegation(None, &facts, &name, Validation::Authenticated),
            Err("rdap_dns_disagree")
        );
        Ok(())
    }

    #[test]
    fn normalize_and_distinguish_absence() -> Result<()> {
        let fixture = br#"{"objectClassName":"domain","ldhName":"EXAMPLE.TEST","status":["active","active"],"nameservers":[{"ldhName":"NS2.EXAMPLE.TEST."},{"ldhName":"ns1.example.test"}],"secureDNS":{"dsData":[{"keyTag":1,"algorithm":13,"digestType":2,"digest":"ABCD"}]},"entities":[{"roles":["registrar"],"handle":"1","vcardArray":["vcard",[["fn",{},"text","Registrar"]]]}],"events":[{"eventAction":"expiration","eventDate":"2030-02-01T01:00:00+01:00"},{"eventAction":"last update of RDAP database","eventDate":"2030-02-01T00:00:00Z"}]}"#;
        let registration =
            decode("example.test", StatusCode::OK, fixture)?.ok_or("registration missing")?;
        assert_eq!(
            registration.nameservers,
            Some(BTreeSet::from([
                "ns1.example.test".to_owned(),
                "ns2.example.test".to_owned()
            ]))
        );
        assert_eq!(registration.expiry(), Some(1_896_134_400));
        assert!(
            decode(
                "example.test",
                StatusCode::NOT_FOUND,
                br#"{"errorCode":404}"#
            )?
            .is_none()
        );
        assert_eq!(
            decode("example.test", StatusCode::NOT_FOUND, br#"{}"#).err(),
            Some("rdap_unconfirmed_absence")
        );
        assert_eq!(
            decode("other.test", StatusCode::OK, fixture).err(),
            Some("rdap_wrong_domain")
        );
        Ok(())
    }

    #[test]
    fn thresholds_are_inclusive() {
        for (days, code) in [
            (7, "rdap_expires_7d"),
            (30, "rdap_expires_30d"),
            (60, "rdap_expires_60d"),
            (90, "rdap_expires_90d"),
        ] {
            assert_eq!(expiry_threshold(days * 86_400, 0), Some(code));
            assert_ne!(expiry_threshold(days * 86_400 + 1, 0), Some(code));
        }
        assert_eq!(expiry_threshold(0, 0), Some("rdap_expired"));
        assert_eq!(expiry_threshold(-1, 0), Some("rdap_expired"));
        assert_eq!(expiry_threshold(90 * 86_400 + 1, 0), None);
    }
}
