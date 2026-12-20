use reqwest::header::HeaderMap;
use serde::Deserialize;
use serde_json::{Map, Value};
use url::Url;

use super::{MAX_API_BODY, sha256};
use crate::input::Result;
use crate::strict_json::{parse, validate_numbers};

#[derive(Clone, Copy)]
pub enum Kind {
    WorkersRoutes,
    TunnelConfig,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::WorkersRoutes => "workers_routes",
            Self::TunnelConfig => "tunnel_config",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "workers_routes" => Ok(Self::WorkersRoutes),
            "tunnel_config" => Ok(Self::TunnelConfig),
            _ => Err("invalid_snapshot_kind"),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Entry {
    WorkersRoutes {
        zone_id: String,
        sha256: String,
    },
    TunnelConfig {
        account_id: String,
        tunnel_id: String,
        sha256: String,
    },
}

impl Entry {
    pub fn kind(&self) -> Kind {
        match self {
            Self::WorkersRoutes { .. } => Kind::WorkersRoutes,
            Self::TunnelConfig { .. } => Kind::TunnelConfig,
        }
    }

    pub fn digest(&self) -> &str {
        match self {
            Self::WorkersRoutes { sha256, .. } | Self::TunnelConfig { sha256, .. } => sha256,
        }
    }

    pub fn url(&self) -> Result<Url> {
        let path = match self {
            Self::WorkersRoutes { zone_id, .. } if hex_id(zone_id) => {
                format!("zones/{zone_id}/workers/routes")
            }
            Self::TunnelConfig {
                account_id,
                tunnel_id,
                ..
            } if hex_id(account_id) && uuid(tunnel_id) => {
                format!("accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations")
            }
            _ => return Err("invalid_cloudflare_id"),
        };
        Url::parse(&format!("https://api.cloudflare.com/client/v4/{path}"))
            .map_err(|_| "invalid_cloudflare_endpoint")
    }
}

fn hex_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

pub fn digest(kind: Kind, input: &[u8], headers: &HeaderMap) -> Result<String> {
    // The API can express pagination in either the envelope or a Link header.
    if headers.contains_key("link") || headers.contains_key("content-range") {
        return Err("cloudflare_pagination");
    }
    let envelope = snapshot(input)?;
    canonical(kind, api_result(kind, &envelope)?)
}

pub fn approved_digest(kind: Kind, input: &[u8]) -> Result<String> {
    let value = snapshot(input)?;
    let approved = if value.get("success").is_some() && value.get("result").is_some() {
        api_result(kind, &value)?
    } else {
        &value
    };
    canonical(kind, approved)
}

fn snapshot(input: &[u8]) -> Result<Value> {
    if input.len() > MAX_API_BODY {
        return Err("cloudflare_body_limit");
    }
    let value = parse(input)?;
    validate_numbers(input)?;
    Ok(value)
}

fn api_result(kind: Kind, envelope: &Value) -> Result<&Value> {
    let result = envelope.get("result").ok_or("invalid_cloudflare_result")?;
    if envelope.get("success").and_then(Value::as_bool) != Some(true)
        || envelope
            .get("errors")
            .is_some_and(|errors| errors.as_array().is_none_or(|errors| !errors.is_empty()))
    {
        return Err("cloudflare_unsuccessful");
    }
    match kind {
        Kind::WorkersRoutes => {
            let routes = result.as_array().ok_or("invalid_cloudflare_result")?;
            check_pagination(envelope, routes.len())?;
            Ok(result)
        }
        Kind::TunnelConfig => {
            check_pagination(envelope, 1)?;
            result.get("config").ok_or("invalid_cloudflare_result")
        }
    }
}

fn canonical(kind: Kind, value: &Value) -> Result<String> {
    let bytes = match kind {
        Kind::WorkersRoutes => {
            let routes = value.as_array().ok_or("invalid_cloudflare_result")?;
            if routes.len() > 2_000 {
                return Err("cloudflare_route_limit");
            }
            canonical_routes(routes)?
        }
        Kind::TunnelConfig if value.is_object() => {
            serde_json_canonicalizer::to_vec(value).map_err(|_| "invalid_cloudflare_result")?
        }
        Kind::TunnelConfig => return Err("invalid_cloudflare_result"),
    };
    Ok(sha256(&bytes))
}

fn check_pagination(envelope: &Value, count: usize) -> Result<()> {
    let info = envelope.get("result_info").filter(|info| !info.is_null());
    if info.is_some_and(|info| !info.is_object()) {
        return Err("cloudflare_pagination");
    }
    for layer in std::iter::once(envelope).chain(info) {
        for key in [
            "next",
            "next_cursor",
            "cursor",
            "next_page",
            "previous",
            "previous_cursor",
            "before",
            "after",
        ] {
            if layer
                .get(key)
                .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
            {
                return Err("cloudflare_pagination");
            }
        }
        if let Some(cursors) = layer.get("cursors").filter(|value| !value.is_null()) {
            let cursors = cursors.as_object().ok_or("cloudflare_pagination")?;
            if cursors
                .values()
                .any(|value| !value.is_null() && value.as_str() != Some(""))
            {
                return Err("cloudflare_pagination");
            }
        }
        for (key, max) in [
            ("page", 1),
            ("total_pages", 1),
            ("count", count as u64),
            ("total_count", count as u64),
        ] {
            if layer.get(key).is_some_and(|value| {
                value.as_u64().is_none_or(|number| {
                    if matches!(key, "count" | "total_count") {
                        number != max
                    } else {
                        number > max
                    }
                })
            }) {
                return Err("cloudflare_pagination");
            }
        }
        if layer
            .get("has_more")
            .is_some_and(|value| value.as_bool() != Some(false))
            || layer
                .get("per_page")
                .is_some_and(|value| value.as_u64().is_none_or(|size| size < count as u64))
        {
            return Err("cloudflare_pagination");
        }
    }
    // A full page without explicit totals has no proof that the list ended.
    if let Some(info) = info
        && info.get("per_page").and_then(Value::as_u64) == Some(count as u64)
        && info.get("total_count").is_none()
        && info.get("total_pages").is_none()
        && info.get("has_more").is_none()
    {
        return Err("cloudflare_pagination");
    }
    Ok(())
}

fn canonical_routes(routes: &[Value]) -> Result<Vec<u8>> {
    let mut representations = Vec::with_capacity(routes.len());
    for route in routes {
        let route = route.as_object().ok_or("invalid_cloudflare_route")?;
        let pattern = route
            .get("pattern")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or("invalid_cloudflare_route")?;
        let mut identity = Map::new();
        identity.insert("pattern".to_owned(), Value::String(pattern.to_owned()));
        for key in [
            "script",
            "service",
            "environment",
            "request_limit_fail_open",
        ] {
            let field = route.get(key).unwrap_or(&Value::Null);
            let valid = if key == "request_limit_fail_open" {
                field.is_boolean()
            } else {
                field.is_string()
            };
            if !valid && !field.is_null() {
                return Err("invalid_cloudflare_route");
            }
            identity.insert(key.to_owned(), field.clone());
        }
        representations.push(
            serde_json_canonicalizer::to_vec(&identity).map_err(|_| "invalid_cloudflare_route")?,
        );
    }
    representations.sort_unstable();
    let mut result = vec![b'['];
    for (index, representation) in representations.iter().enumerate() {
        if index != 0 {
            result.push(b',');
        }
        result.extend_from_slice(representation);
    }
    result.push(b']');
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(kind: Kind, text: &str) -> Result<String> {
        digest(kind, text.as_bytes(), &HeaderMap::new())
    }

    #[test]
    fn offline_raw_snapshots_and_fractions() -> Result<()> {
        let fractional = br#"{"share":0.125,"nested":{"multiplier":2e-1}}"#;
        let expected = sha256(br#"{"nested":{"multiplier":0.2},"share":0.125}"#);
        assert_eq!(approved_digest(Kind::TunnelConfig, fractional)?, expected);
        assert_eq!(
            approved_digest(Kind::TunnelConfig, br#"{"unsafe":9007199254740992e0}"#),
            Err("unsafe_json_number")
        );
        assert_eq!(
            approved_digest(Kind::WorkersRoutes, br#"[]"#)?,
            sha256(b"[]")
        );
        Ok(())
    }

    #[test]
    fn route_identity_order_and_pagination() -> Result<()> {
        let first = r#"{"success":true,"result":[{"pattern":"b","environment":"prod"},{"pattern":"a","id":"ignore"}]}"#;
        let reordered = r#"{"result":[{"pattern":"a","service":null},{"environment":"prod","pattern":"b","script":null}],"success":true}"#;
        let changed = reordered.replace("prod", "preview");
        assert_eq!(
            hash(Kind::WorkersRoutes, first)?,
            hash(Kind::WorkersRoutes, reordered)?
        );
        assert_ne!(
            hash(Kind::WorkersRoutes, first)?,
            hash(Kind::WorkersRoutes, &changed)?
        );
        for pagination in [
            r#"{"page":1,"total_pages":2}"#,
            r#"{"page":2,"total_count":2}"#,
            r#"{"cursors":{"after":"opaque"}}"#,
            r#"{"count":2,"per_page":2}"#,
            r#"{"total_count":3}"#,
        ] {
            let partial = first.replacen("{", &format!(r#"{{"result_info":{pagination},"#), 1);
            assert_eq!(
                hash(Kind::WorkersRoutes, &partial),
                Err("cloudflare_pagination")
            );
        }
        Ok(())
    }

    #[test]
    fn tunnel_keys_ordered_arrays_preserved() -> Result<()> {
        let start = r#"{"success":true,"result":{"config":{"b":4,"a":[{"b":2,"a":1},3]}}}"#;
        let reordered = r#"{"success":true,"result":{"config":{"a":[{"a":1,"b":2},3],"b":4}}}"#;
        assert_eq!(
            hash(Kind::TunnelConfig, start)?,
            hash(Kind::TunnelConfig, reordered)?
        );
        assert_ne!(
            hash(Kind::TunnelConfig, start)?,
            hash(
                Kind::TunnelConfig,
                &reordered.replace(r#"[{"a":1,"b":2},3]"#, r#"[3,{"a":1,"b":2}]"#)
            )?
        );
        assert_eq!(
            hash(Kind::TunnelConfig, &start.replace("4", "9007199254740992")),
            Err("unsafe_json_number")
        );
        Ok(())
    }
}
