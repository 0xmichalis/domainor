use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use reqwest::header::HeaderValue;
use url::{Host, Url};

use crate::net::public_ip;

pub type Result<T> = std::result::Result<T, &'static str>;
pub const MAX_URL: usize = 2048;

pub fn file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let metadata = fs::metadata(path).map_err(|_| "input_unreadable")?;
    if !metadata.is_file() || metadata.len() > limit as u64 {
        return Err("input_size_or_type");
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| "input_unreadable")?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "input_unreadable")?;
    if bytes.len() > limit {
        return Err("input_size_or_type");
    }
    Ok(bytes)
}

pub fn https(raw: &str) -> Result<Url> {
    // Reject credentials even when the userinfo normalizes to an empty string.
    let (scheme, rest) = raw.split_once("://").ok_or("invalid_https_url")?;
    let authority = rest
        .split(['/', '?', '#', '\\'])
        .next()
        .ok_or("invalid_https_url")?;
    if raw.len() > MAX_URL
        || !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains('@')
        || raw
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b'\\')
    {
        return Err("invalid_https_url");
    }
    let url = Url::parse(raw).map_err(|_| "invalid_https_url")?;
    if url.port_or_known_default() != Some(443)
        || url.host_str().is_none()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err("invalid_https_url");
    }
    let public = match url.host() {
        Some(Host::Ipv4(address)) => public_ip(address.into()),
        Some(Host::Ipv6(address)) => public_ip(address.into()),
        _ => true,
    };
    if !public {
        return Err("https_destination_not_public");
    }
    Ok(url)
}

pub fn bearer(key: &str) -> Result<Option<HeaderValue>> {
    let Some(token) = std::env::var_os(key) else {
        return Ok(None);
    };
    let token = token.into_string().map_err(|_| "invalid_bearer")?;
    if token.is_empty() || token.len() > 2048 || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err("invalid_bearer");
    }
    let mut header =
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "invalid_bearer")?;
    header.set_sensitive(true);
    Ok(Some(header))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_https_and_rejected_url_components() -> Result<()> {
        assert_eq!(
            https("HTTPS://Example.Test:443/path")?,
            https("https://example.test/path")?
        );
        for url in [
            "https://@example.test/",
            "https://user:sentinel-secret@example.test/",
            "https://example.test/#",
            "https://example.test:444/",
            "http://example.test/",
        ] {
            assert_eq!(https(url).err(), Some("invalid_https_url"));
        }
        for url in [
            "https://127.1/",
            "https://0x7f000001/",
            "https://[::ffff:127.0.0.1]/",
        ] {
            assert_eq!(https(url).err(), Some("https_destination_not_public"));
        }
        Ok(())
    }
}
