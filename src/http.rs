use std::time::Duration;

use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, HeaderMap};
use reqwest::{Client, RequestBuilder, StatusCode};
use tokio::time::Instant;
use url::Url;

use crate::input::Result;
use crate::net::{DOH_PROVIDERS, PublicHosts, QUAD9_PROTECTIVE};

pub struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub bytes: Vec<u8>,
}

pub fn client() -> Result<Client> {
    let bootstrap = with_bootstrap(builder())?
        .build()
        .map_err(|_| "http_client_unavailable")?;
    let hosts = PublicHosts {
        bootstrap,
        slots: std::sync::Arc::new(tokio::sync::Semaphore::new(16)),
    };
    with_bootstrap(builder().dns_resolver2(hosts))?
        .build()
        .map_err(|_| "http_client_unavailable")
}

fn with_bootstrap(mut builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
    // The bootstrap addresses come from the resolver operators. TLS still
    // authenticates each DoH service by its hostname.
    for resolver in DOH_PROVIDERS
        .iter()
        .chain(std::iter::once(&QUAD9_PROTECTIVE))
    {
        let addresses = resolver
            .bootstrap
            .iter()
            .map(|address| address.parse())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| "invalid_resolver_bootstrap")?;
        builder = builder.resolve_to_addrs(resolver.host, &addresses);
    }
    Ok(builder)
}

pub fn builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .no_proxy()
        .user_agent("domainor")
        .pool_max_idle_per_host(2)
        .pool_idle_timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(12))
}

pub fn host(url: &Url) -> String {
    url.host_str().unwrap_or_default().to_owned()
}

pub async fn read(
    request: RequestBuilder,
    limit: usize,
    deadline: Instant,
    allow_not_found: bool,
) -> Result<Response> {
    if Instant::now() >= deadline {
        return Err("deadline_exceeded");
    }
    tokio::time::timeout_at(deadline, async {
        let mut response = request
            .header(ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| "http_request_failed")?;
        let status = response.status();
        if status != StatusCode::OK && !(allow_not_found && status == StatusCode::NOT_FOUND) {
            return Err("http_status");
        }
        let mut encodings = response.headers().get_all(CONTENT_ENCODING).iter();
        if encodings.next().is_some_and(|value| {
            !value.as_bytes().eq_ignore_ascii_case(b"identity") || encodings.next().is_some()
        }) {
            return Err("http_encoding");
        }
        let length = response.content_length();
        if length.is_some_and(|length| length > limit as u64) {
            return Err("http_body_limit");
        }
        let headers = response.headers().clone();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "http_body_incomplete")? {
            if chunk.len() > limit - bytes.len() {
                return Err("http_body_limit");
            }
            bytes.extend_from_slice(&chunk);
        }
        if length.is_some_and(|length| length != bytes.len() as u64) {
            return Err("http_body_incomplete");
        }
        Ok(Response {
            status,
            headers,
            bytes,
        })
    })
    .await
    .map_err(|_| "deadline_exceeded")?
}

pub async fn reference(
    client: &Client,
    reference: &crate::config::Reference,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    match reference {
        crate::config::Reference::File(path) => crate::input::file(path, limit),
        crate::config::Reference::Url(raw) => Ok(read(
            client.get(crate::input::https(raw)?),
            limit,
            deadline,
            false,
        )
        .await?
        .bytes),
    }
}

impl Response {
    pub fn content_type(&self) -> Result<(&str, impl Iterator<Item = &str>)> {
        let mut headers = self.headers.get_all(CONTENT_TYPE).iter();
        let header = headers.next().ok_or("http_content_type")?;
        if headers.next().is_some() {
            return Err("http_content_type");
        }
        let mut parts = header.to_str().map_err(|_| "http_content_type")?.split(';');
        let essence = parts.next().ok_or("http_content_type")?.trim();
        Ok((essence, parts.map(str::trim)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::{Fixture, Request};

    #[tokio::test]
    async fn https_client_refuses_internal_resolved_addresses() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "fixture_bind")?;
        let port = listener.local_addr().map_err(|_| "fixture_address")?.port();
        let client = client()?;
        let request = client.get(format!(
            "https://localhost:{port}/private?sentinel=never-log"
        ));
        assert_eq!(
            read(request, 50, Instant::now() + Duration::from_secs(2), false)
                .await
                .err(),
            Some("http_request_failed"),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(25), listener.accept())
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn streaming_body_has_an_independent_limit() -> Result<()> {
        let fixture = Fixture::start(&["fixture.test"], |request| match request.target.as_str() {
            "/exact" => Ok(b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n".to_vec()),
            "/over" => Ok(b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n".to_vec()),
            "/incomplete" => Ok(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nabc".to_vec()),
            "/encoded" => Ok(Request::response("200 OK", "Content-Encoding: gzip\r\n", b"123")),
            _ => Err("unexpected_fixture_target"),
        }).await?;
        fixture
            .run(async {
                let request =
                    |path: &str| fixture.client.get(format!("https://fixture.test{path}"));
                let deadline = Instant::now() + Duration::from_secs(5);
                assert_eq!(
                    read(request("/exact"), 4, deadline, false).await?.bytes,
                    b"abcd"
                );
                assert_eq!(
                    read(request("/over"), 4, deadline, false).await.err(),
                    Some("http_body_limit")
                );
                assert_eq!(
                    read(request("/incomplete"), 4, deadline, false).await.err(),
                    Some("http_body_incomplete")
                );
                assert_eq!(
                    read(request("/encoded"), 4, deadline, false).await.err(),
                    Some("http_encoding")
                );
                assert_eq!(
                    read(request("/not-sent"), 4, Instant::now(), false)
                        .await
                        .err(),
                    Some("deadline_exceeded")
                );
                assert_eq!(
                    fixture.requests.lock().map_err(|_| "fixture_lock")?.len(),
                    4
                );
                Ok(())
            })
            .await
    }
}
