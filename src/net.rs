use std::io;
use std::net::{IpAddr, SocketAddr};

use std::sync::Arc;
use std::time::Duration;

use hickory_proto::rr::{RData, RecordType};
use reqwest::Client;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

pub struct DohProvider {
    pub host: &'static str,
    pub bootstrap: &'static [&'static str],
}

pub const DOH_PROVIDERS: [DohProvider; 3] = [
    DohProvider {
        host: "dns.google",
        bootstrap: &[
            "8.8.8.8:443",
            "8.8.4.4:443",
            "[2001:4860:4860::8888]:443",
            "[2001:4860:4860::8844]:443",
        ],
    },
    DohProvider {
        host: "dns10.quad9.net",
        bootstrap: &[
            "9.9.9.10:443",
            "149.112.112.10:443",
            "[2620:fe::10]:443",
            "[2620:fe::fe:10]:443",
        ],
    },
    DohProvider {
        host: "cloudflare-dns.com",
        bootstrap: &[
            "1.1.1.1:443",
            "1.0.0.1:443",
            "[2606:4700:4700::1111]:443",
            "[2606:4700:4700::1001]:443",
        ],
    },
];

// Separate from DOH_PROVIDERS: filtered answers are not DNS consensus votes.
pub const QUAD9_PROTECTIVE: DohProvider = DohProvider {
    host: "dns.quad9.net",
    bootstrap: &[
        "9.9.9.9:443",
        "149.112.112.112:443",
        "[2620:fe::fe]:443",
        "[2620:fe::9]:443",
    ],
};

const MAX_HOST_ADDRESSES: usize = 16;
const MAX_RESOLVED_CANDIDATES: usize = 64;

// Outbound probes are for public services. Exclude special-purpose IPv4
// ranges and non-public or tunneled IPv6, including mapped IPv4 addresses.
pub fn public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => !matches!(
            address.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(address) => {
            let [prefix, subnet, ..] = address.segments();
            (0x2000..=0x3fff).contains(&prefix)
                && !matches!(
                    (prefix, subnet),
                    (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
        }
    }
}

pub struct PublicHosts {
    pub bootstrap: Client,
    pub slots: Arc<Semaphore>,
}

impl Resolve for PublicHosts {
    fn resolve(&self, name: Name) -> Resolving {
        let bootstrap = self.bootstrap.clone();
        // Security, DNS and edge polls can start together. Keep the concurrency
        // limit and charge any wait for a slot to the same resolution budget.
        let deadline = Instant::now() + Duration::from_secs(6);
        let slots = self.slots.clone();
        Box::pin(async move {
            let _permit = tokio::time::timeout_at(deadline, slots.acquire())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hostname lookup deadline"))?
                .map_err(|_| io::Error::other("hostname lookup unavailable"))?;
            let host = name.as_str().trim_end_matches('.');
            if !host.contains('.') || host.ends_with(".localhost") || host.ends_with(".local") {
                return Err(io::Error::other("public hostname required").into());
            }
            let owner = crate::dns::name(host).map_err(io::Error::other)?;
            let resolver = crate::dns::Resolver::new(&bootstrap, deadline);
            let (ipv4, ipv6) = tokio::try_join!(
                resolver.resolved(&owner, RecordType::A),
                resolver.resolved(&owner, RecordType::AAAA),
            )
            .map_err(io::Error::other)?;
            let addresses = public_hosts(ipv4.into_iter().chain(ipv6).filter_map(|rr| match rr {
                RData::A(a) => Some(SocketAddr::new(a.0.into(), 443)),
                RData::AAAA(a) => Some(SocketAddr::new(a.0.into(), 443)),
                _ => None,
            }));
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no public host address",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn public_hosts(addresses: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    addresses
        .take(MAX_RESOLVED_CANDIDATES)
        .filter(|address| public_ip(address.ip()))
        .take(MAX_HOST_ADDRESSES)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::Result;

    #[tokio::test]
    async fn https_transport_rejects_a_split_address_view() -> Result<()> {
        use crate::test_http::{Fixture, Request};
        use hickory_proto::op::{Message, OpCode};
        use hickory_proto::rr::{
            Record,
            rdata::{A, AAAA},
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        let split = Arc::new(AtomicBool::new(false));
        let changed = split.clone();
        let fixture = Fixture::start(
            &DOH_PROVIDERS.map(|provider| provider.host),
            move |request| {
                let query = Message::from_vec(&request.body).map_err(|_| "fixture_query")?;
                let question = query.queries.first().ok_or("fixture_query")?;
                let mut response = Message::response(query.metadata.id, OpCode::Query);
                response.metadata.recursion_available = true;
                response.add_query(question.clone());
                let record = match question.query_type() {
                    RecordType::A
                        if request.host == "dns.google" && changed.load(Ordering::Relaxed) =>
                    {
                        RData::A(A::new(9, 9, 9, 9))
                    }
                    RecordType::A
                        if request.host == "cloudflare-dns.com"
                            && changed.load(Ordering::Relaxed) =>
                    {
                        RData::A(A::new(1, 1, 1, 1))
                    }
                    RecordType::A => RData::A(A::new(8, 8, 8, 8)),
                    RecordType::AAAA => {
                        RData::AAAA(AAAA("2620:fe::10".parse().map_err(|_| "fixture_ip")?))
                    }
                    _ => return Err("fixture_unexpected_query"),
                };
                response.add_answer(Record::from_rdata(question.name().clone(), 60, record));
                Ok(Request::response(
                    "200 OK",
                    "Content-Type: application/dns-message\r\n",
                    &response.to_vec().map_err(|_| "fixture_response")?,
                ))
            },
        )
        .await?;
        let resolver = PublicHosts {
            bootstrap: fixture.client.clone(),
            slots: Arc::new(Semaphore::new(1)),
        };
        let name = || {
            "edge.example.test"
                .parse::<Name>()
                .map_err(|_| "fixture_name")
        };
        let held = resolver.slots.acquire().await.map_err(|_| "fixture_slot")?;
        let mut queued = resolver.resolve(name()?);
        tokio::select! {
            biased;
            _ = &mut queued => return Err("resolver_did_not_wait"),
            () = tokio::task::yield_now() => {}
        }
        assert!(
            fixture
                .requests
                .lock()
                .map_err(|_| "fixture_lock")?
                .is_empty()
        );
        drop(held);
        let accepted: Vec<_> = queued.await.map_err(|_| "fixture_resolution")?.collect();
        assert_eq!(accepted.len(), 2);
        split.store(true, Ordering::Relaxed);
        assert!(resolver.resolve(name()?).await.is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn saturated_public_resolver_expires_within_the_lookup_budget() -> Result<()> {
        let resolver = PublicHosts {
            bootstrap: crate::http::builder()
                .build()
                .map_err(|_| "fixture_client")?,
            slots: Arc::new(Semaphore::new(0)),
        };
        let start = Instant::now();
        let name = "edge.example.test".parse().map_err(|_| "fixture_name")?;
        let error = resolver
            .resolve(name)
            .await
            .err()
            .ok_or("expected_timeout")?;
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut)
        );
        assert_eq!(start.elapsed(), Duration::from_secs(6));
        Ok(())
    }

    #[test]
    fn rejects_internal_and_transition_addresses() -> Result<()> {
        for input in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.53",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.19.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2001::42",
            "2001:db8::1",
            "2002:7f00:1::1",
            "3fff:fff::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(
                !public_ip(input.parse().map_err(|_| "invalid_fixture_ip")?),
                "{input}"
            );
        }
        for input in [
            "8.8.8.8",
            "9.9.9.10",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "2001:4860::1",
            "2620:fe::10",
            "2606:4700::1",
        ] {
            assert!(
                public_ip(input.parse().map_err(|_| "invalid_fixture_ip")?),
                "{input}"
            );
        }
        Ok(())
    }

    #[test]
    fn resolution_filters_before_the_address_limit() -> Result<()> {
        let private = "127.0.0.1:443".parse().map_err(|_| "invalid_fixture_ip")?;
        let public = "9.9.9.10:443".parse().map_err(|_| "invalid_fixture_ip")?;
        let candidates = std::iter::repeat_n(private, 3)
            .chain(std::iter::repeat_n(public, MAX_HOST_ADDRESSES + 1));
        assert_eq!(public_hosts(candidates), vec![public; MAX_HOST_ADDRESSES]);
        let candidates =
            std::iter::repeat_n(private, MAX_RESOLVED_CANDIDATES).chain(std::iter::once(public));
        assert!(public_hosts(candidates).is_empty());
        Ok(())
    }
}
