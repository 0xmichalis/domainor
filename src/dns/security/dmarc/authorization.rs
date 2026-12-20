use std::collections::BTreeMap;

use super::super::txt;
use super::{Psd, discovered_psd, record_tags, report_host, single_record};
use crate::dns::Resolver;
use crate::input::Result;

const MAX_DNS_NAME_BYTES: usize = 253;
const MAX_TREE_LOOKUPS: usize = 8;

pub(super) struct Verifier<'a> {
    resolver: Resolver<'a>,
    policy_domain: &'a str,
    psd_cache: BTreeMap<String, Result<Option<Psd>>>,
}

impl<'a> Verifier<'a> {
    pub(super) fn new(resolver: Resolver<'a>, policy_domain: &'a str, policy_psd: Psd) -> Self {
        Self {
            resolver,
            policy_domain,
            psd_cache: BTreeMap::from([(policy_domain.to_owned(), Ok(Some(policy_psd)))]),
        }
    }

    pub(super) async fn authorized(&mut self, destination: &str) -> Result<bool> {
        if destination == self.policy_domain {
            return Ok(true);
        }
        // Organizational domains are nonempty suffixes of the respective input domains.
        if tld(destination) == tld(self.policy_domain)
            && self.organization(self.policy_domain).await?
                == self.organization(destination).await?
        {
            return Ok(true);
        }
        let Some(owner) = authorization_owner(self.policy_domain, destination) else {
            return Ok(false);
        };
        // The recursive answer includes wildcard synthesis and honors exact-owner precedence.
        // A separate wildcard query would misinterpret records shadowed by an existing node.
        let records = txt(self.resolver, &owner).await?;
        Ok(confirmation(&records, destination))
    }

    async fn organization<'b>(&mut self, subject: &'b str) -> Result<&'b str> {
        let labels = subject.split('.').count();
        let parents = std::iter::successors(parent(subject), |name| parent(name));
        let names =
            std::iter::once(subject).chain(parents.skip(labels.saturating_sub(MAX_TREE_LOOKUPS)));
        let mut highest = subject;
        for name in names {
            match self.psd(name).await? {
                Some(Psd::Organization) => return Ok(name),
                Some(Psd::PublicSuffix) if name != subject => {
                    let depth = labels - name.split('.').count();
                    return subject.splitn(depth, '.').last().ok_or("dmarc_tree_walk");
                }
                Some(Psd::PublicSuffix) => return Ok(subject),
                Some(Psd::Unknown) => highest = name,
                None => {}
            }
        }
        Ok(highest)
    }

    async fn psd(&mut self, domain: &str) -> Result<Option<Psd>> {
        if let Some(answer) = self.psd_cache.get(domain) {
            return *answer;
        }
        let owner = format!("_dmarc.{domain}");
        if owner.len() > MAX_DNS_NAME_BYTES {
            // No TXT record can be published at an unrepresentable DNS owner.
            return Ok(None);
        }
        let answer = txt(self.resolver, &owner).await.map(|rows| {
            let strings: Vec<_> = rows
                .iter()
                .map(|row| String::from_utf8_lossy(row))
                .collect();
            single_record(strings.iter().map(|s| s.as_ref())).and_then(discovered_psd)
        });
        self.psd_cache.insert(domain.to_owned(), answer);
        answer
    }
}

fn tld(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

fn parent(name: &str) -> Option<&str> {
    name.split_once('.').map(|(_, parent)| parent)
}

fn authorization_owner(policy: &str, destination: &str) -> Option<String> {
    let owner = format!("{policy}._report._dmarc.{destination}");
    (owner.len() <= MAX_DNS_NAME_BYTES).then_some(owner)
}

fn confirmation(records: &[Vec<u8>], destination: &str) -> bool {
    let mut authorized = false;
    for record in records
        .iter()
        .filter_map(|row| std::str::from_utf8(row).ok())
    {
        if !super::mail::version(record, "DMARC1") {
            continue;
        }
        let Some((tags, _)) =
            record_tags(record).filter(|(tags, _)| tags.values().all(|value| !value.is_empty()))
        else {
            continue;
        };
        if tags.get("rua").is_some_and(|override_uris| {
            override_uris
                .split(',')
                .any(|uri| report_host(uri).as_deref() != Some(destination))
        }) {
            return false;
        }
        authorized = true;
    }
    authorized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_owner_fits_on_the_wire() {
        let policy = format!("{}.{}", "a".repeat(63), "b".repeat(63));
        let host = format!("{}.{}", "c".repeat(63), "d".repeat(46));
        assert_eq!(
            authorization_owner(&policy, &host).map(|owner| owner.len()),
            Some(MAX_DNS_NAME_BYTES)
        );
        assert!(authorization_owner(&policy, &format!("{host}x")).is_none());
    }

    #[test]
    fn authorization_accepts_any_valid_record_subject_to_same_host_override() {
        let confirms = |records: &[&str]| {
            let records: Vec<_> = records.iter().map(|r| r.as_bytes().to_vec()).collect();
            confirmation(&records, "receiver.test")
        };
        for rows in [
            &["v=DMARC1"][..],
            &["v=DMARC1", "v=DMARC1"],
            &["v=DMARC1;", "v=DMARC1; rua=mailto:other@RECEIVER.TEST."],
            &["v=DMARC1; rua=mailto:%22fixture%5Bbox%5D%22@receiver.test"],
            &["v=DMARC9; rua=mailto:other@elsewhere.test", "v=DMARC1"],
            &[
                "v=DMARC1; malformed",
                "v=DMARC1; rua=mailto:a@receiver.test,mailto:b@receiver.test",
            ],
        ] {
            assert!(confirms(rows));
        }
        for rows in [
            &[][..],
            &["v=DMARC1; Rua=mailto:a@receiver.test"],
            &["v=DMARC1; psd=Y"],
            &["x=first; v=DMARC1"],
            &["v=DMARC1; malformed", "v=DMARC1; a="],
            &["v=DMARC1; v=DMARC1"],
            &["v=DMARC1; rua=mailto:a@other.receiver.test"],
            &["v=DMARC1; rua=mailto:%22fixture[box]%22@receiver.test"],
            &["v=DMARC1; rua=mailto:a@receiver.test,mailto:b@elsewhere.test"],
            &["v=DMARC1", "v=DMARC1; rua=mailto:a@elsewhere.test"],
        ] {
            assert!(!confirms(rows));
        }
    }
}
