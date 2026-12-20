use super::Resolver;
use super::evidence::{LookupFailure, caa_property, safe_name};
use crate::report::Evidence;
use hickory_proto::rr::{Name, RData, RecordType, rdata::CAA};
use std::collections::BTreeMap;

// Local per-domain budget for uncached CAA owners, including parents. It caps
// lookups without aliases at 288 resolver requests. The resolver also bounds alias depth.
pub(crate) const MAX_CAA_LOOKUPS: usize = 96;

pub struct CaaCache<'a> {
    resolver: Resolver<'a>,
    records: BTreeMap<String, super::LookupResult<CaaAnswer>>,
}

struct CaaAnswer {
    owner: Option<String>,
    records: Vec<CAA>,
}

pub struct CaaPolicy<'a> {
    pub records: &'a [CAA],
    pub(super) policy_owner: Option<&'a str>,
}

impl CaaPolicy<'_> {
    pub fn evidence(&self, owner: &str, record: Option<&CAA>) -> Evidence {
        let property = match record {
            Some(record) => caa_property(&record.tag, Some(record.flags()), &record.value),
            None => crate::report::CaaProperty {
                tag: "issue".to_owned(),
                flags: None,
                issuer: None,
                disposition: None,
            },
        };
        Evidence::Caa {
            owner: owner.to_owned(),
            policy_owner: self.policy_owner.map(str::to_owned),
            property,
        }
    }
}

impl<'a> CaaCache<'a> {
    pub fn new(resolver: Resolver<'a>) -> Self {
        Self {
            resolver,
            records: BTreeMap::new(),
        }
    }

    pub async fn effective(&mut self, name: &str) -> super::LookupResult<CaaPolicy<'_>> {
        let mut parent = name;
        let relevant = loop {
            let owner = super::name(parent)
                .map_err(|code| LookupFailure::new(&Name::root(), RecordType::CAA, code))?;
            if !self.records.contains_key(parent) {
                if self.records.len() == MAX_CAA_LOOKUPS {
                    return Err(LookupFailure::new(
                        &owner,
                        RecordType::CAA,
                        "ct_caa_lookup_limit",
                    ));
                }
                let response = self.resolver.resolved_lookup(&owner, RecordType::CAA).await;
                let data = response.map(|answer| CaaAnswer {
                    owner: safe_name(&answer.terminal.to_ascii()),
                    records: answer
                        .records
                        .into_iter()
                        .filter_map(|record| {
                            if let RData::CAA(record) = record {
                                Some(record)
                            } else {
                                None
                            }
                        })
                        .collect(),
                });
                self.records.insert(parent.to_owned(), data);
            }
            match self.records.get(parent) {
                Some(Ok(answer)) if answer.records.is_empty() => {}
                Some(Ok(_)) => break parent,
                Some(Err(failure)) => return Err(failure.clone()),
                None => return Err(LookupFailure::new(&owner, RecordType::CAA, "ct_caa_cache")),
            }
            match parent.split_once('.') {
                Some((_, suffix)) => parent = suffix,
                None => {
                    return Ok(CaaPolicy {
                        records: &[],
                        policy_owner: None,
                    });
                }
            }
        };
        match self.records.get(relevant) {
            Some(Ok(answer)) => Ok(CaaPolicy {
                records: &answer.records,
                policy_owner: answer.owner.as_deref(),
            }),
            _ => Err(LookupFailure::new(
                &Name::root(),
                RecordType::CAA,
                "ct_caa_cache",
            )),
        }
    }
}
