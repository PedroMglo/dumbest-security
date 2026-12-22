use super::{name, ordinal, Bundle, Positions, Value};
use ds_domain::kubernetes::{
    Id, ImagePullAssignment, ServiceAccountPull, ServiceAccountPulls, ServiceAccountSelection,
    MAX_RECORDS,
};
use std::collections::BTreeMap;

pub(super) struct Account<'a> {
    pub file: u8,
    pub secrets: Vec<&'a str>,
}

fn selection(pod: &Value) -> Option<(&str, ServiceAccountSelection)> {
    fn named<'a>(pod: &'a Value, key: &str) -> Option<Option<&'a str>> {
        match pod.get(key) {
            None | Some(Value::Null) => Some(None),
            Some(value) if value.text() == Some("") => Some(None),
            Some(value) => name(value).map(Some),
        }
    }
    let current = named(pod, "serviceAccountName")?;
    let legacy = named(pod, "serviceAccount")?;
    if matches!((current, legacy), (Some(a), Some(b)) if a != b) {
        return None;
    }
    Some(match current.or(legacy) {
        Some(account) => (account, ServiceAccountSelection::Named),
        None => ("default", ServiceAccountSelection::Defaulted),
    })
}

pub(super) fn project<'a>(
    bundle: &Bundle<'a>,
    positions: &mut Positions<'a>,
) -> Option<Option<ServiceAccountPulls>> {
    if bundle.service_accounts.is_empty() {
        return Some(None);
    }
    let mut ids = BTreeMap::new();
    let mut accounts = Vec::new();
    let mut assignments = Vec::new();
    let mut remaining = MAX_RECORDS.checked_sub(
        bundle
            .workloads
            .iter()
            .map(|workload| workload.selectors.len())
            .sum::<usize>(),
    )?;
    for (index, workload) in bundle.workloads.iter().enumerate() {
        let Some(pod) = workload.pod else {
            continue;
        };
        if workload
            .selectors
            .iter()
            .any(|selector| selector.location.is_image_pull())
        {
            continue;
        }
        let (account, selection) = selection(pod)?;
        let namespace = workload.identity.namespace;
        let key = (namespace, account);
        let Some(account) = bundle
            .service_accounts
            .get(&key)
            .filter(|account| !account.secrets.is_empty())
        else {
            continue;
        };
        remaining = remaining.checked_sub(account.secrets.len())?;
        let account_id = if let Some(&known) = ids.get(&key) {
            known
        } else {
            let scope = *positions.scopes.get(namespace)?;
            let names = positions.names.entry(scope).or_default();
            let secrets = account
                .secrets
                .iter()
                .map(|secret| ordinal(names, secret))
                .collect::<Option<_>>()?;
            let id = Id::new((accounts.len() + 1).try_into().ok()?)?;
            accounts.push(ServiceAccountPull {
                scope,
                file: account.file,
                secrets,
            });
            ids.insert(key, id);
            id
        };
        assignments.push(ImagePullAssignment {
            workload: Id::new((index + 1).try_into().ok()?)?,
            account: account_id,
            selection,
        });
    }
    Some((!assignments.is_empty()).then_some(ServiceAccountPulls {
        accounts,
        assignments,
    }))
}
