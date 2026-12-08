//! Review tests of the whitelist learner's ownership policy as the published
//! params give it: a fact the lists do not hold reads as one owner.

use super::*;
use flodbadd::whitelists::{
    WhitelistEndpoint, WhitelistInfo, Whitelists, LEARNED_ENTRY_DESCRIPTION_PREFIX,
};

fn fold(names: &[&str]) -> Vec<String> {
    let ownership = whitelist_host_ownership().expect("the embedded lists hold entries");
    let info = WhitelistInfo {
        name: "custom_whitelist".to_string(),
        extends: None,
        endpoints: names
            .iter()
            .map(|name| WhitelistEndpoint {
                domain: Some(name.to_string()),
                domains: None,
                ip: None,
                ips: None,
                port: Some(443),
                ports: None,
                protocol: Some("TCP".to_string()),
                as_number: None,
                as_country: None,
                as_owner: None,
                process: None,
                description: Some(format!("{LEARNED_ENTRY_DESCRIPTION_PREFIX}{name}")),
                unresolved_only: None,
            })
            .collect(),
    };
    let mut domains: Vec<String> = Whitelists::fold_host_families(&info, Some(&ownership))
        .endpoints
        .into_iter()
        .filter_map(|e| e.domain)
        .collect();
    domains.sort();
    domains
}

fn sorted(names: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    v.sort();
    v
}

/// The cases of `groups` whose names fold into a family under the published
/// policy, with the family.
fn folded(groups: &[&[&str]]) -> Vec<(Vec<String>, Vec<String>)> {
    groups
        .iter()
        .map(|names| (sorted(names), fold(names)))
        .filter(|(names, folded)| names != folded)
        .collect()
}

/// Under a two-letter top-level label whose second-level label the params
/// do not list, the registrant's label folds by `<chars>` (different
/// registrants), where the policy without facts refuses any family.
#[test]
fn review_hf_published_policy_keeps_registrants_apart_under_country_suffixes() {
    let wrong = folded(&[
        &["shopone.ne.jp", "shoptwo.ne.jp"],
        &["storeone.or.kr", "storetwo.or.kr"],
        &["tiendauno.gob.mx", "tiendados.gob.mx"],
        &["clinicone.org.br", "clinictwo.org.br"],
    ]);
    assert!(wrong.is_empty(), "registrants folded: {wrong:#?}");
}

/// Tenants of shared-hosting suffixes the params do not list fold by
/// letters: storage accounts of the other Azure storage services, container
/// registries, key vaults, development tunnels, forwarded codespace ports.
#[test]
fn review_hf_published_policy_keeps_unlisted_tenants_apart() {
    let wrong = folded(&[
        &[
            "resultsone.queue.core.windows.net",
            "resultstwo.queue.core.windows.net",
        ],
        &[
            "resultsone.table.core.windows.net",
            "resultstwo.table.core.windows.net",
        ],
        &["teamone.azurecr.io", "teamtwo.azurecr.io"],
        &["buildone.vault.azure.net", "buildtwo.vault.azure.net"],
        &[
            "k7p2xq9m-8080.euw.devtunnels.ms",
            "r3t8vb1n-8080.euw.devtunnels.ms",
        ],
        &[
            "fluffy-robot-abc123-8080.app.github.dev",
            "silver-train-def456-8080.app.github.dev",
        ],
    ]);
    assert!(wrong.is_empty(), "tenants folded: {wrong:#?}");
}
