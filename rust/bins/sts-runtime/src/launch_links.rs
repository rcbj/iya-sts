// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE SIGN-INS THAT MAY BE STARTED HERE (`common/launch_links.ts`, #426):
//! which protocols an application has one in, whether it is on, what it
//! lacks, and the two addresses — `/launch/{app}` and the protocol's own.

use serde_json::{Map, Value as Json};
use sts_registers::applications::checks::uris::{
    home_page_problem, initiate_login_uri_problem,
};
use sts_registers::applications::record::values_of;
use sts_registers::applications::write::observed_return_addresses;
use sts_registers::applications::ApplicationRegistry;

use url::Url;

use sts_saml::binding::encode_uri_component as encode;

/// One protocol a sign-in can be started in.
pub(crate) struct Protocol {
    pub id: &'static str,
    pub label: &'static str,
    families: &'static [&'static str],
    pub setting: &'static str,
    pub attribute: &'static str,
    /// What the application must have registered.
    pub needs: &'static str,
}

pub(crate) const PROTOCOLS: [Protocol; 4] = [
    Protocol {
        id: "saml2",
        label: "SAML 2.0",
        families: &["saml2"],
        setting: "saml2.idpInitiatedSso",
        attribute: "saml2IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "saml11",
        label: "SAML 1.1",
        families: &["saml11"],
        setting: "saml11.idpInitiatedSso",
        attribute: "saml11IdpInitiatedSso",
        needs: "samlAssertionConsumerService",
    },
    Protocol {
        id: "wsfed",
        label: "WS-Federation",
        families: &["wsfed"],
        setting: "wsfed.idpInitiatedSso",
        attribute: "wsfedIdpInitiatedSso",
        needs: "wsfedReplyUrl",
    },
    Protocol {
        id: "oidc",
        label: "OpenID Connect",
        families: &["oidc", "oauth2"],
        setting: "oauth2.thirdPartyInitiatedLogin",
        attribute: "oauthThirdPartyInitiatedLogin",
        needs: "oauthInitiateLoginUri",
    },
];

fn fields_of(view: &Json) -> Map<String, Json> {
    view["fields"].as_object().cloned().unwrap_or_default()
}

fn has(fields: &Map<String, Json>, name: &str) -> bool {
    values_of(fields.get(name)).iter().any(|v| !v.is_empty())
}

/// `initiateLoginUriOf()`: '' for one that may not be used.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn initiate_login_uri(view: &Json) -> String {
    let held = values_of(view["fields"].get("oauthInitiateLoginUri"));
    let one = held.first().map(|v| v.trim()).unwrap_or_default();
    match initiate_login_uri_problem(one) {
        None => one.to_string(),
        Some(_) => String::new(),
    }
}

/// `protocolsOf(view)`.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn protocols_of(view: &Json) -> Vec<&'static Protocol> {
    let families: Vec<&str> = ["allowedProtocols", "recordedProtocols"]
        .iter()
        .filter_map(|name| view[*name].as_array())
        .flatten()
        .filter_map(Json::as_str)
        .collect();
    PROTOCOLS
        .iter()
        .filter(|row| {
            if row.id == "oidc" && !families.contains(&"oidc") {
                return families.contains(&"oauth2")
                    && !initiate_login_uri(view).is_empty();
            }
            row.families.iter().any(|f| families.contains(f))
        })
        .collect()
}

/// `enabled(identifier, protocol)`.
#[tracing::instrument(level = "debug", skip(apps, row))]
pub(crate) fn enabled(
    apps: &ApplicationRegistry,
    identifier: &str,
    row: &Protocol,
) -> bool {
    apps.setting_for(identifier, row.setting) == Json::Bool(true)
}

/// `missingOf(view, protocol)`: what the application has not registered.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn missing_of(
    apps: &ApplicationRegistry,
    view: &Json,
    row: &Protocol,
) -> Vec<&'static str> {
    if row.id == "oidc" {
        return match initiate_login_uri(view).is_empty() {
            true => vec![row.needs],
            false => Vec::new(),
        };
    }
    let fields = fields_of(view);
    let known = apps.return_addresses_of(&fields, row.needs);
    let mut known = values_of(known.get("registered"));
    if row.id == "wsfed" {
        let observed = observed_return_addresses(&fields);
        known.retain(|one| {
            !observed
                .iter()
                .any(|o| o.attribute == row.needs && o.value == *one)
        });
    }
    let metadata = row.id != "wsfed"
        && (has(&fields, "samlSpMetadata")
            || has(&fields, "samlSpMetadataUrl"));
    if known.is_empty() && !metadata {
        vec![row.needs]
    } else {
        Vec::new()
    }
}

/// `launchUrl(base, identifier, protocol)`.
#[tracing::instrument(level = "debug")]
pub(crate) fn launch_url(base: &str, identifier: &str, id: &str) -> String {
    format!(
        "{base}/launch/{}?protocol={}",
        encode(identifier),
        encode(id)
    )
}

/// `endpointUrl(base, view, protocol, target, fresh)`: '' for OpenID
/// Connect, whose sign-in is the application's own to start.
#[tracing::instrument(level = "debug", skip(view))]
pub(crate) fn endpoint_url(
    base: &str,
    view: &Json,
    id: &str,
    target: &str,
    fresh: bool,
) -> String {
    let fields = &view["fields"];
    let named = |name: &str| {
        values_of(fields.get(name))
            .into_iter()
            .next()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                view["identifier"].as_str().unwrap_or("").to_string()
            })
    };
    let mut query: Vec<String> = Vec::new();
    let (path, who, state, again) = match id {
        "saml2" => (
            "/saml2/unsolicited/",
            named("samlEntityId"),
            "target",
            "forceAuthn=true",
        ),
        "saml11" => {
            let who = named("samlEntityId");
            query.push(format!("providerId={}", encode(&who)));
            ("/saml11/sso/", who, "TARGET", "forceAuthn=true")
        }
        "wsfed" => {
            ("/wsfed/initiate/", named("wsfedRealm"), "wctx", "wfresh=0")
        }
        _ => return String::new(),
    };
    if !target.is_empty() {
        query.push(format!("{state}={}", encode(target)));
    }
    if fresh {
        query.push(again.to_string());
    }
    let query = match query.is_empty() {
        true => String::new(),
        false => format!("?{}", query.join("&")),
    };
    format!("{base}{path}{}{query}", encode(&who))
}

/// `homePageOf(view)`: '' for one a browser may not be sent to.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn home_page(view: &Json) -> String {
    let held = values_of(view["fields"].get("appHomePageUrl"));
    let one = held.first().map(|v| v.trim()).unwrap_or_default();
    match one.is_empty() || home_page_problem(one).is_some() {
        true => String::new(),
        false => one.to_string(),
    }
}

/// `registeredTarget(view, target)`: the registered https address a launch
/// names, in the entry's own spelling, or ''. The two are compared as
/// parsed URLs and nothing looser: no prefix, no origin.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn registered_target(view: &Json, target: &str) -> String {
    let parse = |one: &str| Url::parse(one).ok().map(String::from);
    let Some(asked) = parse(target) else {
        return String::new();
    };
    let fields = fields_of(view);
    let seen = observed_return_addresses(&fields);
    let redirects = values_of(fields.get("oauthRedirectUri"))
        .into_iter()
        .map(|one| one.trim().to_string())
        .filter(|one| {
            !seen
                .iter()
                .any(|o| o.attribute == "oauthRedirectUri" && o.value == *one)
        });
    redirects
        .chain([initiate_login_uri(view), home_page(view)])
        .filter(|one| is_https(one))
        .find(|one| parse(one).as_deref() == Some(asked.as_str()))
        .unwrap_or_default()
}

// `/^https:\/\//i`.
fn is_https(one: &str) -> bool {
    one.get(..8)
        .is_some_and(|head| head.eq_ignore_ascii_case("https://"))
}

/// What a client's `initiate_login_uri` is told.
pub(crate) struct ThirdParty<'a> {
    pub issuer: &'a str,
    pub username: &'a str,
    pub tenant: &'a str,
    pub domain: &'a str,
    pub target: &'a str,
    pub fresh: bool,
}

/// `thirdPartyLoginUrl(initiate, o)`: OpenID Connect Core section 4's
/// request, with Enterprise Extensions section 4's `tenant` and
/// `domain_hint`. A parameter the address already has is replaced.
#[tracing::instrument(level = "debug", skip_all)]
pub(crate) fn third_party_login_url(
    initiate: &str,
    o: &ThirdParty<'_>,
) -> Option<String> {
    if initiate.is_empty() || o.issuer.is_empty() {
        return None;
    }
    let mut url = Url::parse(initiate).ok()?;
    let target = if is_https(o.target) { o.target } else { "" };
    let said = [
        ("iss", o.issuer),
        ("login_hint", o.username),
        ("tenant", o.tenant),
        ("domain_hint", o.domain),
        ("target_link_uri", target),
        ("prompt", if o.fresh { "login" } else { "" }),
    ];
    let mut query: Vec<(String, String)> =
        url.query_pairs().into_owned().collect();
    for (name, value) in said {
        if value.is_empty() {
            continue;
        }
        // `URLSearchParams.set()`: the first keeps its place.
        match query.iter().position(|(held, _)| held == name) {
            Some(at) => {
                query[at].1 = value.to_string();
                let mut n = 0;
                query.retain(|(held, _)| {
                    n += 1;
                    held != name || n - 1 == at
                });
            }
            None => query.push((name.to_string(), value.to_string())),
        }
    }
    url.query_pairs_mut().clear().extend_pairs(query);
    Some(url.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn told(initiate: &str, target: &str, fresh: bool) -> String {
        third_party_login_url(
            initiate,
            &ThirdParty {
                issuer: "https://sts.example",
                username: "ann",
                tenant: "acme",
                domain: "acme.example",
                target,
                fresh,
            },
        )
        .unwrap()
    }

    #[test]
    fn the_client_is_told_who_and_where_once_each() {
        assert_eq!(
            told("https://rp.example/go?iss=a&k=1&iss=b", "", false),
            "https://rp.example/go?iss=https%3A%2F%2Fsts.example&k=1\
             &login_hint=ann&tenant=acme&domain_hint=acme.example"
        );
        let whole = told("https://rp.example/go", "https://rp.example/x", true);
        assert!(whole.ends_with(
            "&target_link_uri=https%3A%2F%2Frp.example%2Fx&prompt=login"
        ));
        assert!(!told("https://rp.example/go", "http://rp.example/", false)
            .contains("target_link_uri"));
    }

    #[test]
    fn a_target_is_a_registered_https_address_and_nothing_near_it() {
        let view = json!({ "fields": {
            "oauthRedirectUri": ["https://rp.example/cb", "http://rp.example/"],
            "appHomePageUrl": "HTTPS://Home.example/a",
        } });
        let found = |t: &str| registered_target(&view, t);
        assert_eq!(found("https://rp.example/cb"), "https://rp.example/cb");
        assert_eq!(found("https://home.example/a"), "HTTPS://Home.example/a");
        for near in [
            "",
            "x",
            "http://rp.example/",
            "https://rp.example/cb/more",
            "https://rp.example/",
            "https://rp.example/cb?x=1",
        ] {
            assert_eq!(found(near), "", "{near}");
        }
    }
}
