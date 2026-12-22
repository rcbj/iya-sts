// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The outbound door's rules: which hosts are dialled, at which address, and
//! which TLS profile a target has.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::json;
use sts_core::errors::codes;
use sts_core::mode::Mode;
use sts_core::settings::{SettingValue, Settings, WriteRule};
use sts_trust::outbound::hosts::{
    Exemption, HostListRule, Hosts, Kind, Resolver, Vetted,
};
use sts_trust::outbound::profiles::{
    Builds, Going, Profile, ProfilesRule, TlsProfiles, Version,
};
use sts_trust::ports::BoxFuture;

/// Names and the addresses they have.
struct Names(HashMap<&'static str, Vec<&'static str>>, AtomicUsize);

impl Resolver for Names {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, String>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let found = self
            .0
            .get(host)
            .map(|all| all.iter().map(|a| a.parse().unwrap()).collect())
            .ok_or_else(|| "no such name".to_string());
        Box::pin(async move { found })
    }
}

fn settings(mode: &str, list: &str) -> Arc<Settings> {
    let s = Settings::new(json!({}), HashMap::new());
    s.set_override("global.mode", json!(mode)).unwrap();
    s.set_override("security.outboundAllowedHosts", json!(list))
        .unwrap();
    Arc::new(s)
}

fn hosts(mode: &str, list: &str) -> (Hosts, Arc<Names>) {
    let names = Arc::new(Names(
        HashMap::from([
            ("public.example", vec!["8.8.8.8", "8.8.4.4"]),
            ("mixed.example", vec!["8.8.8.8", "10.1.2.3"]),
            ("inside.example", vec!["10.1.2.3"]),
            ("mapped.example", vec!["::ffff:10.1.2.3"]),
            ("metadata.example", vec!["8.8.8.8", "169.254.169.254"]),
            ("empty.example", vec![]),
        ]),
        AtomicUsize::new(0),
    ));
    let settings = settings(mode, list);
    let mode = Arc::new(Mode::new(settings.clone()));
    (Hosts::new(settings, mode, names.clone()), names)
}

async fn vet(mode: &str, list: &str, host: &str) -> Result<Vetted, Kind> {
    let (hosts, _) = hosts(mode, list);
    hosts
        .vet(host, &Exemption::default())
        .await
        .map_err(|refused| refused.kind)
}

fn pinned(address: &str) -> Result<Vetted, Kind> {
    Ok(Vetted {
        address: Some(address.parse().unwrap()),
    })
}

#[tokio::test]
async fn product_judges_every_address_a_name_has() {
    let list = ".example";
    assert_eq!(
        vet("product", list, "public.example").await,
        pinned("8.8.8.8")
    );
    for host in ["mixed.example", "inside.example", "mapped.example"] {
        assert_eq!(
            vet("product", list, host).await,
            Err(Kind::Internal),
            "{host}"
        );
    }
    for list in [".example, private", ".example,10.1.0.0/16", "*"] {
        assert_eq!(
            vet("product", list, "mixed.example").await,
            pinned("8.8.8.8"),
            "{list}"
        );
    }
    assert_eq!(
        vet("product", ".example,loopback", "inside.example").await,
        Err(Kind::Internal)
    );
    assert_eq!(
        vet("product", list, "empty.example").await,
        Err(Kind::Unresolved)
    );
    assert_eq!(
        vet("product", list, "nobody.example").await,
        Err(Kind::Unresolved)
    );
}

#[tokio::test]
async fn product_reaches_no_metadata_address_whatever_admits_it() {
    let list = "*,link-local,169.254.169.254";
    for host in [
        "169.254.169.254",
        "[::ffff:169.254.169.254]",
        "2852039166",
        "metadata.google.internal",
        "metadata.example",
    ] {
        assert_eq!(
            vet("product", list, host).await,
            Err(Kind::Metadata),
            "{host}"
        );
        let (hosts, _) = hosts("product", list);
        assert_eq!(
            hosts.vet_exempt(host).await.unwrap_err().kind,
            Kind::Metadata,
            "{host}"
        );
    }
}

#[tokio::test]
async fn a_public_address_is_named_and_a_star_does_not_name_it() {
    for mode in ["product", "development"] {
        assert_eq!(
            vet(mode, "*", "8.8.8.8").await,
            Err(Kind::PublicIp),
            "{mode}"
        );
        assert!(vet(mode, "8.8.8.0/24", "8.8.8.8").await.is_ok(), "{mode}");
        assert_eq!(
            vet(mode, "other.example", "public.example").await,
            Err(Kind::Internal),
            "{mode}"
        );
    }
}

#[tokio::test]
async fn development_pins_nothing_and_resolves_nothing() {
    let (hosts, names) = hosts("development", "*");
    for host in ["inside.example", "127.0.0.1", "[::1]"] {
        let vetted = hosts.vet(host, &Exemption::default()).await.unwrap();
        assert_eq!(vetted.address, None, "{host}");
    }
    assert_eq!(names.1.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_exemption_is_of_a_name_and_of_the_list_alone() {
    let (hosts, _) = hosts("product", "listed.example");
    let named = Exemption {
        chain_named: true,
        ..Exemption::default()
    };
    assert!(hosts.vet("public.example", &named).await.is_ok());
    for (host, kind) in [
        ("inside.example", Kind::Internal),
        ("8.8.8.8", Kind::PublicIp),
        ("metadata.example", Kind::Metadata),
    ] {
        assert_eq!(
            hosts.vet(host, &named).await.unwrap_err().kind,
            kind,
            "{host}"
        );
    }
    let suffix = Exemption {
        implicit_suffixes: vec![".example".to_string()],
        ..Exemption::default()
    };
    assert!(hosts.vet("public.example", &suffix).await.is_ok());
    assert!(hosts
        .vet("public.example", &Exemption::default())
        .await
        .is_err());
    // A host revocation lists may be inside.
    assert!(hosts.vet_exempt("inside.example").await.is_ok());
}

#[test]
fn an_entry_that_names_nothing_is_refused_when_it_is_written() {
    let written = |text: &str| {
        HostListRule.problem(
            "security.outboundAllowedHosts",
            &SettingValue::Text(text.to_string()),
            false,
        )
    };
    for bad in [
        "https://a.example",
        "10.0.0.0/33",
        "*.example.com",
        "a b",
        "a.example:443",
        ".",
        "..example",
    ] {
        let (why, code) = written(&format!("ok.example,{bad}")).unwrap();
        assert_eq!(code, codes::STS_FED_0257, "{bad}");
        assert!(why.contains("is refused"), "{bad}");
    }
    let good = "*, private,LOOPBACK,.example.com,a.example.,10.0.0.0/8,\
                fd00::/8,[::1],192.0.2.1,,";
    assert_eq!(written(good), None);
}

/// A library with no X448.
struct Library;

impl Builds for Library {
    fn builds(&self, profile: &Profile) -> Result<(), String> {
        if profile.groups == "X448" {
            return Err("no such group".to_string());
        }
        Ok(())
    }
}

fn profiles(
    mode: &str,
    profiles: &str,
    rules: &str,
    default: &str,
) -> (Arc<Settings>, TlsProfiles) {
    let settings = settings(mode, "*");
    for (key, value) in [
        ("outboundTls.profiles", profiles),
        ("outboundTls.rules", rules),
        ("outboundTls.defaultProfile", default),
    ] {
        settings.set_override(key, json!(value)).unwrap();
    }
    let mode = Arc::new(Mode::new(settings.clone()));
    let made = TlsProfiles::new(settings.clone(), mode, Arc::new(Library));
    (settings, made)
}

#[test]
fn the_most_specific_rule_decides() {
    let named: Vec<String> = ["deep", "url", "host", "far", "near", "net"]
        .iter()
        .map(|id| format!("{{\"id\":\"{id}\"}}"))
        .collect();
    let rules = json!([
        { "target": "https://a.b.example/x", "profile": "url" },
        { "target": "https://a.b.example/x/y/", "profile": "deep" },
        { "target": "a.b.example", "profile": "host" },
        { "target": ".example", "profile": "far" },
        { "target": ".b.example", "profile": "near" },
        { "target": "10.0.0.0/8", "profile": "net" },
    ]);
    let (_, table) = profiles(
        "product",
        &format!("[{}]", named.join(",")),
        &rules.to_string(),
        "auto",
    );
    let ten: IpAddr = "10.9.9.9".parse().unwrap();
    for (host, address, path, wanted) in [
        ("A.b.example.", None, "/x/y/z", "deep"),
        ("a.b.example", None, "/x?q=/y/", "url"),
        ("a.b.example", None, "/x/../x/y/", "deep"),
        ("a.b.example", None, "/xy", "host"),
        ("c.b.example", None, "/", "near"),
        ("c.example", Some(ten), "/", "far"),
        ("c.test", Some(ten), "/", "net"),
        ("10.1.1.1", None, "/", "net"),
        ("c.test", None, "/", "forward-secret"),
    ] {
        let going = Going {
            host,
            address,
            port: 443,
            path: Some(path),
        };
        let found = table.profile_for(&going).unwrap();
        assert_eq!(found.id, wanted, "{host} {path}");
    }
}

#[test]
fn auto_is_the_modes() {
    let going = Going {
        host: "a.example",
        port: 443,
        ..Going::default()
    };
    let (_, product) = profiles("product", "", "", "auto");
    let found = product.profile_for(&going).unwrap();
    assert_eq!(found.min_version, Some(Version::Tls12));
    assert!(!found.renegotiation && !found.tls12_ciphers.is_empty());
    let (_, development) = profiles("development", "", "", "auto");
    assert!(development.profile_for(&going).unwrap().node_default);
}

#[test]
fn a_stored_table_that_does_not_compile_leaves_the_last_one() {
    let going = Going {
        host: "a.example",
        port: 443,
        ..Going::default()
    };
    let (settings, table) = profiles(
        "development",
        r#"[{"id":"kept","minVersion":"TLSv1.3"}]"#,
        "",
        "kept",
    );
    assert_eq!(table.profile_for(&going).unwrap().id, "kept");
    settings
        .set_override("outboundTls.profiles", json!("[{"))
        .unwrap();
    assert_eq!(table.profile_for(&going).unwrap().id, "kept");
}

#[test]
fn a_table_that_does_not_compile_is_refused_when_it_is_written() {
    let (settings, _) = profiles("product", r#"[{"id":"mine"}]"#, "", "auto");
    let rule = ProfilesRule {
        settings,
        builds: Arc::new(Library),
    };
    let written = |key: &str, text: &str| {
        rule.problem(key, &SettingValue::Text(text.to_string()), false)
            .map(|(_, code)| code)
    };
    let of = |text: &str| written("outboundTls.profiles", text);
    assert_eq!(of(r#"[{"id":"mine"}]"#), None);
    for (text, code) in [
        ("{}", codes::STS_TLS_0081),
        (r#"[{"id":"auto"}]"#, codes::STS_TLS_0081),
        (r#"[{"id":"a"},{"id":"a"}]"#, codes::STS_TLS_0081),
        (r#"[{"id":"a","colour":1}]"#, codes::STS_TLS_0081),
        (r#"[{"id":"a","clientAuth":1}]"#, codes::STS_TLS_0083),
        (r#"[{"id":"a","groups":"X448"}]"#, codes::STS_TLS_0082),
        (
            r#"[{"id":"a","minVersion":"TLSv1.3","maxVersion":"TLSv1.2"}]"#,
            codes::STS_TLS_0082,
        ),
        (
            r#"[{"id":"a","certificateFile":"/c.pem"}]"#,
            codes::STS_TLS_0082,
        ),
    ] {
        assert_eq!(of(text), Some(code), "{text}");
    }
    let rules = |text: &str| written("outboundTls.rules", text);
    let one = r#"{"target":"a.example","profile":"mine"}"#;
    assert_eq!(rules(&format!("[{one}]")), None);
    assert_eq!(rules(&format!("[{one},{one}]")), Some(codes::STS_TLS_0084));
    assert_eq!(
        rules(r#"[{"target":"*.example","profile":"mine"}]"#),
        Some(codes::STS_TLS_0084)
    );
    assert_eq!(
        written("outboundTls.defaultProfile", "gone"),
        Some(codes::STS_TLS_0085)
    );
}

#[test]
fn a_client_certificate_goes_only_where_a_rule_names_the_server() {
    let own = r#"[{"id":"own","certificateFile":"/c","privateKeyFile":"/k"}]"#;
    let (settings, _) = profiles("product", own, "", "auto");
    let rule = ProfilesRule {
        settings,
        builds: Arc::new(Library),
    };
    let written = |key: &str, text: &str| {
        rule.problem(key, &SettingValue::Text(text.to_string()), false)
            .map(|(_, code)| code)
    };
    let to = |target: &str| {
        json!([{ "target": target, "profile": "own" }]).to_string()
    };
    for target in ["a.example", "https://a.example/", "10.0.0.1"] {
        assert_eq!(written("outboundTls.rules", &to(target)), None, "{target}");
    }
    for target in [".example", "10.0.0.0/8"] {
        assert_eq!(
            written("outboundTls.rules", &to(target)),
            Some(codes::STS_TLS_0088),
            "{target}"
        );
    }
    assert_eq!(
        written("outboundTls.defaultProfile", "own"),
        Some(codes::STS_TLS_0088)
    );
}
