// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHO STORES A CERTIFICATE, AND WHOSE DECRYPTION CERTIFICATE A HANDLE
//! NAMES (#444). A stranger's request asks both, so each is an index; and
//! the index answers what a walk of every entry answers, through every way
//! an entry changes, in the registers' directory and over the live one.

#![allow(clippy::unwrap_used)] // tests

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use serde_json::json;
use sts_core::settings::Settings;
use sts_core::unit::{Committer, Ended, InMemory, Later, Refusal, Units, Work};
use sts_crypto::pkcs7::generate_rsa;
use sts_crypto::wss_keys::wss_certificate_handles;
use sts_directory::entries::Field;
use sts_directory::ports::{DirectoryAuthority, Roles};
use sts_directory::{
    Directory, Entry, EntryExt, LiveIndex, Operation, Request,
};
use sts_ldap::service_dn::{is_under, normalize_dn};
use sts_pki::x509::issue::self_signed_cert_pem;
use sts_store::codec::certificate_digests_of;
use sts_store::persistence::{LiveDirectory, MemoryDirectory};

const BASE: &str = "dc=example,dc=com";
const REALM: &str = "default";

struct Everyone;

impl DirectoryAuthority for Everyone {
    fn roles_of(&self, _key: &str, _realm: &str) -> Roles {
        Roles {
            read: true,
            write: true,
            security: true,
            ..Roles::default()
        }
    }
}

/// Three certificates, each as PEM and as the base64 of its DER.
struct Made {
    pem: Vec<String>,
    der: Vec<String>,
}

impl Made {
    fn new() -> Made {
        let mut made = Made {
            pem: Vec::new(),
            der: Vec::new(),
        };
        for n in 1..4 {
            let (private, public) = generate_rsa(2048).unwrap();
            let pem = self_signed_cert_pem(&json!({
                "publicPem": public, "privatePem": private,
                "subject": format!("CN=holder {n}"),
                "serial": format!("0{n}") }))
            .unwrap();
            let body = pem.lines().filter(|l| !l.starts_with("-----"));
            made.der.push(body.collect());
            made.pem.push(pem);
        }
        made
    }

    fn digest(&self, n: usize) -> String {
        let one = pairs(&[("usercertificate", &[&self.pem[n]])]);
        let digests = certificate_digests_of(&one.into_iter().collect());
        digests.into_iter().next().unwrap()
    }

    fn digests(&self) -> Vec<String> {
        (0..self.pem.len()).map(|n| self.digest(n)).collect()
    }

    fn handles(&self) -> Vec<String> {
        self.pem
            .iter()
            .flat_map(|p| wss_certificate_handles(p))
            .collect()
    }
}

type Pairs = Vec<(String, Vec<String>)>;

fn pairs(list: &[(&str, &[&str])]) -> Pairs {
    list.iter()
        .map(|(k, v)| {
            (k.to_string(), v.iter().map(|s| s.to_string()).collect())
        })
        .collect()
}

fn person(name: &str) -> String {
    format!("uid={name},ou=users,{BASE}")
}

fn application(name: &str) -> String {
    format!("cn={name},ou=applications,{BASE}")
}

fn holds_certificate(e: &Entry, digest: &str) -> bool {
    certificate_digests_of(&e.attributes)
        .iter()
        .any(|d| d == digest)
}

fn named_by(e: &Entry, handle: &str) -> bool {
    e.first("wstrustdecryptioncertificate")
        .is_some_and(|c| wss_certificate_handles(c).iter().any(|h| h == handle))
}

fn sorted<'a>(all: impl Iterator<Item = &'a Entry>) -> BTreeSet<String> {
    all.map(|e| normalize_dn(Some(&e.dn))).collect()
}

/// Both questions, asked of the index and of every entry; how many
/// holders were found in all.
fn as_a_walk(d: &Directory, made: &Made) -> usize {
    let mut found = 0;
    let all = || d.realms()[0].entries.values();
    for digest in made.digests() {
        let walked = sorted(all().filter(|e| holds_certificate(e, &digest)));
        let asked = d.certificate_holders(0, &digest);
        found += asked.len();
        assert_eq!(asked.len(), walked.len(), "each once");
        assert_eq!(sorted(asked.into_iter()), walked, "{digest}");
        let upper = d.certificate_holders(0, &digest.to_uppercase());
        assert_eq!(sorted(upper.into_iter()), walked);
    }
    let applications = format!("ou=applications,{BASE}");
    for handle in made.handles() {
        let walked = sorted(all().filter(|e| {
            is_under(Some(&e.dn), Some(&applications)) && named_by(e, &handle)
        }));
        let asked = d.decryption_key_holders(0, &handle);
        found += asked.len();
        assert_eq!(sorted(asked.into_iter()), walked, "{handle}");
    }
    found
}

#[test]
fn a_directory_answers_what_a_walk_answers_after_every_write() {
    let made = Made::new();
    let mut d = Directory::new(BASE).with_authority(Arc::new(Everyone));
    assert_eq!(as_a_walk(&d, &made), 0);
    let put = |d: &mut Directory, dn: &str, list: &[(&str, &[&str])]| {
        d.put_entry(0, dn, &pairs(list), Some("test"), None)
            .unwrap();
        as_a_walk(d, &made)
    };
    let per = made.handles().len() / 3;
    assert!(per >= 2, "a SHA-1 and an issuer and serial at the least");
    // Each spelling, and both of them holding one certificate once.
    put(
        &mut d,
        &person("a"),
        &[("uid", &["a"]), ("userCertificate;binary", &[&made.der[0]])],
    );
    let found = put(
        &mut d,
        &person("b"),
        &[
            ("uid", &["b"]),
            ("userCertificate", &[&made.pem[0], &made.pem[1]]),
            ("userCertificate;binary", &[&made.der[0]]),
        ],
    );
    assert_eq!(found, 3);
    assert_eq!(d.certificate_holders(0, &made.digest(0)).len(), 2);
    // Not a certificate, and an application's own.
    put(
        &mut d,
        &person("c"),
        &[("uid", &["c"]), ("userCertificate", &["bm90IG9uZQ=="])],
    );
    for (name, n) in [("one", 0), ("two", 0), ("three", 2)] {
        put(
            &mut d,
            &application(name),
            &[
                ("cn", &[name]),
                ("appIdentifier", &[name]),
                ("wstrustDecryptionCertificate", &[&made.pem[n]]),
            ],
        );
    }
    let sha1 = &wss_certificate_handles(&made.pem[0])[0];
    assert_eq!(d.decryption_key_holders(0, sha1).len(), 2);
    // An entry that is no application is chosen by nothing.
    let other = [("wstrustDecryptionCertificate", &[&*made.pem[2]][..])];
    let before = as_a_walk(&d, &made);
    assert_eq!(put(&mut d, &format!("cn=x,{BASE}"), &other), before);
    // Replaced, taken off, renamed, removed, and gone without a word.
    put(
        &mut d,
        &application("two"),
        &[
            ("cn", &["two"]),
            ("appIdentifier", &["two"]),
            ("wstrustDecryptionCertificate", &[&made.pem[1]]),
        ],
    );
    assert_eq!(d.decryption_key_holders(0, sha1).len(), 1);
    let done = d.perform(&Request {
        dn: person("a"),
        bound_dn: person("a"),
        encrypted: true,
        operation: Operation::ModifyDn {
            new_rdn: "uid=z".into(),
            new_superior: String::new(),
            delete_old_rdn: true,
        },
    });
    assert_eq!(done.error, None);
    as_a_walk(&d, &made);
    let held = sorted(d.certificate_holders(0, &made.digest(0)).into_iter());
    assert!(held.contains(&person("z")) && !held.contains(&person("a")));
    d.remove_entry(0, &person("b"), "test").unwrap();
    as_a_walk(&d, &made);
    assert!(d.certificate_holders(0, &made.digest(1)).is_empty());
    d.forget(REALM, &normalize_dn(Some(&application("one"))));
    as_a_walk(&d, &made);
    assert!(d.decryption_key_holders(0, sha1).is_empty());
    let kept: Vec<Entry> = d.realms()[0].entries.values().cloned().collect();
    d.restore(REALM, kept);
    assert!(as_a_walk(&d, &made) > 0);
}

/// The same over the live directory, as `Entry` rows.
fn live_as_a_walk(live: &MemoryDirectory, index: &LiveIndex, made: &Made) {
    let all: Vec<Entry> = live.realm_entries(REALM).into_values().collect();
    type Held = fn(&Entry, &str) -> bool;
    let asks: [(Field, Vec<String>, Held); 2] = [
        (Field::CertificateDigest, made.digests(), holds_certificate),
        (Field::DecryptionKey, made.handles(), named_by),
    ];
    for (field, values, held) in asks {
        for value in values {
            let asked = index.holding(REALM, field, &value);
            let walked = sorted(all.iter().filter(|e| held(e, &value)));
            assert_eq!(sorted(asked.iter().map(|(_, e)| e)), walked);
            assert_eq!(asked.len(), walked.len());
        }
    }
}

fn row(dn: &str, attribute: &str, values: &[&str]) -> Entry {
    Entry {
        dn: dn.into(),
        attributes: pairs(&[(attribute, values)]).into_iter().collect(),
        ..Entry::default()
    }
}

/// A store that is out.
struct Refusing;

impl Committer for Refusing {
    fn commit(&self, _work: Work) -> Later<Result<(), Refusal>> {
        Box::pin(async { Err(Refusal::not_stored("the store is out")) })
    }
}

#[tokio::test]
async fn the_live_index_follows_other_nodes_and_a_unit_undone() {
    let made = Made::new();
    let live = Arc::new(MemoryDirectory::default());
    let index = LiveIndex::new(live.clone());
    let own = "usercertificate;binary";
    let key = "wstrustdecryptioncertificate";
    let check = || live_as_a_walk(&live, &index, &made);
    let holders = |n: usize| {
        let digest = made.digest(n);
        index
            .holding(REALM, Field::CertificateDigest, &digest)
            .len()
    };
    check();
    live.put(REALM, row(&person("a"), own, &[&made.der[0]]));
    live.put(REALM, row(&application("one"), key, &[&made.pem[1]]));
    check();
    // As another node's change log is applied: written, then gone.
    let theirs = row(&person("b"), own, &[&made.der[0]]);
    live.apply_entry(REALM, &person("b"), Some(theirs));
    check();
    assert_eq!(holders(0), 2);
    live.apply_entry(REALM, &person("b"), None);
    check();
    assert_eq!(holders(0), 1);

    let settings = Settings::new(
        json!({"persistence": {"atomicUnits": true}}),
        HashMap::new(),
    );
    let units = Units::new(Arc::new(settings));
    // Put back because its operation said so, then because the store refused
    // it, then kept.
    for (keep, stored) in [(false, true), (true, false), (true, true)] {
        units.commit_through(if stored {
            Arc::new(InMemory::default())
        } else {
            Arc::new(Refusing)
        });
        let ended = units
            .run(
                "test",
                async {
                    live.put(REALM, row(&person("a"), own, &[&made.der[2]]));
                    live.put(REALM, row(&person("c"), own, &[&made.der[2]]));
                    live.apply_entry(REALM, &application("one"), None);
                    // Its own writes are answered to it.
                    check();
                    assert_eq!((holders(0), holders(2)), (0, 2));
                },
                |()| keep,
            )
            .await;
        match ended {
            Ended::Committed(()) => assert!(keep && stored),
            Ended::RolledBack(()) => assert!(!keep),
            Ended::Refused(..) => assert!(!stored),
        }
        check();
        let expected = if keep && stored { (0, 2) } else { (1, 0) };
        assert_eq!((holders(0), holders(2)), expected);
    }
    // A realm read whole again.
    live.replace_realm(REALM, vec![row(&person("d"), own, &[&made.der[1]])]);
    check();
    assert_eq!((holders(1), holders(2)), (1, 0));
}
