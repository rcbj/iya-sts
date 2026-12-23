// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The validation door, the truststores and foreign revocation against
//! Node: `trust-node.json`, which `tests/tools/trust-vectors.js` writes. It
//! is a script — truststores and caches carry from one step to the next —
//! so it is replayed in order, under each step's settings, at its moment.
//!
//! **THE FETCHES ARE HELD TOO.** The outbound port here answers only what
//! Node fetched during the step, once each: a request Node did not make
//! fails the step, and so does one Node made and this did not.
//!
//! The directory is `STS_CRYPTO_VECTORS`, never committed; with it unset
//! this test says so and passes.

#![allow(clippy::unwrap_used)] // a test file

mod support;

use std::sync::{Arc, LazyLock};

use regex::Regex;
use serde_json::{json, Map, Value as Json};
use sts_core::realm;
use sts_trust::checks::{Ask, ExpectName};
use sts_trust::door::{Material, PathAnswer, PeerVerdict};
use sts_trust::material::Cert;
use sts_trust::pins::{Audited, PinSource, PinnedSource, Pins};
use sts_trust::ports::{BoxFuture, PinMail};
use sts_trust::realm_chain::{Anchor, ChainVerdict, Registered};
use sts_trust::revocation::{registered, Verdict};
use sts_trust::revocation::{Options, Presented};
use sts_trust::signers::{AddOptions, Added};
use sts_trust::truststores::{Ask as StoreAsk, Context, Spec};
use sts_trust::{ActError, Fault};
use support::{b64, digest, pem_der, World};

/// `verifyLeaf()` words its one anchor as a sentence, where
/// `verifySignerChain()` names it.
fn leaf_verdict(v: &ChainVerdict, realm: &Json) -> Json {
    let mut out = chain_verdict(v);
    if v.anchor == Some(Anchor::Realm) {
        out["anchor"] = json!(format!(
            "the \"{}\" realm's Root CA",
            realm.as_str().unwrap()
        ));
    }
    out
}

/// `plain()` of the builder: PEM text becomes the certificate's SHA-256, a
/// long list its length and digest.
fn plain(value: Json) -> Json {
    match value {
        Json::String(s)
            if s.trim_start().starts_with("-----BEGIN CERTIFICATE-----") =>
        {
            json!(digest(&pem_der(&s)))
        }
        Json::Array(list) => {
            let list: Vec<Json> = list.into_iter().map(plain).collect();
            if list.len() <= 40 || !list[0].is_string() {
                return Json::Array(list);
            }
            let joined: Vec<&str> =
                list.iter().map(|v| v.as_str().unwrap()).collect();
            json!({ "count": list.len(),
                    "digest": digest(joined.join(",").as_bytes()) })
        }
        Json::Object(map) => {
            Json::Object(map.into_iter().map(|(k, v)| (k, plain(v))).collect())
        }
        other => other,
    }
}

fn of<T: serde::Serialize>(value: &T) -> Json {
    plain(serde_json::to_value(value).unwrap())
}

fn verdict(v: &Verdict) -> Json {
    let mut out = of(v);
    if let Some(code) = v.code {
        out["_code"] = json!(code.as_str());
    }
    out
}

fn chain_verdict(v: &ChainVerdict) -> Json {
    json!({ "ok": v.ok,
            "code": v.code.map_or("", |c| c.as_str()),
            "why": v.why,
            "anchor": v.anchor.map(|a| a.as_str()),
            "links": plain(json!(v.links)), "path": v.path,
            "revocation": v.revocation.as_deref().map(verdict) })
}

fn trust_verdict(v: &sts_trust::checks::TrustVerdict) -> Json {
    let mut out = of(v);
    if let Some(r) = &v.revocation {
        out["revocation"] = verdict(r);
    }
    let prints = |l: &[Vec<u8>]| -> Vec<String> {
        l.iter().map(|d| digest(d)).collect()
    };
    out["builtChain"] = json!(prints(&v.built_chain));
    out["pathCheck"] = json!(v.path_check);
    for (i, step) in v.path.iter().enumerate() {
        out["path"][i]["der"] = json!(digest(&step.der));
    }
    out
}

fn path_answer(a: &PathAnswer) -> Json {
    json!({ "ok": a.ok, "check": a.check, "reason": a.reason,
            "code": a.code.map_or("", |c| c.as_str()), "anchor": a.anchor,
            "chain": a.chain.iter().map(|d| digest(d)).collect::<Vec<_>>() })
}

/// What an upload answered; Node marks it with its first refusal's code.
fn added<T: serde::Serialize>(a: &Added<T>) -> Json {
    let mut out = json!({ "added": of(&a.added), "duplicates": a.duplicates,
                          "refused": of(&a.refused) });
    if let Some(first) = a.refused.first() {
        out["_code"] = json!(first.code.as_str());
    }
    out
}

/// An act's answer, as `{ ok, code, why }`.
fn act(done: Result<(), ActError>) -> Result<Json, Fault> {
    match done {
        Ok(()) => Ok(json!({ "ok": true, "code": "", "why": "" })),
        Err(ActError::Refused(r)) => Ok(json!({ "ok": false,
            "code": r.code.as_str(), "_code": r.code.as_str(),
            "why": r.why })),
        Err(ActError::Fault(f)) => Err(f),
    }
}

fn text(v: &Json) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn texts(v: &Json) -> Vec<String> {
    v.as_array()
        .map(|l| l.iter().map(text).collect())
        .unwrap_or_default()
}

struct Listed(Vec<PinnedSource>);

impl PinSource for Listed {
    fn list<'a>(
        &'a self,
        _realm: &'a str,
    ) -> BoxFuture<'a, Result<Vec<PinnedSource>, Fault>> {
        let listed = self.0.clone();
        Box::pin(async move { Ok(listed) })
    }
}

struct NoMail;

impl PinMail for NoMail {
    fn pin_status(&self, _changes: &str, _dedup_key: &str) {}
}

struct Script<'a> {
    world: &'a World,
    certs: &'a Map<String, Json>,
}

impl Script<'_> {
    fn pem(&self, name: &Json) -> String {
        self.certs
            .get(name.as_str().unwrap_or(""))
            .map_or_else(|| text(name), text)
    }

    fn cert(&self, name: &Json) -> Cert {
        Cert::Text(self.pem(name))
    }

    fn pems(&self, names: &Json) -> Vec<String> {
        names
            .as_array()
            .map(|l| l.iter().map(|n| self.pem(n)).collect())
            .unwrap_or_default()
    }

    fn list(&self, names: &Json) -> Vec<Cert> {
        self.pems(names).into_iter().map(Cert::Text).collect()
    }

    fn ders(&self, names: &Json) -> Vec<Vec<u8>> {
        self.pems(names).iter().map(|p| pem_der(p)).collect()
    }

    fn ask(&self, s: &Json) -> Ask {
        let a = &s["ask"];
        let mut out = Ask {
            variant: text(&a["variant"]),
            now_ms: a["at"].as_i64(),
            skew_ms: a["skewMs"].as_i64().unwrap_or(0),
            anchors: self.list(&a["anchors"]),
            field_role: a["fieldRole"].as_str().map(str::to_string),
            ignore_key_usage: a["ignoreKeyUsage"] == true,
            named: a["named"] == true,
            may_be_ca: a["mayBeCa"] == true,
            ..Ask::default()
        };
        if a["only"].is_array() {
            out.only = Some(texts(&a["only"]));
        }
        if a["anchorSources"].is_array() {
            out.anchor_sources = Some(texts(&a["anchorSources"]));
        }
        let n = &a["expectName"];
        if n.is_object() {
            let mut name = ExpectName {
                dn: text(&n["dn"]),
                ..ExpectName::default()
            };
            name.names.dns = n["dns"].as_str().map(str::to_string);
            name.names.email = n["email"].as_str().map(str::to_string);
            out.expect_name = Some(name);
        }
        out
    }

    fn material(&self, s: &Json) -> Material {
        if s["peer"].is_array() {
            return Material::of_peer(
                self.ders(&s["peer"]),
                s["verified"] == true,
            );
        }
        Material::of(self.cert(&s["leaf"]), self.list(&s["chain"]))
    }

    fn presented(&self, s: &Json) -> Presented {
        Presented {
            leaf: pem_der(&self.pem(&s["leaf"])),
            chain: self.ders(&s["chain"]),
            verified: s["verified"] != false,
        }
    }

    fn registered(&self, s: &Json) -> Registered {
        Registered {
            certificate: Some(self.cert(&s["leaf"])),
            chain: self.list(&s["chain"]),
            key: None,
            source: text(&s["source"]),
        }
    }

    fn spec(&self, s: &Json) -> Spec {
        let v = &s["spec"];
        Spec {
            name: text(&v["name"]),
            kind: text(&v["kind"]),
            description: text(&v["description"]),
            added_by: text(&v["addedBy"]),
            party: text(&v["party"]),
            jwks: text(&v["jwks"]),
            jwks_uri: text(&v["jwksUri"]),
            ssh_keys: text(&v["sshKeys"]),
            document: text(&v["document"]),
        }
    }

    async fn door(&self, s: &Json) -> Option<Result<Json, Fault>> {
        let door = &self.world.door;
        let id = s["id"].as_str().unwrap_or("");
        let ask = self.ask(s);
        let leaf = self.cert(&s["leaf"]);
        let chain = self.list(&s["chain"]);
        let anchors = self.list(&s["anchors"]);
        Some(match s["do"].as_str().unwrap() {
            "assess" => door
                .assess(id, &self.material(s), &ask)
                .await
                .map(|v| trust_verdict(&v)),
            "assessNow" => door
                .assess_now(id, &self.material(s), &ask)
                .map(|v| trust_verdict(&v)),
            "path" => door
                .path(id, &leaf, &chain, &anchors, &ask)
                .await
                .map(|a| path_answer(&a)),
            "direct" => door
                .direct(id, &leaf, &anchors, &ask)
                .map(|a| path_answer(&a)),
            "pinned" => door.pinned(id, &leaf, &ask).map(|h| of(&h)),
            "fields" => Ok(of(&door.fields(id, &leaf, &ask))),
            "registration" => {
                Ok(door.registration_problem(id, &leaf, &ask).map_or(
                    Json::Null,
                    |p| json!({ "code": p.code.as_str(), "why": p.why }),
                ))
            }
            "bareKey" => {
                let mut jwk = json!({ "kty": "EC" });
                if s["x5c"].is_array() {
                    jwk["x5c"] = self
                        .ders(&s["x5c"])
                        .iter()
                        .map(|d| b64(d))
                        .collect::<Vec<_>>()
                        .into();
                }
                door.bare_key(&jwk, &ask).map(|h| of(&h))
            }
            "signerChain" => door
                .signer_chain(id, &self.registered(s), &ask)
                .map(|v| chain_verdict(&v)),
            "assessPeer" => door
                .assess_peer(id, &self.ders(&s["peer"]), &ask)
                .await
                .map(|v| match v {
                    PeerVerdict::Rules(r) => of(&r),
                    PeerVerdict::Whole(w) => trust_verdict(&w),
                }),
            "holdPeer" => door
                .hold_peer(id, &self.ders(&s["peer"]), &ask)
                .map(|h| of(&h)),
            "realmLeaf" => Ok(leaf_verdict(
                &door.realm_leaf(id, s["realm"].as_str(), &leaf, &chain, &ask),
                &s["realm"],
            )),
            "verifyLeaf" => Ok(leaf_verdict(
                &self.world.chains.verify_leaf(
                    s["realm"].as_str(),
                    &leaf,
                    &chain,
                    true,
                ),
                &s["realm"],
            )),
            "verifySigner" => {
                Ok(chain_verdict(&self.world.chains.verify_signer_chain(
                    s["realm"].as_str(),
                    &self.registered(s),
                )))
            }
            "anchorsAvailable" => door
                .anchors_available(id, &anchors, &ask)
                .map(|yes| json!(yes)),
            _ => return None,
        })
    }

    async fn revocation(&self, s: &Json) -> Option<Result<Json, Fault>> {
        let engine = &self.world.revocation;
        Some(match s["do"].as_str().unwrap() {
            "verdict" => engine
                .verdict_for(
                    &self.presented(s),
                    &Options {
                        registers_only: s["registersOnly"] == true,
                        admit_chain_hosts: s["admitChainHosts"] == true,
                        ..Options::default()
                    },
                )
                .await
                .map(|v| verdict(&v)),
            "local" => {
                Ok(verdict(&engine.local_verdict_for(&self.presented(s))))
            }
            "registeredVerdict" => engine
                .registered_verdict_for(&registered::Material {
                    certificate: Some(self.cert(&s["leaf"])),
                    chain: self.list(&s["chain"]),
                    source: text(&s["source"]),
                })
                .await
                .map(|v| verdict(&v)),
            "pins" => self.pins(s).await,
            "policy" => Ok(of(&engine.describe_policy())),
            "cacheReport" => {
                let r = engine.cache_report();
                Ok(json!({ "lists": r.lists.len(),
                           "ocsp": r.ocsp_responses.len() }))
            }
            "reset" => {
                engine.reset();
                Ok(json!(true))
            }
            _ => return None,
        })
    }

    async fn pins(&self, s: &Json) -> Result<Json, Fault> {
        let listed = s["pins"].as_array().unwrap();
        let sources = listed
            .iter()
            .map(|one| PinnedSource {
                source: "vectors".to_string(),
                place: "a pin".to_string(),
                purpose: text(&one["purpose"]),
                pem: self.pem(&one["leaf"]),
                chain: self.pems(&one["chain"]),
                thumbprint: text(&one["thumbprint"]),
                href: String::new(),
            })
            .collect();
        let pins = Pins::new(self.world.door.clone(), Arc::new(NoMail));
        pins.register("vectors", Arc::new(Listed(sources)));
        let realm = s["realm"].as_str();
        let audited = |a: Audited| of(&a);
        Ok(json!({
            "rows": of(&pins.certificates(realm, None).await?),
            "audit": audited(pins.audit(realm, None).await?),
            "again": audited(pins.audit(realm, None).await?)
        }))
    }

    fn signers(&self, s: &Json) -> Option<Result<Json, Fault>> {
        let signers = &self.world.signers;
        let realm = s["realm"].as_str();
        let one = || digest(&pem_der(&self.pem(&s["cert"])));
        Some(match s["do"].as_str().unwrap() {
            "signersAdd" => signers
                .add(
                    realm,
                    &self.pems(&s["certs"]).join("\n"),
                    &AddOptions {
                        kind: text(&s["kind"]),
                        purposes: texts(&s["purposes"]),
                        added_by: text(&s["addedBy"]),
                    },
                )
                .map(|a| added(&a)),
            "signersRemove" => signers.remove(realm, &one()).map(|r| match r {
                Ok(()) => json!({ "removed": true, "why": "" }),
                Err(why) => json!({ "removed": false, "why": why }),
            }),
            "signersList" => signers.list(realm).map(|l| of(&l)),
            "signersFor" => signers
                .anchors_for(realm, s["purpose"].as_str().unwrap_or(""))
                .map(|h| {
                    let prints = |l: &[Vec<u8>]| -> Vec<String> {
                        l.iter().map(|d| digest(d)).collect()
                    };
                    json!({ "anchors": prints(&h.anchors),
                            "intermediates": prints(&h.intermediates) })
                }),
            "accepted" => signers
                .accepted(realm, &pem_der(&self.pem(&s["cert"])))
                .map(|yes| json!(yes)),
            _ => return None,
        })
    }

    fn stores(&self, s: &Json) -> Option<Result<Json, Fault>> {
        let stores = &self.world.truststores;
        let realm = s["realm"].as_str();
        let name = s["name"].as_str().unwrap_or("");
        let case = s["useCase"].as_str().unwrap_or("");
        let removed = |done: Result<bool, ActError>| {
            act(done.map(|gone| assert!(gone, "a removal of nothing")))
        };
        Some(match s["do"].as_str().unwrap() {
            "create" => act(stores.create(realm, &self.spec(s))),
            "removeStore" => removed(stores.remove(realm, name)),
            "addCertificates" => stores
                .add_certificates(
                    realm,
                    name,
                    &self.pems(&s["certs"]).join("\n"),
                    "alice",
                )
                .map(|a| added(&a)),
            "removeCertificate" => removed(stores.remove_certificate(
                realm,
                name,
                &digest(&pem_der(&self.pem(&s["cert"]))),
            )),
            "setKeys" => act(stores.set_keys(realm, name, &self.spec(s))),
            "assign" => act(stores.assign(realm, case, &texts(&s["names"]))),
            "assignmentProblem" => stores
                .assignment_problem(case, &texts(&s["names"]), realm)
                .map(|p| {
                    p.map_or(
                        Json::Null,
                        |r| json!({ "code": r.code.as_str(), "why": r.why }),
                    )
                }),
            "namesFor" => stores
                .names_for(case, realm)
                .map(|n| json!({ "names": n.names, "assigned": n.assigned })),
            "resolve" => stores
                .resolve(
                    case,
                    &StoreAsk {
                        realm,
                        expand_system: s["expandSystem"] == true,
                        context: Context {
                            purpose: text(&s["purpose"]),
                            fido_mds_roots: self.pems(&s["fidoMdsRoots"]),
                            own_iaca: self.pems(&s["ownIaca"]),
                            ..Context::default()
                        },
                    },
                )
                .map(|r| of(&r)),
            "caFor" => stores.ca_for(case, realm, &[]).map(|c| {
                let mut out = json!({ "names": c.names,
                    "problems": of(&c.problems) });
                if !c.default_only {
                    out["ca"] = plain(json!(c.pems));
                }
                out
            }),
            "configuredPems" => {
                stores.configured_pems(case, realm).map(|p| of(&p))
            }
            "stores" => stores.stores(realm).map(|l| of(&l)),
            "store" => stores.store(realm, name).map(|d| match d {
                None => Json::Null,
                Some(d) => {
                    let mut out = of(&d.row);
                    out["certificates"] = of(&d.certificates);
                    out["jwtKeys"] = json!(d.jwt_keys);
                    out
                }
            }),
            "usedBy" => stores.used_by(realm, name).map(|l| json!(l)),
            "useCases" => stores.use_cases(realm).map(|l| of(&l)),
            "keySources" => stores
                .key_sources(
                    case,
                    s["partyKind"].as_str().unwrap(),
                    s["partyId"].as_str().unwrap(),
                    realm,
                )
                .map(|k| of(&k)),
            "boundKeySets" => stores
                .bound_key_sets(case, s["partyKind"].as_str().unwrap(), realm)
                // Node answers the sets and their problems alone here.
                .map(|k| {
                    json!({ "registered": k.registered,
                            "sets": of(&k.sets),
                            "problems": of(&k.problems) })
                }),
            "sshAuthorities" => {
                stores.ssh_authorities(case, realm).map(|k| of(&k))
            }
            "documentsFor" => stores.documents_for(case, realm).map(|k| of(&k)),
            _ => return None,
        })
    }

    async fn play(&self, s: &Json) -> Result<Json, Fault> {
        match s["do"].as_str().unwrap() {
            "fault" => {
                self.world.fail(s["on"].as_str().unwrap());
                return Ok(json!(true));
            }
            "revoke" => {
                self.world.revoke(s);
                return Ok(s["want"].clone());
            }
            _ => {}
        }
        if let Some(out) = self.door(s).await {
            return out;
        }
        if let Some(out) = self.revocation(s).await {
            return out;
        }
        self.signers(s)
            .or_else(|| self.stores(s))
            .unwrap_or_else(|| panic!("no such step: {}", s["do"]))
    }
}

/// A sentence without the parser's own words for what it could not read:
/// OpenSSL's and asn1js's in Node, `sts-pki`'s here (DESIGN.md 11.3).
fn unworded(sentence: &str) -> String {
    static PARSER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(could not be read: |is not a CRL: |not an OCSP response: )",
            r"(?:error:[0-9A-F]+:[a-zA-Z0-9 ]+::[a-z ]+",
            r"|End of input reached before message was fully decoded ",
            r"\([^)]*\)",
            r"|Input buffer has zero length",
            r"|Error during parsing of ASN.1 data. Data is not correct ",
            r"for '[A-Za-z]+'\.",
            r"|it is not an X\.509 certificate",
            r"|it does not parse as (?:a CertificateList|one))"
        ))
        .unwrap()
    });
    PARSER.replace_all(sentence, "$1…").to_string()
}

/// Where two answers differ, as `path: Node / Rust`.
fn differ(at: &str, node: &Json, rust: &Json, out: &mut Vec<String>) {
    match (node, rust) {
        (Json::Object(a), Json::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                if support::NOT_COMPARED.contains(&k.as_str()) {
                    continue;
                }
                differ(
                    &format!("{at}.{k}"),
                    a.get(k).unwrap_or(&Json::Null),
                    b.get(k).unwrap_or(&Json::Null),
                    out,
                );
            }
        }
        (Json::Array(a), Json::Array(b)) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                differ(&format!("{at}[{i}]"), x, y, out);
            }
        }
        _ if node == rust => {}
        // A member Node leaves out, and an empty one here, read the same.
        (Json::Null, Json::String(s)) if s.is_empty() => {}
        (Json::Null, Json::Array(l)) if l.is_empty() => {}
        (Json::String(a), Json::String(b)) if unworded(a) == unworded(b) => {}
        _ => out.push(format!("  {at}\n    Node {node}\n    Rust {rust}")),
    }
}

#[test]
fn every_answer_and_every_fetch_is_nodes() {
    support::on_a_small_stack(true, every_answer);
}

async fn every_answer() {
    let Ok(dir) = std::env::var("STS_CRYPTO_VECTORS") else {
        eprintln!(
            "STS_CRYPTO_VECTORS is not set: trust-node.json is not checked"
        );
        return;
    };
    let file = std::path::Path::new(&dir).join("trust-node.json");
    let v: Json =
        serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let world = World::new(&v);
    let script = Script {
        world: &world,
        certs: v["certs"].as_object().unwrap(),
    };
    let steps = v["steps"].as_array().unwrap();
    let mut wrong = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        world.begin(s);
        let ambient = world
            .realms
            .get(s["realm"].as_str().unwrap_or(realm::DEFAULT_ID))
            .unwrap();
        let got = realm::run(ambient, script.play(s)).await;
        let mut found = Vec::new();
        match (s["threw"].as_str(), got) {
            (Some(_), Err(_)) => {}
            (Some(t), Ok(rust)) => {
                found.push(format!("  Node threw {t}\n    Rust {rust}"));
            }
            (None, Err(f)) => {
                found.push(format!("  Node {}\n    Rust threw {f}", s["want"]));
            }
            // Nothing was looked up, and this service does not call that
            // `good` (`engine.rs` holds what it answers).
            (None, Ok(rust))
                if s["what"].as_str().unwrap().ends_with("local, nonsense")
                    && s["want"]["checked"] == true =>
            {
                assert_eq!(rust["status"], "unknown");
                let product = s["settings"]["global.mode"] == "product";
                assert_eq!(rust["refused"], product, "{}", s["what"]);
            }
            (None, Ok(rust)) => differ("", &s["want"], &rust, &mut found),
        }
        found.extend(world.finish());
        if !found.is_empty() {
            wrong.push(format!(
                "{i} [{}] {}\n{}",
                s["do"].as_str().unwrap(),
                s["what"].as_str().unwrap(),
                found.join("\n")
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} steps differ:\n{}",
        wrong.len(),
        steps.len(),
        wrong.join("\n")
    );
    eprintln!("{} steps, every answer Node's", steps.len());
}
