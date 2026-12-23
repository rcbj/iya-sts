// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin-api/pki`'S `workbench`: the Certificate Workbench as a model
//! (`common/pki_authoring.ts`). The form is the state: every method takes
//! and answers a DRAFT of the pane's fields, and no private key of the
//! store is in any of them.
//!
//! What never varies — the fields and how each is read, the approaches,
//! every algorithm with its family, which signatures each key can make —
//! is Node's own table (`tests/tools/export-admin-api-tables.js`), so a
//! field added there reaches here by exporting again.
//!
//! The acts over it are [`acts`], a key pair written out is [`export`], and
//! what a draft says is [`draft`].

use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_core::errors::ErrorCode;
use sts_core::settings::Settings;
use sts_mgmt_api::tables::tables;
use sts_pki::authority::hierarchy::ms_of;
use sts_pki::authority::{catalog, Authority};
use sts_pki::x509::{extensions, issue};

#[path = "admin_pki_workbench_acts.rs"]
pub mod acts;
#[path = "admin_pki_workbench_draft.rs"]
mod draft;
#[path = "admin_pki_workbench_export.rs"]
mod export;

/// The pane's fields, by name.
pub type Draft = Map<String, Json>;

/// `closedFieldProblem()`: a closed field holding none of its values.
#[derive(Debug)]
pub struct ClosedField {
    pub code: ErrorCode,
    pub sentence: String,
}

/// The model, over this realm's authority and settings.
pub struct Workbench<'a> {
    pub authority: &'a Authority,
    pub settings: &'a Settings,
    pub realm: String,
}

fn table() -> &'static Json {
    &tables().family_views["pki"]["workbench"]
}

fn rows(name: &str) -> &'static [Json] {
    table()[name].as_array().map_or(&[], Vec::as_slice)
}

/// JavaScript's `String(value || '')`.
fn word(value: Option<&Json>) -> String {
    match value {
        None | Some(Json::Null | Json::Bool(false)) => String::new(),
        Some(Json::String(text)) => text.clone(),
        Some(Json::Number(n)) if n.as_f64() == Some(0.0) => String::new(),
        Some(other) => other.to_string(),
    }
}

fn text_of(draft: &Draft, name: &str) -> String {
    word(draft.get(name)).trim().to_string()
}

fn holds(list: &Json, wanted: &Json) -> bool {
    list.as_array().is_some_and(|all| all.contains(wanted))
}

/// `draftFrom(body)`: every field, read by its kind, and nothing else.
fn draft_from(body: &Map<String, Json>) -> Draft {
    let mut out = Draft::new();
    for field in rows("fieldSpecs") {
        let name = field["name"].as_str().unwrap_or_default();
        let raw = body.get(name).filter(|raw| !raw.is_null());
        let kind = field["kind"].as_str().unwrap_or_default();
        let value = match (kind, raw) {
            ("flag", Some(Json::Bool(on))) => Json::Bool(*on),
            ("flag", raw) => Json::Bool(raw.is_some_and(|raw| {
                !matches!(raw.as_str(), Some("" | "0" | "false"))
            })),
            (_, None) => field["dflt"].clone(),
            (_, Some(raw)) => {
                let text = match raw {
                    Json::Array(all) => word(all.first()),
                    Json::String(text) => text.clone(),
                    other => other.to_string(),
                };
                if kind == "raw" {
                    Json::from(text)
                } else {
                    Json::from(text.trim())
                }
            }
        };
        out.insert(name.to_string(), value);
    }
    out
}

/// `pqModeFor(id)`: the approach, or the first.
fn approach(id: &str) -> &'static Json {
    let all = rows("pqModes");
    all.iter()
        .find(|one| one["id"] == id)
        .or_else(|| all.first())
        .unwrap_or(&Json::Null)
}

/// Whether an approach allows a key or a signature of this row's family.
fn allows(mode: &Json, row: &Json) -> bool {
    if row["kind"] == "pqc" {
        holds(&mode["families"], &row["family"])
    } else {
        mode["classical"] == json!(true)
    }
}

/// `keyAlgorithms(mode)`.
fn key_algorithms(mode: &str) -> Vec<Json> {
    let mode = approach(mode);
    rows("everyKeyAlgorithm")
        .iter()
        .filter(|row| allows(mode, row))
        .cloned()
        .collect()
}

/// `signatureAlgorithms(signer, mode)`, the signer named by its key
/// algorithm.
fn signature_algorithms(key_alg: Option<&str>, mode: &str) -> Vec<Json> {
    let Some(key_alg) = key_alg else {
        return Vec::new();
    };
    let mode = approach(mode);
    let can = &table()["signaturesByKey"][key_alg];
    rows("everySignatureAlgorithm")
        .iter()
        .filter(|row| holds(can, &row["id"]) && allows(mode, row))
        .cloned()
        .collect()
}

/// `keyMaterialKeyAlg(id)`, any case: its id as the tables write it.
fn known_key(id: &str) -> Option<String> {
    catalog::key_alg(id).map(|one| one.id)
}

fn key_label(id: &str) -> String {
    catalog::key_alg(id)
        .map(|one| one.label)
        .unwrap_or_default()
}

/// `applyProfile(draft, id)`: the boxes a profile writes. What the person
/// typed — a validity, a Common Name, a name — is kept.
fn apply_profile(draft: &Draft, asked: &str) -> Draft {
    let ids = extensions::profile_ids();
    let id = if extensions::profile(asked).is_some() {
        asked
    } else {
        ids.first().copied().unwrap_or_default()
    };
    let years_of = |id: &str| extensions::profile(id).map(|p| p.years.max(1));
    let ext = extensions::default_extensions(id);
    let mut out = draft.clone();
    let mut set = |name: &str, value: Json| {
        out.insert(name.to_string(), value);
    };
    let used = |of: &str, name: &str| {
        Json::Bool(holds(&ext[of]["usages"], &json!(name)))
    };
    set("pki_profile", json!(id));
    let basic = &ext["basicConstraints"];
    set("pki_ext_bc", basic["present"].clone());
    set("pki_bc_ca", basic["ca"].clone());
    set("pki_bc_critical", basic["critical"].clone());
    set(
        "pki_bc_pathlen",
        match &basic["pathLen"] {
            Json::Null => json!(""),
            depth => json!(depth.to_string()),
        },
    );
    set("pki_ext_ku", ext["keyUsage"]["present"].clone());
    set("pki_ku_critical", ext["keyUsage"]["critical"].clone());
    for (name, _) in extensions::KEY_USAGE_BITS {
        set(&format!("pki_ku_{name}"), used("keyUsage", name));
    }
    set("pki_ext_eku", ext["extKeyUsage"]["present"].clone());
    set("pki_eku_critical", ext["extKeyUsage"]["critical"].clone());
    for (name, _) in extensions::EKU_OIDS {
        set(&format!("pki_eku_{name}"), used("extKeyUsage", name));
    }
    set(
        "pki_ext_skid",
        ext["subjectKeyIdentifier"]["present"].clone(),
    );
    set(
        "pki_ext_akid",
        ext["authorityKeyIdentifier"]["present"].clone(),
    );
    set(
        "pki_ext_ocsp_nocheck",
        ext["ocspNoCheck"]["present"].clone(),
    );

    let years = text_of(draft, "pki_validity_years");
    let before = years_of(&text_of(draft, "pki_profile")).unwrap_or(-1);
    if years.is_empty() || years.parse() == Ok(f64::from(before)) {
        let years = years_of(id).unwrap_or(1).to_string();
        set("pki_validity_years", json!(years));
    }
    let mut cn = text_of(draft, "pki_dn_cn");
    if cn.is_empty() || extensions::is_default_subject_cn(&cn) {
        cn = extensions::default_subject_cn(id).to_string();
        set("pki_dn_cn", json!(cn));
    }
    for (attr, value) in extensions::DEFAULT_DN {
        let name = format!("pki_dn_{}", attr.to_lowercase());
        if text_of(draft, &name).is_empty() {
            set(&name, json!(value));
        }
    }
    let san = text_of(draft, "pki_san");
    if extensions::is_default_subject_alt_name(&san)
        || (!cn.is_empty() && san == format!("dns:{cn}"))
    {
        let mut wanted = extensions::default_subject_alt_name(id);
        if !wanted.is_empty() && !cn.is_empty() {
            wanted = format!("dns:{cn}");
        }
        set("pki_ext_san", Json::Bool(!wanted.is_empty()));
        set("pki_san", json!(wanted));
    }
    out
}

/// `describeObject(one)`.
fn describe_object(one: &Json) -> Json {
    let or = |name: &str, otherwise: Json| match &one[name] {
        Json::Null => otherwise,
        Json::String(text) if text.is_empty() => otherwise,
        value => value.clone(),
    };
    let held = |name: &str| !word(one.get(name)).is_empty();
    let mut out = Map::new();
    for name in [
        "id",
        "profile",
        "profileLabel",
        "subject",
        "issuerSubject",
        "issuerId",
        "serialHex",
        "keyAlg",
        "keyAlgLabel",
        "signatureAlg",
        "signatureAlgLabel",
        "pqMode",
        "notBefore",
        "notAfter",
        "thumbprint",
        "createdAt",
        "certificatePem",
    ] {
        if let Some(value) = one.get(name) {
            out.insert(name.to_string(), value.clone());
        }
    }
    let ends = ms_of(one["notAfter"].as_str().unwrap_or_default());
    let now = chrono::Utc::now().timestamp_millis();
    out.insert("ca".into(), Json::Bool(held("ca")));
    out.insert("selfSigned".into(), Json::Bool(held("selfSigned")));
    out.insert("altKeyAlg".into(), or("altKeyAlg", Json::Null));
    out.insert("altSigned".into(), Json::Bool(held("altSigned")));
    out.insert("expired".into(), Json::Bool(ends.is_some_and(|e| e < now)));
    out.insert("hasPrivateKey".into(), Json::Bool(held("privateKeyPem")));
    out.insert("hasCsr".into(), Json::Bool(held("csrPem")));
    out.insert("csrPem".into(), or("csrPem", json!("")));
    Json::Object(out)
}

/// An authority a certificate can be signed by: a tier of the realm's
/// chain, or a CA of the store whose key is here.
struct Issuer {
    id: String,
    issuing: bool,
    key_alg: String,
    shown: Json,
}

impl Workbench<'_> {
    /// `pki.issuers(realmId)`.
    fn issuers(&self, mode: &str) -> Vec<Issuer> {
        let one = |id: String, label: String, issuing: bool, of: &Json| {
            let key_alg = word(of.get("keyAlg"));
            let known = known_key(&key_alg);
            let signs = signature_algorithms(known.as_deref(), mode);
            let alt = word(of.get("altPrivateKeyPem"));
            Issuer {
                shown: json!({
                    "id": id,
                    "label": label,
                    "subject": of["subject"],
                    "keyAlg": of["keyAlg"],
                    "notAfter": of["notAfter"],
                    "signsUnderApproach": !signs.is_empty(),
                    "hasAlternativeKey": !alt.is_empty(),
                }),
                id,
                issuing,
                key_alg,
            }
        };
        let mut out = Vec::new();
        for tier in self.authority.raw_chain_for(&self.realm).iter().flatten() {
            let name = word(tier.get("tier"));
            let label = format!(
                "{} — {}",
                word(tier.get("label")),
                word(tier.get("subject"))
            );
            let issuing = name == "issuing";
            out.push(one(format!("tier:{name}"), label, issuing, tier));
        }
        for held in self.authority.objects(&self.realm) {
            if word(held.get("ca")).is_empty()
                || word(held.get("privateKeyPem")).is_empty()
            {
                continue;
            }
            let mut kind = word(held.get("profileLabel"));
            if kind.is_empty() {
                kind = "CA".into();
            }
            let label = format!("{kind} — {}", word(held.get("subject")));
            out.push(one(word(held.get("id")), label, false, &held));
        }
        out
    }

    /// `signerDescriptorFor()`: the algorithm of the key that will sign —
    /// the subject's own where the profile is self-signed or no issuer is
    /// chosen, the issuer's otherwise.
    fn signer_of(&self, draft: &Draft, issuers: &[Issuer]) -> Option<String> {
        let own = || known_key(&text_of(draft, "pki_key_alg"));
        let profile = extensions::profile(&text_of(draft, "pki_profile"));
        if profile.is_some_and(|p| p.self_signed) {
            return own();
        }
        let wanted = text_of(draft, "pki_issuer");
        match issuers.iter().find(|one| one.id == wanted) {
            Some(issuer) => known_key(&issuer.key_alg),
            None => own(),
        }
    }

    /// `narrowToApproach()`: a key algorithm the approach does not offer
    /// becomes its first signing one that is not slow, and a signature the
    /// signer cannot make under it is cleared.
    fn narrowed(&self, mut draft: Draft) -> Draft {
        let mode = self.approach_of(&draft);
        let keys = key_algorithms(&mode);
        let named = text_of(&draft, "pki_key_alg");
        if !keys.iter().any(|one| one["id"] == named.as_str()) {
            let signs = |one: &&Json| one["signs"] == json!(true);
            let preferred = keys
                .iter()
                .filter(signs)
                .find(|one| one["slow"] != json!(true))
                .or_else(|| keys.iter().find(signs))
                .or_else(|| keys.first());
            if let Some(one) = preferred {
                draft.insert("pki_key_alg".into(), one["id"].clone());
            }
        }
        let signature = text_of(&draft, "pki_sig_alg");
        if !signature.is_empty() {
            let signer = self.signer_of(&draft, &self.issuers(&mode));
            let can = signature_algorithms(signer.as_deref(), &mode);
            if !can.iter().any(|one| one["id"] == signature.as_str()) {
                draft.insert("pki_sig_alg".into(), json!(""));
            }
        }
        draft
    }

    fn approach_of(&self, draft: &Draft) -> String {
        let mode = text_of(draft, "pki_pq_mode");
        if mode.is_empty() {
            "any".into()
        } else {
            mode
        }
    }

    /// `defaultDraft()`: the form as first drawn, with a serial ready to be
    /// signed. `Err` where no random serial could be drawn.
    fn default_draft(&self) -> Result<Draft, sts_pki::PkiError> {
        let mut draft = draft_from(&Map::new());
        let setting = |key: &str| {
            Json::from(self.settings.value_of(key).as_str().to_string())
        };
        let alternative = rows("alternativeKeyAlgorithms").first();
        let organisation = setting("pki.organisation");
        for (name, value) in [
            ("pki_key_alg", setting("pki.keyAlgorithm")),
            (
                "pki_alt_key_alg",
                alternative.map_or(json!(""), |one| one["id"].clone()),
            ),
            ("pki_serial", json!(issue::random_serial_hex(16)?)),
            ("pki_ks_include_chain", json!(true)),
            ("pki_save_keys", json!(true)),
        ] {
            draft.insert(name.into(), value);
        }
        let mut draft = apply_profile(&draft, "");
        draft.insert("pki_dn_o".into(), organisation);
        let issuers = self.issuers("any");
        let first = issuers
            .iter()
            .find(|one| one.issuing)
            .or_else(|| issuers.last())
            .map_or(String::new(), |one| one.id.clone());
        draft.insert("pki_issuer".into(), json!(first));
        Ok(draft)
    }

    /// `closedFieldProblem()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn closed_field_problem(
        &self,
        body: &Map<String, Json>,
    ) -> Option<ClosedField> {
        let draft = draft_from(body);
        let ids = |name: &str| -> Vec<String> {
            rows(name).iter().map(|one| word(one.get("id"))).collect()
        };
        let keys = ids("everyKeyAlgorithm");
        let formats = rows("keystoreFormats")
            .iter()
            .map(|v| word(Some(v)))
            .collect();
        for (name, values) in [
            ("pki_profile", ids("profiles")),
            ("pki_pq_mode", ids("pqModes")),
            ("pki_key_alg", keys.clone()),
            ("pki_alt_key_alg", keys),
            ("pki_ks_format", formats),
        ] {
            let value = text_of(&draft, name);
            if value.is_empty() || values.contains(&value) {
                continue;
            }
            let quoted: Vec<String> =
                values.iter().map(|v| format!("\"{v}\"")).collect();
            return Some(ClosedField {
                code: codes::STS_PKI_0203,
                sentence: format!(
                    "\"{name}\" is \"{value}\", which is not one of the {} \
                     values it accepts: {}.",
                    values.len(),
                    quoted.join(", ")
                ),
            });
        }
        None
    }

    /// `apply-profile`: the draft as the profile and the approach leave it,
    /// and the sentence that says so.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn profile_applied(&self, body: &Map<String, Json>) -> (Draft, String) {
        let draft = draft_from(body);
        let asked = word(body.get("pki_profile"));
        let draft = self.narrowed(apply_profile(&draft, &asked));
        let profile = text_of(&draft, "pki_profile");
        let label =
            extensions::profile(&profile).map_or(profile.as_str(), |p| p.label);
        let mode = approach(&text_of(&draft, "pki_pq_mode"));
        let why = format!(
            "The extension boxes, the default validity and the Common Name \
             now say what a {label} carries, and the two algorithm menus are \
             narrowed to the {} approach. Nothing has been issued. A Common \
             Name you typed yourself is never overwritten.",
            word(mode.get("label"))
        );
        (draft, why)
    }

    /// `view(realm, draft)`: everything the pane draws, over a draft or the
    /// form as first drawn.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(
        &self,
        draft: Option<Draft>,
    ) -> Result<Json, sts_pki::PkiError> {
        let draft = match draft {
            Some(draft) => draft,
            None => self.default_draft()?,
        };
        let draft = self.narrowed(draft);
        let mode = self.approach_of(&draft);
        let issuers = self.issuers(&mode);
        let signer = self.signer_of(&draft, &issuers);
        let objects: Vec<Json> = self
            .authority
            .objects(&self.realm)
            .iter()
            .map(describe_object)
            .collect();
        let shown: Vec<Json> =
            issuers.into_iter().map(|one| one.shown).collect();
        let mut out = table().as_object().cloned().unwrap_or_default();
        out.remove("fieldSpecs");
        for (name, value) in [
            ("pqMode", json!(mode)),
            ("keyAlgorithms", json!(key_algorithms(&mode))),
            (
                "signatureAlgorithms",
                json!(signature_algorithms(signer.as_deref(), &mode)),
            ),
            (
                "signerLabel",
                json!(signer.as_deref().map(key_label).unwrap_or_default()),
            ),
            ("issuers", json!(shown)),
            ("objects", json!(objects)),
            ("draft", Json::Object(draft)),
        ] {
            out.insert(name.into(), value);
        }
        Ok(Json::Object(out))
    }
}

/// `draftFrom(body)`, for an act that changes nothing in the form.
#[tracing::instrument(level = "debug", skip_all)]
pub fn draft_of(body: &Map<String, Json>) -> Draft {
    draft_from(body)
}
