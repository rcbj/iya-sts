// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Whole grants held to Node's: the `flows` of `gnap-node.json`, written by
//! `tests/tools/gnap-flow-vectors.js`. Each step is taken over the rows the
//! steps before it left, with the random values Node drew, and what it
//! answers, writes and tells is compared.

#![allow(clippy::unwrap_used)] // a test file

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::codes;
use sts_crypto::algorithms::{Cause, SignaturePolicy, Surface};
use sts_crypto::httpsig::Request;
use sts_crypto::keys::KeyPolicy;
use sts_gnap::application::Application;
use sts_gnap::approval::{ApprovalPorts, ApprovalSettings, Screen};
use sts_gnap::delegation::{
    ActRow, ActorNames, Asked, Decision, DelegationPorts,
};
use sts_gnap::grants::{Answer, By, Ending, Finished, Grants};
use sts_gnap::interact::{Next, PortalAnswer, PortalAnswered, Posted, Start};
use sts_gnap::js;
use sts_gnap::keys::{CertificateRules, Held, PresentedKey};
use sts_gnap::limits_form::PostedForm;
use sts_gnap::ownership::{DirectoryFacts, Fetched, OwnershipPorts};
use sts_gnap::proof::{Claimed, MtlsTrust, NotVouched, ProofHistory, TlsPeer};
use sts_gnap::push::{PushRefusal, PushSettings};
use sts_gnap::refusal::Refusal;
use sts_gnap::resource_servers::Demand;
use sts_gnap::rights::{
    Interaction, LeftOut, Nonconformance, Question, Ruling, Verdict,
};
use sts_gnap::service::{
    Event, Finish, Incoming, IssuanceRefused, Issued, Outcome, RightsPolicy,
    Seen, Service, Settings, Signal, TokenMint,
};
use sts_gnap::spend::{self, Added, Ask, Ledger, Totals, Unread};
use sts_gnap::store::{Claim, Claiming, StorePorts, Table};
use sts_gnap::subject::{Person, Release, SamlRead, SubjectPorts};
use sts_gnap::tokens::{
    MintContext, MintError, Minted, Verified, VerifyContext,
};
use tokio::sync::Barrier;

const BASE: &str = "https://as.example";
const TABLES: [(Table, &str); 12] = [
    (Table::Grants, "grants"),
    (Table::Continuations, "continuations"),
    (Table::Interactions, "interactions"),
    (Table::UserCodes, "userCodes"),
    (Table::Tokens, "tokens"),
    (Table::TokenValues, "tokenValues"),
    (Table::ManageValues, "manageValues"),
    (Table::ManageHandles, "manageHandles"),
    (Table::Instances, "instances"),
    (Table::UserRefs, "userRefs"),
    (Table::Resources, "resources"),
    (Table::BiscuitRevocations, "biscuitRevocations"),
];

static VECTORS: LazyLock<Option<Json>> = LazyLock::new(read_vectors);

fn vectors() -> Option<&'static Json> {
    VECTORS.as_ref()
}

fn read_vectors() -> Option<Json> {
    let Some(dir) = std::env::var_os("STS_CRYPTO_VECTORS") else {
        eprintln!("STS_CRYPTO_VECTORS is not set; no GNAP vectors");
        return None;
    };
    let file = std::path::Path::new(&dir).join("gnap-node.json");
    let text = std::fs::read_to_string(&file).ok().or_else(|| {
        eprintln!("{} is missing; no GNAP vectors", file.display());
        None
    })?;
    let mut all: Json = serde_json::from_str(&text).unwrap();
    Some(all["flows"].take())
}

fn rows(v: &Json) -> &[Json] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or("")
}

fn strings(v: &Json) -> Vec<String> {
    match v {
        Json::Null => Vec::new(),
        Json::Array(all) => all.iter().map(js::string).collect(),
        one => vec![js::string(one)],
    }
}

fn some(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

/// What a world holds.
#[derive(Default)]
struct Held_ {
    now: i64,
    settings: Map<String, Json>,
    modes: Json,
    apps: Vec<Json>,
    people: Json,
    sessions: Json,
    tables: BTreeMap<String, Vec<(String, Json)>>,
    claims: HashSet<String>,
    proofs: HashSet<String>,
    revoked: HashSet<String>,
    consents: Vec<(String, String, String)>,
    draws: Vec<(String, String)>,
    events: Vec<Json>,
    minted: u64,
    retired: String,
    undelegated: String,
    broken_format: String,
    claims_down: bool,
    /// Every proof is taken as new, so that what decides among copies of one
    /// request is the single-use value it carries.
    any_proof: bool,
    digests: BTreeMap<String, Vec<u8>>,
}

struct World {
    held: Mutex<Held_>,
    types: Json,
    policy: Json,
}

fn table_name(table: Table) -> String {
    TABLES
        .iter()
        .find(|(one, _)| one.name() == table.name())
        .unwrap()
        .1
        .to_string()
}

impl World {
    fn new(v: &Json, opening: &Json) -> World {
        World {
            held: Mutex::new(Held_ {
                settings: opening["settings"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                modes: opening["modes"].clone(),
                apps: rows(&opening["apps"]).to_vec(),
                people: opening["people"].clone(),
                sessions: opening["sessions"].clone(),
                ..Held_::default()
            }),
            types: v["types"].clone(),
            policy: v["policy"].clone(),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held_> {
        self.held.lock().unwrap()
    }

    fn setting(&self, name: &str) -> Json {
        self.held().settings.get(name).cloned().unwrap_or_default()
    }

    fn on(&self, name: &str) -> bool {
        self.setting(name) == json!(true)
    }

    fn number(&self, name: &str) -> i64 {
        self.setting(name).as_i64().unwrap_or(0)
    }

    fn listed(&self, name: &str) -> Vec<String> {
        s(&self.setting(name))
            .split(',')
            .map(|one| one.trim().to_string())
            .filter(|one| !one.is_empty())
            .collect()
    }

    fn mode(&self, name: &str) -> bool {
        self.held().modes[name] == json!(true)
    }

    fn draw(&self, kind: &str) -> String {
        let mut held = self.held();
        let at = held.draws.iter().position(|(of, _)| of == kind);
        match at {
            Some(at) => held.draws.remove(at).1,
            None => format!("undrawn-{kind}"),
        }
    }

    fn event(&self, kind: &str, row: Json) {
        self.held().events.push(json!([kind, row]));
    }

    fn person_row(&self, name: &str) -> Json {
        self.held().people.get(name).cloned().unwrap_or_default()
    }

    fn dump(&self, name: &str) -> Json {
        let held = self.held();
        let empty = Vec::new();
        let rows = held.tables.get(name).unwrap_or(&empty);
        Json::Object(rows.iter().cloned().collect())
    }
}

fn application(row: &Json) -> Application {
    let fields: Map<String, Json> =
        row["fields"].as_object().cloned().unwrap_or_default();
    Application {
        identifier: s(&row["identifier"]).to_string(),
        name: s(&row["name"]).to_string(),
        kinds: strings(&row["kinds"]),
        allowed_protocols: strings(&row["allowedProtocols"]),
        registered_by: s(&row["registeredBy"]).to_string(),
        finish_uris: strings(&row["fields"]["gnapFinishUri"]),
        fields,
    }
}

impl StorePorts for World {
    fn row(&self, table: Table, key: &str) -> Option<Json> {
        self.held()
            .tables
            .get(&table_name(table))?
            .iter()
            .find(|(one, _)| one == key)
            .map(|(_, row)| row.clone())
    }
    fn rows(&self, table: Table) -> Vec<(String, Json)> {
        self.held()
            .tables
            .get(&table_name(table))
            .cloned()
            .unwrap_or_default()
    }
    fn put(&self, table: Table, key: &str, row: Json) {
        let mut held = self.held();
        let rows = held.tables.entry(table_name(table)).or_default();
        match rows.iter_mut().find(|(one, _)| one == key) {
            Some((_, old)) => *old = row,
            None => rows.push((key.to_string(), row)),
        }
    }
    fn remove(&self, table: Table, key: &str) {
        if let Some(rows) = self.held().tables.get_mut(&table_name(table)) {
            rows.retain(|(one, _)| one != key);
        }
    }
    fn put_apart(&self, table: Table, key: &str, row: Json) {
        self.put(table, key, row);
    }
    fn touch(&self, table: Table, key: &str, row: Json) {
        self.put(table, key, row);
    }
    fn grants_approved(&self, _key: &str) -> Vec<String> {
        Vec::new()
    }
    async fn claim(
        &self,
        scope: &'static str,
        value: &str,
        _: i64,
    ) -> Claiming {
        // Every other contender reads before the first one has written.
        tokio::task::yield_now().await;
        let key = format!("{scope} {value}");
        if self.held().claims_down {
            return Claiming::Unavailable("down".to_string());
        }
        if self.held().claims.insert(key.clone()) {
            Claiming::Won(Claim(key))
        } else {
            Claiming::Used
        }
    }
    async fn release(&self, claim: &Claim) {
        self.held().claims.remove(&claim.0);
    }
    fn release_on_rollback(&self, _claim: &Claim) {}
    async fn answered(&self, grant: &str, _asked: &str) -> Option<Json> {
        self.row(Table::Grants, grant)
    }
    fn now(&self) -> i64 {
        self.held().now
    }
    fn random_id(&self, bytes: usize) -> String {
        self.draw(&bytes.to_string())
    }
    fn random_code(&self, _alphabet: &str, _length: usize) -> String {
        self.draw("code")
    }
    fn stamped(&self, id: String) -> String {
        id
    }
    fn instance_id_of(&self, identifier: &str, key: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let digest = sts_crypto::jws_alg::Hash::Sha256
            .digest(format!("{identifier} {key}").as_bytes());
        format!("instance-{}", &URL_SAFE_NO_PAD.encode(digest)[..20])
    }
    fn instance_lifetime_s(&self) -> i64 {
        self.number("gnap.grantLifetimeS")
    }
    fn max_revocations(&self) -> usize {
        1000
    }
}

impl SubjectPorts for World {
    fn subject_for_name(&self, name: &str) -> Option<String> {
        some(s(&self.person_row(name)["sub"]))
    }
    fn name_for_subject(&self, subject: &str) -> Option<String> {
        self.held()
            .people
            .as_object()?
            .iter()
            .find(|(_, row)| row["sub"] == subject)
            .map(|(name, _)| name.clone())
    }
    fn person(&self, username: &str) -> Person {
        let row = self.person_row(username);
        Person {
            sub: some(s(&row["sub"])),
            email: some(s(&row["email"])),
            telephone: some(s(&row["phone"])),
        }
    }
    fn sector_of(&self, client: &str) -> String {
        format!("client:{client}")
    }
    fn opaque_for(&self, sector: &str, subject: &str) -> String {
        let client = sector.trim_start_matches("client:");
        format!("opaque-{client}-{subject}")
    }
    fn client_subject(
        &self,
        client: &str,
        subject: &str,
        _session: Option<&str>,
    ) -> Option<String> {
        Some(match client {
            "trusted" => format!("pair-{subject}"),
            _ => subject.to_string(),
        })
    }
    fn verify_own_id_token(&self, token: &str) -> Option<Map<String, Json>> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let claims = URL_SAFE_NO_PAD.decode(token.strip_prefix("own.")?);
        serde_json::from_slice(&claims.ok()?).ok()
    }
    fn verify_own_assertion(&self, _xml: &str) -> Option<SamlRead> {
        None
    }
    fn assertion_grace_s(&self) -> i64 {
        0
    }
    async fn id_token(&self, release: &Release) -> Result<String, String> {
        Ok(format!(
            "id-token-of-{}-for-{}",
            release.username, release.client
        ))
    }
    async fn saml_assertion(
        &self,
        release: &Release,
        minutes: i64,
    ) -> Result<String, String> {
        let (name, client) = (&release.username, &release.client);
        Ok(format!("<saml {name} {client} {minutes}/>"))
    }
}

impl OwnershipPorts for World {
    fn resources(&self) -> Vec<Json> {
        self.rows(Table::Resources)
            .into_iter()
            .map(|(_, row)| row)
            .collect()
    }
    fn lookup_uri(&self, resource_server: &str) -> Option<String> {
        self.application(resource_server)?
            .value("gnapOwnerLookupUri")
    }
    fn directory_facts(&self, name: &str) -> Option<DirectoryFacts> {
        let row = self.person_row(name);
        row.is_object().then(|| DirectoryFacts {
            dn: s(&row["dn"]).to_string(),
            person: true,
            groups: Vec::new(),
        })
    }
    fn held_owner(&self, _: &str, _: &str) -> Option<String> {
        None
    }
    fn hold_owner(&self, _: &str, _: &str, _: &str) {}
    async fn fetch(&self, _url: &str, _max: usize) -> Fetched {
        Fetched {
            why: Some("nothing is fetched here".to_string()),
            ..Fetched::default()
        }
    }
}

impl DelegationPorts for World {
    fn decide(&self, asked: &Asked) -> Decision {
        let no = self.held().undelegated == asked.actor;
        let text = |said: &str| if no { said } else { "" }.to_string();
        Decision {
            allowed: !no,
            enforced: true,
            refusal: text("authority"),
            why: text("nobody authorized it"),
            authorized_by: "the policy made here".to_string(),
        }
    }
    fn may_act_names(&self, _: &Json, _: &ActorNames) -> bool {
        false
    }
    fn record(&self, row: &ActRow) {
        let produced: Vec<&String> =
            row.produced.iter().map(|(jti, _)| jti).collect();
        self.event(
            "act",
            json!({
                "type": row.kind.row_type(),
                "outcome": if row.issued { "issued" } else { "refused" },
                "subject": row.subject, "actor": row.actor,
                "target": row.target, "reason": row.reason,
                "produced": produced, "note": row.note,
            }),
        );
    }
    fn max_depth(&self) -> i64 {
        self.number("gnap.maxDerivationDepth")
    }
}

fn level(acr: &str) -> Option<usize> {
    ["", "silver", "gold", "phr", "phrh"]
        .iter()
        .position(|one| *one == acr)
}

impl ApprovalPorts for World {
    fn approval_settings(&self) -> ApprovalSettings {
        ApprovalSettings {
            offered: self.on("gnap.ownerApproval"),
            lifetime_s: self.number("gnap.ownerApprovalLifetimeS"),
            max_pending: self.number("gnap.ownerApprovalMaxPending"),
            continue_wait_s: self.number("gnap.continueWaitS"),
            max_polls: self.number("gnap.maxPolls"),
        }
    }
    fn level_met(&self, acr: &str, session: &Json) -> bool {
        level(s(&session["acr"])) >= level(acr)
    }
    fn screen_for(&self, acr: &str) -> Screen {
        Screen {
            force_mfa: acr == "silver",
            force_key: acr == "gold",
        }
    }
    fn person_known(&self, username: &str) -> bool {
        self.subject_for_name(username).is_some()
    }
    async fn owner_is_here(&self, _username: &str) -> bool {
        true
    }
    fn notify_owner(
        &self,
        username: &str,
        _grant: &str,
        client: &str,
        rights: &str,
        minutes: i64,
    ) -> Result<(), String> {
        let mail = json!([username, client, rights, minutes.to_string()]);
        self.event("mail", mail);
        Ok(())
    }
}

impl RightsPolicy for World {
    fn type_of(&self, name: &str) -> Option<Json> {
        self.types.get(name).cloned()
    }
    fn conformance(
        &self,
        right: &Json,
        _definition: &Json,
        at: &str,
    ) -> Option<(Nonconformance, String)> {
        rows(&right["actions"])
            .contains(&json!("strange"))
            .then(|| {
                let why =
                    format!("{at} names an action the type does not define");
                (Nonconformance::Definition, why)
            })
    }
    fn derivable_from(&self, name: &str, types: &[String]) -> Option<String> {
        strings(&self.types[name]["derivableFrom"])
            .into_iter()
            .find(|one| types.contains(one))
    }
    fn introspection_view(
        &self,
        access: &Json,
        resource_server: &str,
        username: &str,
    ) -> Json {
        let claims = if username.is_empty() {
            json!({})
        } else {
            json!({ "seen_by": resource_server })
        };
        json!({ "rights": access, "claims": claims })
    }
    fn is_protected(&self, _name: &str) -> bool {
        false
    }
    fn declares(&self, _application: &str, _scope: &str) -> bool {
        false
    }
    fn ssf_scopes(&self) -> (String, String) {
        ("ssf.read".to_string(), "ssf.manage".to_string())
    }
    fn judge(&self, question: &Question) -> Vec<Verdict> {
        question
            .rights
            .iter()
            .map(|one| {
                let of = &self.policy[s(&one["right"]["id"])];
                let mut ruling = match s(&of["verdict"]) {
                    "narrow" => Ruling::Narrow,
                    "refuse" => Ruling::Refuse,
                    _ => Ruling::Grant,
                };
                let stage = s(&of["stage"]);
                if !stage.is_empty() && stage != question.stage.as_str() {
                    ruling = Ruling::Grant;
                }
                let owner = &one["owner"];
                if owner["known"] == true
                    && owner["matches"] == false
                    && js::truthy(&one["approver"])
                {
                    ruling = Ruling::Refuse;
                }
                Verdict {
                    code: (ruling == Ruling::Refuse)
                        .then_some(codes::STS_GNAP_0861),
                    ruling,
                    drop: of.get("drop").cloned().unwrap_or(json!({})),
                    interaction: match s(&of["interaction"]) {
                        "none" => Interaction::None,
                        "always" => Interaction::Always,
                        _ => Interaction::Skippable,
                    },
                    acr: strings(&of["acr"]),
                    max_lifetime_s: of["maxLifetimeS"].as_f64(),
                }
            })
            .collect()
    }
    fn left_out(&self, what: &LeftOut) {
        let detail = match &what.why {
            Some(why) => json!({ "right": what.right, "why": why }),
            None => json!({ "right": what.right, "approval": what.approval,
                            "acr": what.acr }),
        };
        self.event(
            "audit",
            json!({ "action": "", "outcome": "failed",
                    "code": what.code.as_str(), "channel": "http",
                    "actor": "", "target": what.client,
                    "summary": what.summary, "detail": detail }),
        );
    }
}

impl ProofHistory for World {
    async fn claim(&self, digest: &str, _lifetime_s: i64) -> Claimed {
        if self.held().claims_down {
            return Claimed::Unavailable;
        }
        if self.held().any_proof
            || self.held().proofs.insert(digest.to_string())
        {
            Claimed::New
        } else {
            Claimed::Used
        }
    }
}

struct Lenient;

impl SignaturePolicy for Lenient {
    fn accept_cause(&self, _on: Surface, _alg: &str) -> Option<Cause> {
        None
    }
    fn key_policy(&self) -> Option<KeyPolicy> {
        Some(KeyPolicy {
            weak_rsa_allowed: true,
            short_hmac_allowed: true,
        })
    }
}

impl CertificateRules for Lenient {
    fn registration_problem(&self, _der: &[u8]) -> Option<Held> {
        None
    }
    fn pinned_problem(&self, _der: &[u8]) -> Option<Held> {
        None
    }
    fn subject_matches(
        &self,
        _member: &str,
        _value: &str,
        _der: &[u8],
    ) -> Result<(), Vec<String>> {
        Ok(())
    }
}

impl Service for World {
    fn settings(&self) -> Settings {
        let list = |name: &str| self.listed(name);
        Settings {
            grant_lifetime_s: self.number("gnap.grantLifetimeS"),
            interaction_lifetime_s: self.number("gnap.interactionLifetimeS"),
            access_token_lifetime_s: self.number("gnap.accessTokenLifetimeS"),
            signature_max_age_s: self.number("gnap.signatureMaxAgeS"),
            continue_wait_s: self.number("gnap.continueWaitS"),
            max_polls: self.number("gnap.maxPolls"),
            user_code_length: self.number("gnap.userCodeLength"),
            interaction_start_modes: list("gnap.interactionStartModes"),
            finish_methods: list("gnap.finishMethods"),
            key_proofs: list("gnap.keyProofs"),
            sub_id_formats: list("gnap.subIdFormats"),
            assertion_formats: list("gnap.assertionFormats"),
            token_formats: list("gnap.tokenFormats"),
            access_token_format: s(&self.setting("gnap.accessTokenFormat"))
                .to_string(),
            key_rotation: self.on("gnap.keyRotation"),
            unregistered_instances: self.on("gnap.unregisteredInstances"),
            durable_tokens: self.on("gnap.durableTokens"),
            token_management: self.on("gnap.tokenManagement"),
            token_derivation: self.on("gnap.tokenDerivation"),
            continue_after_approval: self.on("gnap.continueAfterApproval"),
            revoke_on_modify: self.on("gnap.revokeOnModify"),
            remember_approvals: self.on("gnap.rememberApprovals"),
            consent_required: self.on("gnap.consentRequired"),
            instance_ids: self.on("gnap.instanceIds"),
            introspection: self.on("gnap.introspection"),
            resource_registration: self.on("gnap.resourceRegistration"),
            mtls_trust: MtlsTrust::SelfSigned,
            push: PushSettings {
                enabled: self.on("gnap.pushFinish"),
                allow_http: self.on("gnap.pushAllowHttp"),
                allowed_hosts: list("gnap.pushAllowedHosts"),
                plain_http_mode: true,
                timeout_ms: 0,
            },
            accepts_unregistered_addresses: self.mode("addresses"),
            issues_to_unregistered: self.mode("issues"),
            auto_creates: self.mode("autoCreates"),
        }
    }
    fn applications(&self) -> Vec<Application> {
        self.held().apps.iter().map(application).collect()
    }
    fn application(&self, identifier: &str) -> Option<Application> {
        self.held()
            .apps
            .iter()
            .find(|row| row["identifier"] == identifier)
            .map(application)
    }
    fn register_readable(&self) -> bool {
        true
    }
    fn seen(&self, seen: &Seen) {
        let fields: Map<String, Json> = seen
            .fields
            .iter()
            .map(|(name, value)| (name.to_string(), json!(value)))
            .collect();
        let kind = seen.kind.unwrap_or("");
        let mut held = self.held();
        let known = held
            .apps
            .iter()
            .position(|row| row["identifier"] == seen.identifier);
        let at = known.unwrap_or_else(|| {
            held.apps.push(json!({
                "identifier": seen.identifier, "name": seen.identifier,
                "kinds": some(kind).into_iter().collect::<Vec<_>>(),
                "allowedProtocols": [], "registeredBy": "", "fields": {},
            }));
            held.apps.len() - 1
        });
        for (name, value) in &fields {
            held.apps[at]["fields"][name] = value.clone();
        }
        drop(held);
        self.event(
            "seen",
            json!({ "identifier": seen.identifier, "kind": kind,
                    "fields": fields, "counts": seen.counts,
                    "user": seen.user.unwrap_or(""),
                    "session": seen.session.unwrap_or("") }),
        );
    }
    fn token_lifetime_s(&self, _application: &str) -> i64 {
        self.number("gnap.accessTokenLifetimeS")
    }
    fn symmetric_key(&self, _app: &Application) -> Option<Vec<u8>> {
        None
    }
    fn certificate_subjects(&self, _: &Application) -> Vec<(String, String)> {
        Vec::new()
    }
    fn unregistered_targets(&self, locations: &[String]) -> Vec<String> {
        locations
            .iter()
            .filter(|one| !one.starts_with("https://known.example"))
            .cloned()
            .collect()
    }
    fn type_presentation(&self, name: &str, _preferred: &[String]) -> Json {
        let said = if name == "photo" {
            "Your photographs"
        } else {
            ""
        };
        json!({ "description": said, "descriptions": [] })
    }
    fn capabilities_of(
        &self,
        server: &str,
        mut defaults: Map<String, Json>,
    ) -> Map<String, Json> {
        if server == "small" {
            defaults.shift_remove("interaction_finish_methods_supported");
            for (name, value) in [
                ("key_proofs_supported", json!(["httpsig"])),
                ("key_rotation_supported", json!(false)),
                ("interaction_start_modes_supported", json!(["user_code"])),
                ("token_formats_supported", json!(["zcap"])),
                ("sub_id_formats_supported", json!(["email"])),
            ] {
                defaults.insert(name.to_string(), value);
            }
        }
        defaults
    }
    fn signature_policy(&self) -> &dyn SignaturePolicy {
        &Lenient
    }
    fn certificate_rules(&self) -> &dyn CertificateRules {
        &Lenient
    }
    fn spki_thumbprint(&self, certificate: &[u8]) -> Option<String> {
        Some(format!("spki-{}", STANDARD.encode(certificate).len()))
    }
    fn device_thumbprints(&self, _key: &PresentedKey) -> Vec<String> {
        Vec::new()
    }
    fn digest(&self, name: &str, _data: &[u8]) -> Option<Vec<u8>> {
        self.held().digests.get(name).cloned()
    }
    fn may_issue(
        &self,
        _what: Issued,
        application: &str,
        _username: Option<&str>,
        _session: Option<&Json>,
    ) -> Result<(), IssuanceRefused> {
        if self.held().retired == application {
            return Err(IssuanceRefused {
                code: codes::STS_CORE_0121,
                why: "it is retired".to_string(),
            });
        }
        Ok(())
    }
    fn session_facts(
        &self,
        _username: &str,
        _session: Option<&Json>,
    ) -> (Option<Json>, Option<Json>) {
        (None, None)
    }
    fn session(&self, id: &str) -> Option<Json> {
        self.held().sessions.get(id).cloned()
    }
    fn consents(&self, username: &str, client: &str) -> Vec<String> {
        self.held()
            .consents
            .iter()
            .filter(|one| one.0 == username && one.1 == client)
            .map(|one| one.2.clone())
            .collect()
    }
    fn consent(&self, username: &str, client: &str, scopes: &[String]) {
        for scope in scopes {
            self.held().consents.push((
                username.to_string(),
                client.to_string(),
                scope.clone(),
            ));
        }
    }
    fn is_disabled(&self, username: &str) -> bool {
        self.person_row(username)["disabled"] == json!(true)
    }
    fn holder_key(&self, username: &str, _subject: &str) -> String {
        format!("holder:{username}")
    }
    fn note_activity(&self, username: &str) {
        self.event("active", json!(username));
    }
    fn revoke_jti(&self, jti: &str, why: &str, _exp: Option<i64>) {
        self.held().revoked.insert(jti.to_string());
        self.event("revoked", json!([jti, why]));
    }
    fn is_revoked(&self, jti: &str) -> bool {
        self.held().revoked.contains(jti)
    }
    async fn push_address(&self, uri: &str) -> Result<(), PushRefusal> {
        if uri.contains("private") {
            return Err(PushRefusal {
                code: codes::STS_GNAP_0606,
                status: None,
                why: "the push address is not public".to_string(),
            });
        }
        Ok(())
    }
    fn push_after_commit(&self, finish: Finish) {
        let told = json!([finish.grant, finish.uri, finish.message()]);
        self.event("push", told);
    }
    fn tell(&self, event: Event) {
        match event {
            Event::Count {
                application,
                what,
                detail,
            } => self.event("count", json!([application, what, detail])),
            Event::Audit(row) => {
                let (outcome, code) = match row.outcome {
                    Outcome::Success => ("success", ""),
                    Outcome::Refused(code) => ("refused", code.as_str()),
                    Outcome::Failed(code) => ("failed", code.as_str()),
                };
                self.event(
                    "audit",
                    json!({ "action": row.action, "outcome": outcome,
                            "code": code, "channel": row.channel,
                            "actor": row.actor, "target": row.target,
                            "summary": row.summary, "detail": row.detail }),
                );
            }
            Event::Signal(signal) => {
                let told = match signal {
                    Signal::Approver { client, username } => {
                        json!(["approver", client, username])
                    }
                    Signal::Modified { grant, rights } => {
                        json!(["modified", grant["id"], rights])
                    }
                    Signal::Revoked { grant, why, by } => {
                        json!(["revoked", grant["id"], why, by.unwrap_or("")])
                    }
                    Signal::TokenRevoked { record, grant } => {
                        let of = grant.map_or(json!(""), |g| g["id"].clone());
                        json!(["token", record["jti"], of])
                    }
                };
                self.event("signal", told);
            }
        }
    }
}

struct Mint<'w>(&'w World);

impl TokenMint for Mint<'_> {
    async fn mint(
        &self,
        format: &str,
        model: &Json,
        _with: &MintContext,
    ) -> Result<Minted, MintError> {
        if self.0.held().broken_format == format {
            return Err(MintError::Failed("no key".to_string()));
        }
        let known = sts_gnap::tokens::FORMATS;
        let format = known.into_iter().find(|one| *one == format).unwrap();
        let value = format!("tok.{}", self.0.draw("24"));
        let mut held = self.0.held();
        let numbered = format.starts_with("jwt") || format == "biscuit";
        let at = held.minted;
        held.minted += u64::from(numbered);
        Ok(Minted {
            value,
            format,
            jti: s(&model["jti"]).to_string(),
            status_idx: format.starts_with("jwt").then_some(at),
            encrypted_to: None,
            revocation_ids: (format == "biscuit")
                .then(|| format!("block-{at}"))
                .into_iter()
                .collect(),
        })
    }
    async fn check(
        &self,
        format: &str,
        _value: &str,
        with: &VerifyContext,
    ) -> Result<Verified, Refusal> {
        let held_to = &with.presentation;
        let code = match held_to.audience.as_deref() {
            Some("the wrong audience") => Some(codes::STS_GNAP_0305),
            _ if held_to.required_access == Some(json!("too much")) => {
                Some(codes::STS_GNAP_0308)
            }
            _ => None,
        };
        if let Some(code) = code {
            return Err(Refusal::new(code, "made to fail"));
        }
        Ok(Verified {
            model: json!({
                "format": format, "now": held_to.now,
                "audience": held_to.audience, "base": with.base,
                "key": held_to.key.as_ref().map(|key| key.to_json()),
                "access": held_to.required_access, "rs": with.rs_identity,
            }),
            attenuated: false,
        })
    }
    async fn ensure_key(&self, resource_server: &str) -> Result<(), String> {
        let app = self.0.application(resource_server).unwrap();
        if app.value("gnapMacaroonKey").as_deref() != Some("a key") {
            self.0.seen(&Seen {
                identifier: resource_server,
                kind: Some("gnap-resource-server"),
                fields: vec![("gnapMacaroonKey", "a key".to_string())],
                ..Seen::default()
            });
        }
        Ok(())
    }
}

fn answered(got: Result<Answer, Refusal>) -> Json {
    match got {
        Ok(answer) => json!({ "status": answer.status, "body": answer.body }),
        Err(e) => json!({
            "code": e.code.as_str(), "why": e.why, "error": e.gnap_error,
            "status": e.status,
            "more": e.keep_going.map(|more| more.0),
        }),
    }
}

fn shown(got: Result<Next, Refusal>, page: &str) -> Json {
    match got {
        Err(e) => json!({ "code": e.code.as_str() }),
        Ok(Next::Page) => json!({ "next": "page", "page": page }),
        Ok(Next::Ask) => json!({ "next": "ask" }),
        Ok(Next::Sent) => json!({ "next": "sent" }),
        Ok(Next::SignIn(demand)) => json!({
            "next": "sign-in", "key": demand.force_key, "mfa": false,
            "phishing": demand.phishing_class,
        }),
        Ok(Next::StepUp(assessed)) => json!({
            "next": "step-up", "key": assessed.force_key,
            "mfa": assessed.force_mfa, "phishing": assessed.phishing_class,
        }),
        Ok(Next::Over { finished, approved }) => match finished {
            Finished::Redirect(to) => json!({ "next": "over", "to": to }),
            Finished::Here => json!({ "next": "over", "approved": approved }),
        },
    }
}

struct Form<'f>(&'f Json);

impl PostedForm for Form<'_> {
    fn value(&self, name: &str) -> Option<String> {
        self.0.get(name)?.as_str().map(str::to_string)
    }
    fn values(&self, name: &str) -> Vec<String> {
        self.0.get(name).map(strings).unwrap_or_default()
    }
}

/// A request as Node was sent it.
struct Sent {
    target: String,
    headers: Vec<(String, String)>,
    raw: Vec<u8>,
    peer: Option<TlsPeer>,
    method: String,
}

impl Sent {
    fn read(v: &Json) -> Sent {
        Sent {
            method: s(&v["method"]).to_string(),
            target: format!("{BASE}{}", s(&v["url"])),
            headers: v["headers"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| (name.clone(), s(value).to_string()))
                .collect(),
            raw: STANDARD.decode(s(&v["body"])).unwrap(),
            peer: v.get("peer").map(|der| TlsPeer {
                certificate: STANDARD.decode(s(der)).unwrap(),
                revoked: None,
                verified: Err(NotVouched {
                    error: "SELF".to_string(),
                    why: "nobody signed it".to_string(),
                }),
                issued: None,
            }),
        }
    }

    fn incoming(&self) -> Incoming<'_> {
        Incoming {
            request: Request {
                method: &self.method,
                target_uri: &self.target,
                headers: &self.headers,
            },
            raw: &self.raw,
            peer: self.peer.as_ref(),
            base: BASE,
            gnap_base: BASE,
            issuer: BASE,
        }
    }
}

fn change(world: &World, how: &Json) {
    let mut held = world.held();
    if let Some(name) = how["disabled"].as_str() {
        held.people[name]["disabled"] = json!(true);
    }
    if let Some(name) = how["gone"].as_str() {
        held.apps.retain(|row| row["identifier"] != name);
    }
    if let Some(name) = how["retired"].as_str() {
        held.retired = name.to_string();
    }
    if let Some(name) = how["undelegated"].as_str() {
        held.undelegated = name.to_string();
    }
    if let Some(name) = how["brokenFormat"].as_str() {
        held.broken_format = name.to_string();
    }
    if let Some(down) = how["claimsDown"].as_bool() {
        held.claims_down = down;
    }
    if let Some(name) = how["rekeyed"].as_str() {
        let key = json!({ "proof": "httpsig", "jwk": how["to"] });
        for row in &mut held.apps {
            if row["identifier"] == name {
                let fields = row["fields"].as_object_mut().unwrap();
                fields.insert("gnapKey".into(), json!(js::stringify(&key)));
                fields.shift_remove("gnapKeyIdentity");
            }
        }
    }
}

fn ending(how: &Json) -> Ending {
    Ending {
        by: match s(&how["by"]) {
            "administrator" => By::Administrator,
            "person" => By::Person,
            _ => By::System,
        },
        actor: some(s(&how["actor"])),
        via: s(&how["via"]).to_string(),
        why: some(s(&how["why"])),
        entity: None,
        action: None,
    }
}

async fn take(world: &World, step: &Json) -> Json {
    let mint = Mint(world);
    let grants = Grants::new(world, &mint);
    let text = |name: &str| s(&step[name]);
    let session = Some(&step["session"]).filter(|one| one.is_object());
    let page = text("page");
    match text("op") {
        "create" => {
            let sent = Sent::read(&step["request"]);
            answered(grants.create(&sent.incoming(), text("server")).await)
        }
        "continue" => {
            let sent = Sent::read(&step["request"]);
            let sent = sent.incoming();
            answered(grants.continue_grant(&sent, text("id")).await)
        }
        "manage" => {
            let sent = Sent::read(&step["request"]);
            answered(grants.manage(&sent.incoming(), text("handle")).await)
        }
        "introspect" => {
            let sent = Sent::read(&step["request"]);
            answered(grants.introspect(&sent.incoming()).await)
        }
        "register" => {
            let sent = Sent::read(&step["request"]);
            answered(grants.register_resources(&sent.incoming()).await)
        }
        "present" => {
            let sent = Sent::read(&step["request"]);
            let asked = &step["demand"];
            let demand = Demand {
                audience: asked["audience"].as_str().map(str::to_string),
                required_access: asked.get("requiredAccess").cloned(),
            };
            let got = grants.authenticate(&sent.incoming(), &demand).await;
            match got {
                Ok(one) => json!({
                    "model": one.verified.model, "method": one.method,
                    "jti": one.record["jti"],
                }),
                Err(e) => answered(Err(e)),
            }
        }
        "follow" => {
            let how = if text("mode") == "app" {
                Start::App
            } else {
                Start::Redirect
            };
            match grants.start_by(how, text("id")).await {
                Ok(page) => shown(Ok(Next::Page), &page),
                Err(e) => shown(Err(e), ""),
            }
        }
        "type" => match grants.start_by_code(text("code")).await {
            Ok(page) => shown(Ok(Next::Page), &page),
            Err(e) => shown(Err(e), ""),
        },
        "open" if text("how") == "gave-up" => {
            shown(grants.sign_in_given_up(page).await, page)
        }
        "open" => {
            let stepped = text("how") == "stepped";
            shown(grants.open(page, session, stepped).await, page)
        }
        "question" => match grants.question(page, session).await {
            Ok(None) => shown(Ok(Next::Page), page),
            Ok(Some(view)) => json!({ "next": "question", "view": view }),
            Err(e) => shown(Err(e), page),
        },
        "answer" => match Posted::read(&step["posted"]) {
            Err(e) => match grants.awaiting(page) {
                Err(first) => shown(Err(first), page),
                Ok(_) if session.is_none() => shown(Ok(Next::Page), page),
                Ok(_) => shown(Err(e), page),
            },
            Ok(posted) => {
                let redeem = async { Ok(()) };
                let got = grants.answer(page, session, &posted, redeem);
                shown(got.await, page)
            }
        },
        "pending" => {
            json!(grants.approval_rules().pending_for(text("person")))
        }
        "portal" => {
            let posted = &step["posted"];
            let ticked = strings(&posted["ticked"]);
            let form = Form(&posted["form"]);
            let answer = PortalAnswer {
                approve: posted["approve"] == true,
                ticked: &ticked,
                subject: posted["subject"] == true,
                shown: s(&posted["shown"]),
                form: posted["form"]
                    .is_object()
                    .then_some(&form as &dyn PostedForm),
            };
            let got = grants.answer_as_owner(
                text("person"),
                session.unwrap(),
                text("id"),
                &answer,
            );
            match got.await {
                Ok(PortalAnswered::Recorded { approved, client }) => {
                    json!({ "approved": approved, "client": client })
                }
                Ok(PortalAnswered::StepUp { ask, refusal }) => json!({
                    "code": refusal.code.as_str(), "why": refusal.why,
                    "ask": ask,
                }),
                Err(e) => json!({ "code": e.code.as_str(), "why": e.why,
                                  "ask": null }),
            }
        }
        "change" => {
            change(world, &step["how"]);
            Json::Null
        }
        "expire" => {
            let (ended, purged, late) = grants.expire();
            let more = if late > 0 {
                format!(", {late} token(s) of ended grants revoked")
            } else {
                String::new()
            };
            json!({ "summary": format!(
                "{ended} GNAP grant(s) finalized as expired, {purged} \
                 unused instance record(s) deleted{more}") })
        }
        "end" => match grants.store().grant(text("id")) {
            Some(mut grant) => {
                json!(grants.end(&mut grant, &ending(&step["how"])))
            }
            None => json!(false),
        },
        "end-for" => {
            let how = ending(&json!({
                "actor": "admin", "via": "test", "why": "made to end",
            }));
            let value = text("value");
            json!(match text("what") {
                "person" => grants.end_for_person(value, &how),
                "client" => grants.end_for_client(value, &how),
                _ => grants.end_for_client_key_change(value, &how),
            })
        }
        other => panic!("no step {other}"),
    }
}

/// The first place two documents differ.
fn differs(ours: &Json, node: &Json, at: &str) -> Option<String> {
    match (ours, node) {
        (Json::Object(a), Json::Object(b)) => {
            let names: HashSet<&String> = a.keys().chain(b.keys()).collect();
            let mut names: Vec<&String> = names.into_iter().collect();
            names.sort();
            names.into_iter().find_map(|name| {
                let next = format!("{at}.{name}");
                match (a.get(name), b.get(name)) {
                    (Some(x), Some(y)) => differs(x, y, &next),
                    // A row keeps a member that is not set as null here;
                    // Node leaves it out. An answer is held to the member.
                    (Some(Json::Null), None) if !at.starts_with("out") => None,
                    (x, y) => Some(format!("{next}: rust {x:?} node {y:?}")),
                }
            })
        }
        (Json::Array(a), Json::Array(b)) if a.len() == b.len() => a
            .iter()
            .zip(b)
            .enumerate()
            .find_map(|(i, (x, y))| differs(x, y, &format!("{at}[{i}]"))),
        _ if js::same(ours, node) => None,
        _ => {
            let cut =
                |v: &Json| v.to_string().chars().take(600).collect::<String>();
            Some(format!("{at}: rust {} node {}", cut(ours), cut(node)))
        }
    }
}

/// The clock and the draws of a step, with nothing told yet.
fn ready(world: &World, step: &Json) {
    let mut held = world.held();
    held.now = step["now"].as_i64().unwrap();
    held.events.clear();
    held.draws = rows(&step["draws"])
        .iter()
        .map(|d| (js::string(&d[0]), s(&d[1]).to_string()))
        .collect();
}

#[tokio::test]
async fn a_grant_goes_as_nodes_does() {
    let Some(v) = vectors() else { return };
    let (mut steps, mut wrong, mut lost) = (0, 0, 0);
    let mut ops: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    for flow in rows(&v["flows"]) {
        let world = World::new(v, &flow["world"]);
        for (at, step) in rows(&flow["steps"]).iter().enumerate() {
            ready(&world, step);
            let ours = take(&world, step).await;
            steps += 1;
            *ops.entry(s(&step["op"]).to_string()).or_default() += 1;
            let mut bad = differs(&ours, &step["out"], "out");
            for (_, name) in TABLES {
                if let Some(node) = step["rows"].get(name) {
                    let ours = world.dump(name);
                    bad = bad.or_else(|| differs(&ours, node, name));
                }
            }
            // A notice is queued; where among the records does not matter.
            let sorted = |events: &[Json]| {
                let mut events = events.to_vec();
                events.sort_by_key(|one| one[0] == "mail");
                Json::Array(events)
            };
            let events = sorted(&world.held().events);
            let node = sorted(rows(&step["events"]));
            bad = bad.or_else(|| differs(&events, &node, "events"));
            if let Some(bad) = bad {
                wrong += 1;
                lost += rows(&flow["steps"]).len() - at - 1;
                let shape: String = bad.chars().take(60).collect();
                if wrong <= 12 || seen.insert(shape) && seen.len() < 30 {
                    eprintln!(
                        "flow {} step {at} {}: {bad} [{} / {}]",
                        flow["n"], step["op"], ours["code"], ours["why"]
                    );
                }
                // The rows have parted: nothing after this says anything.
                break;
            }
        }
    }
    println!("flows: {steps} steps, {wrong} parted, {lost} not reached");
    println!("{ops:?}");
    assert!(steps > 5_000);
    assert_eq!(wrong, 0);
}

#[test]
fn an_interaction_is_hashed_as_nodes_is() {
    let Some(v) = vectors() else { return };
    let world = World::new(v, &json!({}));
    let mint = Mint(&world);
    let grants = Grants::new(&world, &mint);
    for row in rows(&v["hashes"]) {
        let method = s(&row["method"]);
        if let Some(digest) = row["digest"].as_str() {
            let digest = STANDARD.decode(digest).unwrap();
            world.held().digests.insert(method.to_string(), digest);
        }
        let parts = strings(&row["parts"]);
        let hash = grants
            .interaction_hash(
                &parts[0], &parts[1], &parts[2], &parts[3], method,
            )
            .unwrap();
        assert_eq!(hash, s(&row["hash"]), "{method}");
    }
    for method in ["constructor", "sha-1", "", "SHA-256", "sha3-128"] {
        assert!(grants.interaction_hash("", "", "", "", method).is_err());
    }
}

const AT_ONCE: usize = 32;

/// The world just before the first `count` steps that `wanted` picks.
async fn worlds_before(
    v: &Json,
    count: usize,
    wanted: impl Fn(&Json) -> bool,
) -> Vec<(World, Json)> {
    let mut out = Vec::new();
    for flow in rows(&v["flows"]) {
        let steps = rows(&flow["steps"]);
        let Some(at) = steps.iter().position(&wanted) else {
            continue;
        };
        let world = World::new(v, &flow["world"]);
        for step in &steps[..at] {
            ready(&world, step);
            take(&world, step).await;
        }
        ready(&world, &steps[at]);
        world.held().any_proof = true;
        out.push((world, steps[at].clone()));
        if out.len() == count {
            break;
        }
    }
    assert_eq!(out.len(), count, "too few flows have such a step");
    out
}

/// One step taken by many at the same moment, and what each was answered.
async fn all_at_once(world: World, step: Json) -> (Arc<World>, Vec<Json>) {
    let (world, step) = (Arc::new(world), Arc::new(step));
    let barrier = Arc::new(Barrier::new(AT_ONCE));
    let mut running = Vec::new();
    for _ in 0..AT_ONCE {
        let (world, step) = (world.clone(), step.clone());
        let barrier = barrier.clone();
        running.push(tokio::spawn(async move {
            barrier.wait().await;
            take(&world, &step).await
        }));
    }
    let mut out = Vec::new();
    for one in running {
        out.push(one.await.unwrap());
    }
    (world, out)
}

/// Whether an answer is anything but a refusal.
fn won(answer: &Json) -> bool {
    answer.get("code").is_none()
}

async fn one_wins(name: &str, losing: &[&str], op: &str, says: Json) {
    let Some(v) = vectors() else { return };
    let wanted = |step: &Json| {
        let of = &step["out"];
        step["op"] == op
            && says.as_object().unwrap().iter().all(|(member, value)| {
                of[member] == *value || step["request"][member] == *value
            })
    };
    for (world, step) in worlds_before(v, 12, wanted).await {
        let (_, answers) = all_at_once(world, step).await;
        let winners = answers.iter().filter(|a| won(a)).count();
        assert_eq!(winners, 1, "{name}");
        for lost in answers.iter().filter(|a| !won(a)) {
            assert!(losing.contains(&s(&lost["code"])), "{name}: {lost}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_continuation_token_continues_once() {
    let used = ["STS-GNAP-0710", "STS-GNAP-0130"];
    let says = json!({ "status": 200, "method": "POST" });
    one_wins("continuation", &used, "continue", says).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_interaction_link_starts_once() {
    let used = ["STS-GNAP-0712", "STS-GNAP-0400", "STS-GNAP-0401"];
    one_wins("link", &used, "follow", json!({ "next": "page" })).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_user_code_is_typed_once() {
    let used = ["STS-GNAP-0713", "STS-GNAP-0405"];
    one_wins("user code", &used, "type", json!({ "next": "page" })).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_management_token_manages_once() {
    let used = ["STS-GNAP-0714", "STS-GNAP-0150"];
    let says = json!({ "status": 200 });
    one_wins("rotation", &used, "manage", says).await;
    let says = json!({ "status": 204 });
    one_wins("revocation", &used, "manage", says).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_owner_answers_once() {
    let used = ["STS-GNAP-0717", "STS-GNAP-0912", "STS-PORTAL-0243"];
    one_wins("portal", &used, "portal", json!({ "approved": true })).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_approval_page_is_answered_once() {
    let Some(v) = vectors() else { return };
    let wanted = |step: &Json| {
        step["op"] == "answer"
            && rows(&step["events"])
                .iter()
                .any(|e| e[0] == "count" && e[1][1] == "grant.approved")
    };
    for (world, step) in worlds_before(v, 12, wanted).await {
        let (world, answers) = all_at_once(world, step).await;
        assert_eq!(answers.len(), AT_ONCE);
        let held = world.held();
        let told = |what: &str| {
            let of = |e: &&Json| e[0] == "count" && e[1][1] == what;
            held.events.iter().filter(of).count()
        };
        assert_eq!(told("grant.approved"), 1);
        assert_eq!(told("grant.denied"), 0);
        let references: HashSet<String> = answers
            .iter()
            .filter_map(|a| a["to"].as_str())
            .map(str::to_string)
            .collect();
        assert!(references.len() <= 1, "{references:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_proof_presents_a_token_once() {
    let Some(v) = vectors() else { return };
    let wanted = |step: &Json| {
        step["op"] == "present" && step["out"]["method"] == "httpsig"
    };
    for (world, step) in worlds_before(v, 12, wanted).await {
        world.held().any_proof = false;
        let (_, answers) = all_at_once(world, step).await;
        assert_eq!(answers.iter().filter(|a| won(a)).count(), 1);
        for lost in answers.iter().filter(|a| !won(a)) {
            assert_eq!(lost["code"], "STS-GNAP-0276");
        }
    }
}

#[tokio::test]
async fn two_authorization_fields_present_no_token() {
    let Some(v) = vectors() else { return };
    let wanted =
        |step: &Json| step["op"] == "present" && step["out"]["jti"].is_string();
    for (world, step) in worlds_before(v, 5, wanted).await {
        let mint = Mint(&world);
        let grants = Grants::new(&world, &mint);
        let mut sent = Sent::read(&step["request"]);
        let field = sent.headers.iter().find(|h| h.0 == "authorization");
        let field = field.unwrap().clone();
        sent.headers.push(field);
        let demand = Demand::default();
        let got = grants.authenticate(&sent.incoming(), &demand).await;
        assert_eq!(got.unwrap_err().code, codes::STS_GNAP_0540);
    }
}

/// The interaction reference on its own: the same grant continued with it
/// from two continuation tokens is not reachable, so its claim is made here.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_single_use_value_is_won_once() {
    use sts_gnap::store::{Once, Store};
    for once in [
        Once::Continuation,
        Once::InteractRef,
        Once::Interaction,
        Once::UserCode,
        Once::Management,
        Once::Decision,
        Once::OwnerDecision,
    ] {
        let world = Arc::new(World::new(&json!({}), &json!({})));
        let barrier = Arc::new(Barrier::new(AT_ONCE));
        let mut running = Vec::new();
        for _ in 0..AT_ONCE {
            let (world, barrier) = (world.clone(), barrier.clone());
            running.push(tokio::spawn(async move {
                barrier.wait().await;
                let store = Store::new(&*world);
                store.spend(once, "the value", 0).await.map(|_| ())
            }));
        }
        let mut wins = 0;
        for one in running {
            match one.await.unwrap() {
                Ok(()) => wins += 1,
                Err(spent) => assert_eq!(spent.code, once.used()),
            }
        }
        assert_eq!(wins, 1, "{once:?}");
    }
}

/// The running totals, each operation under one lock.
#[derive(Default)]
struct Book(Mutex<BTreeMap<String, Totals>>);

impl Ledger for Book {
    async fn add(&self, ask: &Ask) -> Result<Option<Totals>, Unread> {
        tokio::task::yield_now().await;
        let mut held = self.0.lock().unwrap();
        let next = spend::add(held.get(&ask.key), ask);
        if let Some(next) = next {
            held.insert(ask.key.clone(), next);
        }
        Ok(next)
    }
    async fn take_back(&self, added: &Added) -> bool {
        let mut held = self.0.lock().unwrap();
        let next = held
            .get(&added.key)
            .and_then(|one| spend::take_back(one, added));
        if let Some(next) = next {
            held.insert(added.key.clone(), next);
        }
        next.is_some()
    }
}

struct NoBook;

impl Ledger for NoBook {
    async fn add(&self, _ask: &Ask) -> Result<Option<Totals>, Unread> {
        Err(Unread)
    }
    async fn take_back(&self, _added: &Added) -> bool {
        false
    }
}

#[tokio::test]
async fn limits_are_spent_as_nodes_are() {
    let Some(v) = vectors() else { return };
    let (mut counted, mut refused) = (0, 0);
    for row in rows(&v["spends"]) {
        let (book, right) = (Book::default(), &row["right"]);
        let mut last: Option<Added> = None;
        for step in rows(&row["steps"]) {
            let now = step["now"].as_i64().unwrap();
            if step["back"] == true {
                let back = spend::refund(&book, last.as_ref().unwrap()).await;
                assert_eq!(json!(back), step["out"], "{step}");
                continue;
            }
            let got = spend::spend(
                &book,
                s(&row["grant"]),
                right,
                &step["operation"],
                step["until"].as_i64().unwrap(),
                now,
            )
            .await;
            let iso = sts_gnap::limits::date_text;
            let ours = match got {
                Ok(one) => {
                    counted += 1;
                    let period = one.period.map(|(start, end)| {
                        json!({ "start": start.map(iso), "end": iso(end) })
                    });
                    let ours = json!({
                        "spent": { "key": one.added.key,
                                   "period": one.added.period,
                                   "amount": one.added.amount.to_string(),
                                   "count": one.added.count },
                        "totals": { "amount": one.amount,
                                    "currency": one.currency,
                                    "count": one.count },
                        "remaining": { "amount": one.remaining_amount,
                                       "count": one.remaining_count },
                        "period": period,
                    });
                    last = Some(one.added);
                    ours
                }
                Err(e) => {
                    refused += 1;
                    json!({ "code": e.code.as_str(), "why": e.why,
                            "status": e.status, "error": e.error })
                }
            };
            let bad = differs(&ours, &step["out"], "spend");
            assert!(bad.is_none(), "{bad:?} of {right} {step}");
        }
    }
    println!("spends: {counted} counted, {refused} refused");
    assert!(counted > 1_000 && refused > 1_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_limit_is_not_passed_by_many_at_once() {
    let book = Arc::new(Book::default());
    let barrier = Arc::new(Barrier::new(AT_ONCE));
    let mut running = Vec::new();
    for _ in 0..AT_ONCE {
        let (book, barrier) = (book.clone(), barrier.clone());
        running.push(tokio::spawn(async move {
            let right = json!({ "type": "pay", "limits": {
                "amount": 10, "currency": "EUR", "count": 20 } });
            let operation = json!({ "amount": 3, "currency": "EUR" });
            barrier.wait().await;
            spend::spend(&*book, "g", &right, &operation, 100, 50).await
        }));
    }
    let mut counted = 0;
    for one in running {
        match one.await.unwrap() {
            Ok(_) => counted += 1,
            Err(e) => assert_eq!(e.code, codes::STS_GNAP_0870),
        }
    }
    assert_eq!(counted, 3);
}

#[tokio::test]
async fn nothing_is_spent_on_totals_that_cannot_be_read() {
    let right = json!({ "type": "pay", "limits": { "count": 1 } });
    let got = spend::spend(&NoBook, "g", &right, &json!({}), 100, 50).await;
    let refused = got.unwrap_err();
    assert_eq!(refused.code, codes::STS_GNAP_0875);
    assert_eq!(refused.status, 503);
}
