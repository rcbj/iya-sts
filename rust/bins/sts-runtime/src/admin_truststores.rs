// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE NAMED TRUSTSTORES and the use cases that trust them
//! (`admin_actions.ts`'s `namedTruststoresAction()`, `admin_views.ts`'s
//! `namedTruststoresJson()`, #2118). The rules are
//! [`sts_trust::truststores`]'s; here is what an administrator is told and
//! what the audit log is given, which carries fingerprints and key ids and
//! never a certificate.

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm;
use sts_mgmt_api::setup::Answered;
use sts_registers::js::locale_compare;
use sts_trust::signers::{MAX_ANCHORS, MAX_INTERMEDIATES};
use sts_trust::truststores::{
    keys_of_text, Certificate, Spec, StoreView, Truststores, MAX_STORES,
};
use sts_trust::{use_cases, ActError, Fault};

use super::{ok, refused, text};

const ACTIONS: [&str; 8] = [
    "show", "create", "delete", "add", "remove", "assign", "unassign",
    "set-keys",
];

/// The PUBLIC members of a key that are drawn. A set may have been stored
/// with more in it, and nothing else is handed on.
const JWK_MEMBERS: [&str; 12] = [
    "kty", "use", "kid", "alg", "crv", "x", "y", "n", "e", "x5c", "x5t",
    "x5t#S256",
];

pub(super) struct NamedTruststores<'a> {
    pub stores: &'a Truststores,
    pub audit: &'a sts_audit::AuditLog,
    /// Who acts.
    pub actor: String,
}

/// `truststoreCertificate()`.
fn certificate(one: &Certificate, with_pem: bool) -> Json {
    let mut row = json!(one);
    if let Some(row) = row.as_object_mut() {
        if !with_pem {
            row.remove("pem");
        }
        if one.unadmittable.as_deref() == Some("") {
            row.remove("unadmittable");
        }
    }
    row
}

/// `truststoreRow()`.
fn row_of(one: &StoreView, used_by: &[String]) -> Json {
    let mut row = json!({
        "name": one.name, "kind": one.kind, "scope": one.scope,
        "readOnly": one.read_only, "description": one.description,
        "anchors": one.anchors, "intermediates": one.intermediates,
        "problem": one.problem, "usedBy": used_by,
    });
    let named = one.kind == "named";
    if named {
        row["addedBy"] = json!(one.added_by.as_deref().unwrap_or(""));
    }
    let holds = one.store_kind.as_deref().unwrap_or("");
    if !holds.is_empty() {
        row["storeKind"] = json!(holds);
    }
    if holds == "jwks" && named {
        row["party"] = json!(one.party.as_deref().unwrap_or(""));
        row["keys"] = json!(one.keys.unwrap_or(0));
        row["jwksUri"] = json!(one.jwks_uri.as_deref().unwrap_or(""));
    }
    if ["ssh", "cosign", "sigstore-root", "tuf-root"].contains(&holds) {
        row["keys"] = json!(one.keys.unwrap_or(0));
    }
    if one.kind == "spiffe" {
        row["trustDomain"] = json!(one.trust_domain.as_deref().unwrap_or(""));
        row["jwtKeys"] = json!(one.jwt_keys.unwrap_or(0));
    }
    row
}

fn public_jwk(key: &Json) -> Json {
    let said = |value: &Json| match value {
        Json::String(s) => s.clone(),
        other => other.to_string(),
    };
    let mut jwk = json!({ "kty": text(key, "kty") });
    for name in JWK_MEMBERS.iter().filter(|name| **name != "kty") {
        let Some(value) = key.get(*name) else {
            continue;
        };
        jwk[*name] = match (*name, value) {
            ("x5c", Json::Array(all)) => all.iter().map(said).collect(),
            ("x5c", one) => json!([said(one)]),
            (_, one) => json!(said(one)),
        };
    }
    jwk
}

/// A member that is text, or JSON somebody sent as JSON.
fn jwks_text(body: &Json, key: &str) -> String {
    match body.get(key) {
        Some(value @ (Json::Object(_) | Json::Array(_))) => value.to_string(),
        _ => text(body, key),
    }
}

fn failed(fault: &Fault) -> Answered {
    tracing::error!("admin-api: truststores: {fault}");
    Answered {
        status: 500,
        body: json!({ "ok": false,
                      "errors": ["The truststores could not be read."] }),
        code: Some(codes::STS_API_0141),
    }
}

fn no(error: ActError) -> Answered {
    match error {
        ActError::Refused(refusal) => refused(refusal.code, vec![refusal.why]),
        ActError::Fault(fault) => failed(&fault),
    }
}

fn spec_of(body: &Json) -> Spec {
    Spec {
        jwks: jwks_text(body, "jwks"),
        jwks_uri: text(body, "jwksUri"),
        ssh_keys: text(body, "sshKeys"),
        document: jwks_text(body, "document"),
        ..Spec::default()
    }
}

impl NamedTruststores<'_> {
    /// `GET /admin-api/truststores`: certificates without their PEM.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn view(&self) -> Answered {
        self.drawn().map(ok).unwrap_or_else(|fault| failed(&fault))
    }

    fn drawn(&self) -> Result<Json, Fault> {
        let use_cases = self.stores.use_cases(None)?;
        let described = |name: &str| -> Result<Vec<Certificate>, Fault> {
            self.stores.certificates_of(None, name)
        };
        let mut rows = Vec::new();
        for one in self.stores.stores(None)? {
            // Inverted from the use cases read once: asking store by store
            // would read every assignment once for each.
            let used_by: Vec<String> = use_cases
                .iter()
                .filter(|row| row.assignable && row.names.contains(&one.name))
                .map(|row| row.id.clone())
                .collect();
            let mut row = row_of(&one, &used_by);
            if one.kind == "named" {
                row["certificates"] = described(&one.name)?
                    .iter()
                    .map(|one| certificate(one, false))
                    .collect();
            }
            rows.push(row);
        }
        let mut roots = described("system")?;
        roots.sort_by(|a, b| locale_compare(&a.subject, &b.subject));
        let roots: Vec<Json> =
            roots.iter().map(|one| certificate(one, false)).collect();
        Ok(json!({
            "realm": realm::current_id(),
            "stores": rows,
            "useCases": use_cases,
            "limits": { "maxStores": MAX_STORES, "maxAnchors": MAX_ANCHORS,
                        "maxIntermediates": MAX_INTERMEDIATES,
                        "installed": true },
            "system": { "count": roots.len(), "certificates": roots },
            "actions": ACTIONS,
        }))
    }

    /// `POST /admin-api/truststores/{action}`.
    #[tracing::instrument(level = "debug", skip(self, body))]
    pub(super) fn act(&self, action: &str, body: &Json) -> Answered {
        let name = text(body, "name");
        match action {
            "show" => self.show(&name, body),
            "create" => self.create(&name, body),
            "set-keys" => self.set_keys(&name, body),
            "delete" => self.delete(&name),
            "add" => self.add(&name, body),
            "remove" => self.remove(&name, body),
            "assign" | "unassign" => self.assign(action, body),
            other => refused(
                codes::STS_ADMIN_0956,
                vec![format!(
                    "Unknown action \"{other}\". The eight are: {}.",
                    ACTIONS.join(", ")
                )],
            ),
        }
    }

    fn record(&self, summary: String, mut detail: Json) {
        detail["via"] = json!("api");
        self.audit.audit(&json!({
            "action": "admin.pki.truststore.change", "actor": self.actor,
            "protocol": "PKI", "channel": "http",
            "target": realm::current_id(),
            "summary": format!("{summary} through the api"),
            "detail": detail,
        }));
    }

    fn done(&self, name: &str, message: String) -> Answered {
        ok(json!({ "ok": true, "name": name, "message": message }))
    }

    /// `truststoreShown()`.
    fn show(&self, name: &str, body: &Json) -> Answered {
        let with_pem = text(body, "withPem") != "false";
        let held = match self.stores.store(None, name) {
            Err(fault) => return failed(&fault),
            Ok(None) => {
                return refused(
                    codes::STS_PKI_0301,
                    vec![format!(
                        "This realm can name no truststore \"{name}\"."
                    )],
                )
            }
            Ok(Some(held)) => held,
        };
        let used_by = match self.stores.used_by(None, name) {
            Ok(used_by) => used_by,
            Err(fault) => return failed(&fault),
        };
        let mut out = row_of(&held.row, &used_by);
        out["certificates"] = held
            .certificates
            .iter()
            .map(|one| certificate(one, with_pem))
            .collect();
        out["jwks"] = held.jwt_keys.iter().map(public_jwk).collect();
        ok(json!({ "ok": true, "truststore": out }))
    }

    fn create(&self, name: &str, body: &Json) -> Answered {
        let kind = match text(body, "kind") {
            none if none.is_empty() => "x509".to_string(),
            kind => kind,
        };
        let spec = Spec {
            name: name.to_string(),
            kind: kind.clone(),
            description: text(body, "description"),
            added_by: self.actor.clone(),
            party: text(body, "party"),
            ..spec_of(body)
        };
        if let Err(error) = self.stores.create(None, &spec) {
            return no(error);
        }
        let mut detail =
            json!({ "action": "create", "name": name, "kind": kind });
        if kind == "jwks" {
            detail["party"] = json!(spec.party);
            detail["jwksUri"] = json!(spec.jwks_uri);
        }
        self.record(format!("The truststore {name} was created"), detail);
        self.done(name, format!("The truststore \"{name}\" was created."))
    }

    fn set_keys(&self, name: &str, body: &Json) -> Answered {
        let spec = spec_of(body);
        if let Err(error) = self.stores.set_keys(None, name, &spec) {
            return no(error);
        }
        let by_value = spec.jwks_uri.is_empty()
            && spec.ssh_keys.is_empty()
            && spec.document.is_empty();
        let kids: Vec<String> = if by_value {
            keys_of_text(&spec.jwks)
                .map(|keys| keys.iter().map(|one| text(one, "kid")).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.record(
            format!("The key set {name} was given new keys"),
            json!({ "action": "set-keys", "name": name,
                    "jwksUri": spec.jwks_uri, "kids": kids.join(" ") }),
        );
        self.done(name, format!("The key set \"{name}\" was given new keys."))
    }

    fn delete(&self, name: &str) -> Answered {
        match self.stores.remove(None, name) {
            Err(error) => no(error),
            Ok(false) => refused(
                codes::STS_ADMIN_0957,
                vec!["Nothing was changed.".into()],
            ),
            Ok(true) => {
                self.record(
                    format!("The truststore {name} was deleted"),
                    json!({ "action": "delete", "name": name }),
                );
                self.done(
                    name,
                    format!("The truststore \"{name}\" was deleted."),
                )
            }
        }
    }

    fn add(&self, name: &str, body: &Json) -> Answered {
        let given = match body.get("certificates") {
            Some(Json::Array(all)) => all
                .iter()
                .filter_map(Json::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            _ => text(body, "certificates"),
        };
        let result =
            match self
                .stores
                .add_certificates(None, name, &given, &self.actor)
            {
                Ok(result) => result,
                Err(fault) => return failed(&fault),
            };
        let refusals: Vec<String> =
            result.refused.iter().map(|one| one.why.clone()).collect();
        if result.added.is_empty() && result.duplicates == 0 {
            let code: ErrorCode = result
                .refused
                .first()
                .map(|one| one.code)
                .unwrap_or(codes::STS_ADMIN_0957);
            return refused(
                code,
                if refusals.is_empty() {
                    vec!["Nothing was added.".into()]
                } else {
                    refusals
                },
            );
        }
        let count = result.added.len();
        if count > 0 {
            let fingerprints: Vec<&str> = result
                .added
                .iter()
                .map(|one| one.fingerprint256.as_str())
                .collect();
            self.record(
                format!(
                    "The truststore {name} was given {count} certificate(s)"
                ),
                json!({ "action": "add", "name": name, "count": count,
                        "fingerprints": fingerprints.join(" ") }),
            );
        }
        let also = if refusals.is_empty() {
            String::new()
        } else {
            format!("; refused: {}", refusals.join("; "))
        };
        let added: Vec<Json> = result
            .added
            .iter()
            .map(|one| certificate(one, false))
            .collect();
        let turned_away: Vec<Json> = result
            .refused
            .iter()
            .map(|one| json!({ "subject": one.subject, "why": one.why }))
            .collect();
        ok(json!({
            "ok": true, "name": name, "added": added,
            "duplicates": result.duplicates, "refused": turned_away,
            "message": format!(
                "Added {count}, {} already held{also}.",
                result.duplicates
            ),
        }))
    }

    fn remove(&self, name: &str, body: &Json) -> Answered {
        let fingerprint: String = text(body, "fingerprint")
            .chars()
            .filter(char::is_ascii_hexdigit)
            .collect::<String>()
            .to_uppercase();
        match self.stores.remove_certificate(None, name, &fingerprint) {
            Err(error) => return no(error),
            Ok(false) => {
                return refused(
                    codes::STS_ADMIN_0957,
                    vec!["Nothing was changed.".into()],
                )
            }
            Ok(true) => {}
        }
        self.record(
            format!("A certificate was removed from the truststore {name}"),
            json!({ "action": "remove", "name": name,
                    "fingerprint": fingerprint }),
        );
        let message = format!("Removed from \"{name}\".");
        ok(
            json!({ "ok": true, "name": name, "fingerprint": fingerprint,
                   "message": message }),
        )
    }

    /// Why this list cannot serve the use case, in the register's words.
    fn unassignable(&self, use_case: &str, names: &[String]) -> Answered {
        match self.stores.assignment_problem(use_case, names, None) {
            Err(fault) => failed(&fault),
            Ok(Some(problem)) => refused(problem.code, vec![problem.why]),
            Ok(None) => refused(
                codes::STS_PKI_0303,
                vec!["Nothing was changed.".into()],
            ),
        }
    }

    fn assign(&self, action: &str, body: &Json) -> Answered {
        let use_case = text(body, "useCase");
        let row = use_cases::get(&use_case).filter(|row| row.assignable());
        let Some(row) = row else {
            return self.unassignable(&use_case, &["system".to_string()]);
        };
        if row.scope == "service"
            && !row.overridable()
            && realm::current_id() != realm::DEFAULT_ID
        {
            return refused(
                codes::STS_PKI_0302,
                vec![format!(
                    "\"{use_case}\" is decided with no realm in hand and \
                     trusts the same truststores in every realm, so it is \
                     assigned from the default realm only."
                )],
            );
        }
        let assigning = action == "assign";
        let mut list: Vec<String> = Vec::new();
        if assigning {
            list = match body.get("truststores") {
                Some(Json::Array(all)) => all
                    .iter()
                    .filter_map(Json::as_str)
                    .map(|one| one.trim().to_string())
                    .collect(),
                _ => text(body, "truststores")
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .map(str::to_string)
                    .collect(),
            };
            list.retain(|one| !one.is_empty());
            if list.is_empty() {
                return self.unassignable(&use_case, &list);
            }
        }
        if let Err(error) = self.stores.assign(None, &use_case, &list) {
            return no(error);
        }
        let names = match self.stores.names_for(&use_case, None) {
            Ok(now) => now.names,
            Err(fault) => return failed(&fault),
        };
        let now = names.join(", ");
        let (summary, message) = if assigning {
            (
                format!("The use case {use_case} was assigned {now}"),
                format!("\"{use_case}\" now trusts {now}."),
            )
        } else {
            (
                format!("The use case {use_case} was returned to its default"),
                format!("\"{use_case}\" trusts its default again: {now}."),
            )
        };
        self.record(
            summary,
            json!({ "action": action, "useCase": use_case, "names": now }),
        );
        ok(json!({ "ok": true, "useCase": use_case, "names": names,
                   "message": message }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_key_is_drawn_without_its_private_members() {
        let drawn = public_jwk(&json!({
            "kty": "EC", "crv": "P-256", "x": "a", "y": "b", "d": "secret",
            "kid": "k-one", "x5c": "one",
        }));
        assert_eq!(
            drawn,
            json!({ "kty": "EC", "crv": "P-256", "x": "a", "y": "b",
                    "kid": "k-one", "x5c": ["one"] })
        );
    }

    #[test]
    fn a_key_set_is_taken_as_text_and_as_json() {
        let set = json!({ "keys": [] });
        assert_eq!(jwks_text(&json!({ "jwks": set }), "jwks"), set.to_string());
        assert_eq!(jwks_text(&json!({ "jwks": " x " }), "jwks"), "x");
        assert_eq!(jwks_text(&json!({}), "jwks"), "");
    }

    #[test]
    fn a_certificate_in_a_list_carries_no_pem() {
        let one = Certificate {
            pem: "text".into(),
            subject: "CN=a".into(),
            unadmittable: Some(String::new()),
            ..Certificate::default()
        };
        let row = certificate(&one, false);
        assert!(row.get("pem").is_none() && row.get("unadmittable").is_none());
        assert_eq!(certificate(&one, true)["pem"], "text");
    }
}
