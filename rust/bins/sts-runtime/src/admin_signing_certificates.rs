// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `issue-signing-certificate` and `revoke-signing-certificate` on
//! `/admin-api/users` and `/admin-api/applications` (#521):
//! `admin_actions.ts`'s `signingCertificateAction()` and the two arms that
//! lead to it, over [`sts_enroll::holder_certificates`]; and the same two
//! acts for a TLS client certificate. A person's of those is named after
//! where their entry is: a peer reads more than one name from it.
//!
//! **THE ANSWER IS THE ONLY COPY OF THE PRIVATE KEY**, in files under the
//! password the caller sent; neither is stored, logged or audited.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_enroll::assertion_keys::By;
use sts_enroll::holder_certificates::{
    password_problem, Asked, HolderCertificates, Kind, Refused, TLS_CLIENT,
};
use sts_enroll::ports::EntryRead;
use sts_ldap::service_dn;
use sts_mgmt_api::setup::Answered;
use sts_pki::x509::names::DN_ATTRS;
use sts_registers::applications::ApplicationRegistry;

use super::{finish, ok, refused, text};

/// The registers the acts read and write.
pub(super) struct SigningCertificates<'a> {
    pub apps: &'a ApplicationRegistry,
    pub held: &'a HolderCertificates,
}

fn handed_on(refusal: Refused) -> Answered {
    refused(refusal.code, refusal.errors)
}

impl SigningCertificates<'_> {
    fn tls(&self) -> bool {
        self.held.purpose.use_case == TLS_CLIENT.use_case
    }

    /// One of the two acts, for the holder its path is about.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn act(
        &self,
        action: &str,
        kind: Kind,
        body: &Json,
    ) -> Answered {
        let holder = match self.holder(kind, body) {
            Ok(holder) => holder,
            Err(answered) => return answered,
        };
        if action.starts_with("revoke-") {
            self.revoke(kind, &holder, body)
        } else {
            self.issue(kind, &holder, body)
        }
    }

    /// The holder, who must exist: a certificate creates nobody.
    fn holder(&self, kind: Kind, body: &Json) -> Result<String, Answered> {
        if kind == Kind::Application {
            let named = text(body, "application");
            let found = self.apps.get(&named).and_then(|entry| {
                entry["identifier"].as_str().map(str::to_string)
            });
            return found.ok_or_else(|| {
                refused(
                    if self.tls() {
                        codes::STS_ADMIN_0722
                    } else {
                        codes::STS_ADMIN_0904
                    },
                    vec![format!(
                        "There is no application called \"{named}\" here."
                    )],
                )
            });
        }
        let named = match text(body, "user") {
            none if none.is_empty() => text(body, "username"),
            user => user,
        };
        if named.is_empty() {
            return Err(refused(
                if self.tls() {
                    codes::STS_ADMIN_0939
                } else {
                    codes::STS_ADMIN_0518
                },
                vec!["Name the person in `user`.".into()],
            ));
        }
        if self.held.entries.read("person", &named).is_none() {
            return Err(refused(
                if self.tls() {
                    codes::STS_ADMIN_0939
                } else {
                    codes::STS_ADMIN_0905
                },
                vec![format!(
                    "There is no person called \"{named}\" here, and issuing \
                     a certificate creates nobody."
                )],
            ));
        }
        Ok(named)
    }

    /// The holder as it now stands, on a successful answer.
    fn standing(&self, kind: Kind, holder: &str, answer: &mut Json) {
        if kind == Kind::Application {
            answer["application"] = self.apps.get(holder).unwrap_or(Json::Null);
        } else {
            answer["user"] = json!(holder);
            let mut held = self.held.standing(kind, holder);
            if self.tls() {
                let at = self.entry_of(holder);
                let subject = self.subject_of(holder, &at.dn);
                held["caAvailable"] = json!(!subject.is_empty());
                held["entryDn"] = json!(at.dn);
                held["subjectDn"] = json!(subject);
                answer["tls"] = held;
            } else {
                answer["signing"] = held;
            }
        }
    }

    fn whose(&self, kind: Kind, holder: &str) -> String {
        match kind {
            Kind::Application if !self.tls() => {
                format!("the application \"{holder}\"")
            }
            _ => format!("\"{holder}\""),
        }
    }

    fn entry_of(&self, holder: &str) -> EntryRead {
        self.held.entries.read("person", holder).unwrap_or_default()
    }

    /// The subject a certificate of this person's would have, as text; ''
    /// with no authority to issue one.
    fn subject_of(&self, holder: &str, dn: &str) -> String {
        let scope = sts_core::realm::current_id();
        if !self.held.authority.has_chain(&scope) {
            return String::new();
        }
        let mut names = vec![json!({ "name": "CN", "value": holder })];
        names.extend(entry_names(holder, dn));
        names.extend(self.held.authority.leaf_name_facts(&scope));
        let shown = names
            .iter()
            .map(|one| format!("{}={}", text(one, "name"), text(one, "value")));
        shown.collect::<Vec<_>>().join(", ")
    }

    fn end_of_it(&self, kind: Kind) -> &'static str {
        if self.tls() && kind == Kind::Person {
            "A handshake that presents it is refused from now on."
        } else if self.tls() {
            "It no longer authenticates the application at the token \
             endpoint. An access token already bound to it stays usable \
             until it expires: a resource server checks the binding and not \
             the certificate's revocation (RFC 8705 section 6.2)."
        } else {
            "A WS-Trust request signed with it is refused from now on."
        }
    }

    fn revoke(&self, kind: Kind, holder: &str, body: &Json) -> Answered {
        let done = self.held.revoke(
            kind,
            holder,
            &text(body, "serialHex"),
            &text(body, "reason"),
            by(kind),
        );
        let done = match done {
            Ok(done) => done,
            Err(e) => return handed_on(e),
        };
        let mut answer = json!({
            "ok": true,
            "certificate": done.certificate,
            "reason": done.reason,
            "entry": done.entry,
            "already": done.already,
            "message": format!(
                "The {} {} of {} was revoked ({}). {}",
                self.held.purpose.noun,
                text(&done.certificate, "serialHex"),
                self.whose(kind, holder),
                done.reason,
                self.end_of_it(kind)
            ),
        });
        self.standing(kind, holder, &mut answer);
        ok(answer)
    }

    fn issue(&self, kind: Kind, holder: &str, body: &Json) -> Answered {
        // As sent: a space may be one of its characters.
        let password = body["password"].as_str().unwrap_or_default();
        let confirm = body.get("confirm").map(|c| c.as_str().unwrap_or(""));
        if let Some(why) = password_problem(password, confirm) {
            let code = match (self.tls(), kind) {
                (false, _) => codes::STS_ADMIN_0902,
                (true, Kind::Application) => codes::STS_ADMIN_0721,
                (true, Kind::Person) => codes::STS_ADMIN_0940,
            };
            return refused(code, vec![why]);
        }
        let replaces = body["replaces"].as_array().map(|all| {
            all.iter()
                .map(|one| one.as_str().unwrap_or_default().to_string())
                .collect()
        });
        // An application's TLS client certificate, and what signs messages,
        // is named by its own name alone.
        let (entry, names) = if self.tls() && kind == Kind::Person {
            let entry = self.entry_of(holder);
            let names = entry_names(holder, &entry.dn);
            (entry, names)
        } else {
            (EntryRead::default(), Vec::new())
        };
        let asked = Asked {
            key_alg: Some(text(body, "keyAlg")).filter(|a| !a.is_empty()),
            label: text(body, "label"),
            days: super::key_pairs::days_of(body),
            replaces: replaces.unwrap_or_default(),
            email: entry.first("mail"),
            names,
        };
        let issued = finish(self.held.issue(kind, holder, &asked, by(kind)));
        let issued = match issued {
            Ok(issued) => issued,
            Err(e) => return handed_on(e),
        };
        let files = match HolderCertificates::files(&issued, password) {
            Ok(files) => files,
            Err(e) => {
                self.held.abandon(&issued);
                return handed_on(e);
            }
        };
        let record = &issued.record;
        let mut certificate = json!({ "implicitName": issued.implicit_name });
        for name in [
            "serialHex",
            "subject",
            "keyAlg",
            "label",
            "notBefore",
            "notAfter",
            "thumbprint",
            "certificatePem",
            "chainPem",
        ] {
            certificate[name] = record[name].clone();
        }
        let mut answer = json!({
            "ok": true,
            "message": format!(
                "A {} was issued to {} (serial {}). This is the only time \
                 its private key can be downloaded.",
                self.held.purpose.noun,
                self.whose(kind, holder),
                text(record, "serialHex")
            ),
            "certificate": certificate,
            "files": files,
        });
        if !self.tls() {
            answer["purpose"] = json!(self.held.purpose.use_case);
        }
        self.standing(kind, holder, &mut answer);
        ok(answer)
    }
}

/// `personDirectorySubject()` between the common name and the organisation:
/// the person's user id, then every container their entry is in, by the
/// attribute types a certificate has a name for.
fn entry_names(holder: &str, dn: &str) -> Vec<Json> {
    let mut out = vec![json!({ "name": "UID", "value": holder })];
    for rdn in service_dn::split_rdns(Some(dn)).iter().skip(1) {
        let pairs = service_dn::rdn_pairs(Some(rdn));
        let [one] = &pairs[..] else {
            continue;
        };
        let name = match one.attribute.as_str() {
            "givenname" => "GN",
            "surname" => "SN",
            "domaincomponent" => "DC",
            "organization" => "O",
            "organisationalunit" | "organizationalunit" => "OU",
            "countryname" => "C",
            "localityname" => "L",
            "commonname" | "cn" | "userid" | "uid" => continue,
            other => {
                let known = DN_ATTRS
                    .iter()
                    .find(|known| known.name.eq_ignore_ascii_case(other));
                match known {
                    Some(known) => known.name,
                    None => continue,
                }
            }
        };
        let value = service_dn::unescape_dn_value(Some(&one.value));
        if !value.is_empty() && !value.contains(['\n', '\r']) {
            out.push(json!({ "name": name, "value": value }));
        }
    }
    out
}

fn by(kind: Kind) -> By<'static> {
    By {
        initiating: "admin",
        via: match kind {
            Kind::Application => "/admin/applications",
            Kind::Person => "/admin/users",
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    #[test]
    fn a_person_is_named_by_where_their_entry_is() {
        let dn = "cn=Alice W,ou=People\\, all,x-own=1,dc=sts,dc=example";
        let names = entry_names("alicew", dn);
        let shown: Vec<String> = names
            .iter()
            .map(|one| format!("{}={}", text(one, "name"), text(one, "value")))
            .collect();
        assert_eq!(
            shown,
            ["UID=alicew", "OU=People, all", "DC=sts", "DC=example"]
        );
        let more = sts_pki::x509::names::build_dn(&names);
        assert!(more.is_ok(), "{more:?}");
    }
}
