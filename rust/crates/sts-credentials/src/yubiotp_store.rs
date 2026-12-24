// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! YUBICO OTP'S INVENTORY AND THE YK-VAL CLIENTS (`common/yubiotp_store.ts`,
//! #1955 P5). An administrator uploads a CSV of serial, public identity,
//! private identity and AES key, and each row is kept UNASSIGNED by its
//! serial until an administrator assigns it, or the person who holds the
//! key claims it. Both take one OTP the key types. The secret becomes the
//! person's credential then, and the row drops it.
//!
//! **A CSV is plaintext**, so product mode refuses one unless
//! `yubiotp.allowPlaintextImport` is on. Its secrets are sealed as they are
//! stored, and no log line and no audit row has them.
//!
//! **An assignment is taken once**, by the rule of [`crate::oath_tokens`]:
//! the serial is reserved in the claim store, and the row read again under
//! the reservation. The entry of its holder is the master of an assigned
//! token, and the row here its index.
//!
//! A slot the portal minted is not here: it has no serial.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_core::realm_store::RealmMap;

use crate::credentials::Credentials;
use crate::hardware_tokens::{
    project, Attested, Evidence, HardwareTokens, Holders, Loss, OnToken, Page,
    Recorder, Retire, StillLive, MOST_ROWS,
};
use crate::js;
use crate::oath_tokens::{
    held, not_installed, refused, Actor, NotTaken, Refused, Reserve,
};
use crate::ports::{AccountSignals, Environment, Keystore};
use crate::yubiotp::{Row, YubiOtp};

/// The attribute of a person's entry that holds their assigned keys.
pub const ATTRIBUTE: &str = "stsYubiOtpToken";
/// The stores' handles.
pub const HANDLE: &str = "yubiotp.inventory";
pub const CLIENTS_HANDLE: &str = "yubiotp.ykvalClients";
/// The claim a key is reserved under while it is assigned.
pub const ASSIGN_SCOPE: &str = "yubiotp.assign";
/// The credential type CAEP names the credential by.
pub const CREDENTIAL_TYPE: &str = "urn:iya:sts:credential-type:yubikey-otp";

const SECRET_LABEL: &str = "yubiotp-secret";
const CLIENT_KEY_BYTES: usize = 20;
const MOST_CLIENT_ID: usize = 16;

/// What the inventory is built over.
pub struct Parts {
    pub env: Arc<dyn Environment>,
    /// The entries, read and written at [`ATTRIBUTE`].
    pub holders: Arc<dyn Holders>,
    pub recorder: Arc<dyn Recorder>,
    pub keystore: Arc<dyn Keystore>,
    pub signals: Arc<dyn AccountSignals>,
    pub credentials: Arc<Credentials>,
    pub reserve: Arc<dyn Reserve>,
    pub inventory: RealmMap<Json>,
    pub clients: RealmMap<Json>,
}

/// What an import did: the rows kept, and those that were not and why.
#[derive(Debug, Clone, Default)]
pub struct Imported {
    pub keys: Vec<Json>,
    pub skipped: Vec<Json>,
}

/// The inventory.
pub struct YubiKeys {
    p: Parts,
}

/// `entryValueOf()`: never the AES key.
fn entry_value_of(serial: &str, row: &Json) -> Json {
    let mut value = json!({ "serial": serial });
    for name in [
        "publicId",
        "credentialId",
        "status",
        "importedAt",
        "assignedAt",
        "retiredAt",
    ] {
        value[name] = json!(held(row, name));
    }
    value
}

/// `listView()`.
fn view(serial: &str, row: &Json) -> Json {
    let status = match held(row, "status") {
        none if none.is_empty() => "unassigned".to_string(),
        status => status,
    };
    json!({
        "serial": serial, "publicId": held(row, "publicId"),
        "status": status, "holder": held(row, "holder"),
        "importedAt": held(row, "importedAt"),
        "assignedAt": held(row, "assignedAt"),
        "retiredAt": held(row, "retiredAt"),
    })
}

fn nowhere() -> Refused {
    refused(
        codes::STS_YUBIOTP_0023,
        "No YubiKey OTP with that serial is in this realm's inventory.",
    )
}

impl YubiKeys {
    // A hot path: it runs once.
    pub fn new(parts: Parts) -> YubiKeys {
        YubiKeys { p: parts }
    }

    fn audit(
        &self,
        action: &str,
        actor: &str,
        target: &str,
        summary: String,
        detail: Json,
        code: Option<ErrorCode>,
    ) {
        let mut row = json!({
            "action": action, "actor": actor, "target": target,
            "outcome": if code.is_some() { "failure" } else { "success" },
            "summary": summary, "detail": detail,
        });
        if let Some(code) = code {
            row["errorCode"] = json!(code.as_str());
        }
        self.p.recorder.record(&row);
    }

    /// What a sealed secret is bound to: the realm, the register and the
    /// row, so that one copied onto another row does not open there.
    fn binding(&self, register: &str, key: &str) -> String {
        let realm = self.p.env.realm_id();
        let realm = if realm.is_empty() { "default" } else { &realm };
        format!("yubiotp-{register}|{realm}|{key}")
    }

    fn sealed(&self, secret: &str, binding: &str) -> Option<(String, bool)> {
        if !self.p.keystore.persists() {
            return Some((secret.to_string(), false));
        }
        self.p
            .keystore
            .seal_bound(secret, SECRET_LABEL, "cell", Some(binding))
            .map(|sealed| (sealed, true))
    }

    fn opened(&self, row: &Json, binding: String) -> Option<String> {
        let secret = held(row, "secret");
        if secret.is_empty() || row["sealed"] != json!(true) {
            return Some(secret).filter(|one| !one.is_empty());
        }
        self.p
            .keystore
            .open_bound(&secret, SECRET_LABEL, &[binding])
            .filter(|one| !one.is_empty())
    }

    /// `secretOf()`: `{ k, p, publicId }`.
    fn secret_of(&self, serial: &str, row: &Json) -> Option<Json> {
        let text = self.opened(row, self.binding("inventory", serial))?;
        let mut secret: Json = serde_json::from_str(&text)
            .map_err(|_| {
                // Not what it says: the text is the secret.
                tracing::debug!("the secret of {serial} is not JSON");
            })
            .ok()?;
        secret["publicId"] = json!(held(row, "publicId"));
        Some(secret)
    }

    /// `importCsv()`: each row an unassigned key.
    #[tracing::instrument(level = "debug", skip(self, csv))]
    pub fn import(
        &self,
        csv: &str,
        actor: &Actor,
    ) -> Result<Imported, Refused> {
        if self.p.env.predicate("refusesPlaintextYubiCsv") {
            let code = codes::STS_YUBIOTP_0019;
            self.audit(
                "yubiotp.import",
                &actor.name,
                "",
                "A plaintext YubiKey CSV was refused".into(),
                json!({}),
                Some(code),
            );
            return Err(refused(
                code,
                "A CSV of YubiKey secrets in the clear is refused in \
                 product mode unless yubiotp.allowPlaintextImport is on.",
            ));
        }
        let (rows, problems) = YubiOtp::parse_csv(csv);
        if rows.is_empty() {
            let why = problems.into_iter().next();
            return Err(refused(
                codes::STS_YUBIOTP_0020,
                why.unwrap_or_else(|| "The CSV has no YubiKey rows.".into()),
            ));
        }
        let mut out = Imported {
            keys: Vec::new(),
            skipped: problems
                .into_iter()
                .map(|why| json!({ "serial": "", "why": why }))
                .collect(),
        };
        let mut known: std::collections::HashSet<String> = self
            .p
            .inventory
            .entries()
            .iter()
            .map(|(_, row)| held(row, "publicId"))
            .collect();
        for row in rows {
            match self.keep(&row, &mut known) {
                Ok(()) => out.keys.push(json!({
                    "serial": row.serial, "publicId": row.public_id })),
                Err(why) => out
                    .skipped
                    .push(json!({ "serial": row.serial, "why": why })),
            }
        }
        let (made, left) = (out.keys.len(), out.skipped.len());
        self.audit(
            "yubiotp.import",
            &actor.name,
            "",
            format!("{made} YubiKey OTP row(s) imported, {left} skipped"),
            json!({ "imported": made, "skipped": left }),
            None,
        );
        tracing::info!("yubiotp: imported {made} row(s), skipped {left}.");
        Ok(out)
    }

    fn keep(
        &self,
        row: &Row,
        known: &mut std::collections::HashSet<String>,
    ) -> Result<(), &'static str> {
        if self.p.inventory.get(&row.serial).is_some() {
            return Err("That serial is already in this realm's inventory.");
        }
        let taken = known.contains(&row.public_id)
            || self.p.credentials.yubi_holder(&row.public_id).is_some();
        if taken {
            return Err("That public identity is already in this realm.");
        }
        let secret = json!({ "k": row.key, "p": row.private_id }).to_string();
        let binding = self.binding("inventory", &row.serial);
        let (secret, sealed) = self
            .sealed(&secret, &binding)
            .ok_or("The secret could not be sealed.")?;
        self.p.inventory.set(
            &row.serial,
            json!({
                "serial": row.serial, "publicId": row.public_id,
                "secret": secret, "sealed": sealed,
                "status": "unassigned", "holder": "", "credentialId": "",
                "importedAt": sts_core::time::iso_now(),
            }),
        );
        known.insert(row.public_id.clone());
        Ok(())
    }

    fn unassigned(&self, serial: &str) -> Result<Json, Refused> {
        let row = self.p.inventory.get(serial).ok_or_else(nowhere)?;
        match held(&row, "status").as_str() {
            "unassigned" => Ok(row),
            status => Err(refused(
                codes::STS_YUBIOTP_0022,
                format!("That YubiKey OTP is already {status}."),
            )),
        }
    }

    /// `assign()`: a key given to a person, by one OTP it types.
    #[tracing::instrument(level = "debug", skip(self, otp))]
    pub async fn assign(
        &self,
        serial: &str,
        username: &str,
        otp: &str,
        actor: &Actor,
    ) -> Result<Json, Refused> {
        let (serial, username) = (serial.trim(), username.trim());
        if !self.p.credentials.yubiotp().offered() {
            return Err(refused(
                codes::STS_YUBIOTP_0007,
                "YubiKey OTP enrolment is turned off on this service \
                 (yubiotp.offered, or the authentication policy).",
            ));
        }
        let row = self.unassigned(serial)?;
        let secret = self.secret_of(serial, &row).ok_or_else(|| {
            refused(
                codes::STS_YUBIOTP_0021,
                "That token's secret cannot be read by this service.",
            )
        })?;
        let typed = YubiOtp::open(&secret, otp);
        if !typed.ok() {
            return Err(refused(
                typed.code.unwrap_or(codes::STS_YUBIOTP_0003),
                js::string_or_empty(typed.value.get("detail")),
            ));
        }
        let holder = self.holder_of(username);
        if holder.is_empty() {
            return Err(refused(
                codes::STS_YUBIOTP_0010,
                format!(
                    "There is nobody called \"{username}\" in this realm's \
                     directory."
                ),
            ));
        }
        let taken =
            self.p.reserve.take(serial).await.map_err(|why| match why {
                NotTaken::Unknown => refused(
                    codes::STS_YUBIOTP_0005,
                    "The token could not be reserved just now. Try again.",
                ),
                NotTaken::Held => refused(
                    codes::STS_YUBIOTP_0022,
                    "That YubiKey OTP is already being assigned.",
                ),
            })?;
        // Under the reservation: another request may have ended meanwhile.
        self.unassigned(serial)?;
        let installed = self
            .p
            .credentials
            .install_imported_yubi(
                username,
                serial,
                &secret,
                &typed.value["fields"],
            )
            .await;
        if !installed.ok() {
            self.p.reserve.release(&taken).await;
            return Err(not_installed(&installed));
        }
        let mut next = row;
        for (name, value) in [
            ("status", "assigned".to_string()),
            ("holder", username.to_string()),
            ("secret", String::new()),
            ("credentialId", held(&installed.value, "id")),
            ("assignedAt", sts_core::time::iso_now()),
        ] {
            next[name] = json!(value);
        }
        next["sealed"] = json!(false);
        let public_id = held(&next, "publicId");
        self.put(serial, next);
        let (action, how) = match actor.via.as_str() {
            "claim" => ("yubiotp.claim", "claimed by"),
            _ => ("yubiotp.assign", "assigned to"),
        };
        self.audit(
            action,
            &actor.name,
            username,
            format!("YubiKey OTP {serial} was {how} {username}"),
            json!({ "serial": serial }),
            None,
        );
        tracing::info!("yubiotp: {serial} was {how} {username}.");
        Ok(json!({ "serial": serial, "publicId": public_id,
                   "holder": username, "status": "assigned" }))
    }

    /// `claim()`: the person who holds a key takes it. A wrong serial and
    /// a wrong OTP are one refusal, so that a claim cannot be used to learn
    /// which serials are in stock.
    #[tracing::instrument(level = "debug", skip(self, otp))]
    pub async fn claim(
        &self,
        username: &str,
        serial: &str,
        otp: &str,
    ) -> Result<Json, Refused> {
        let actor = Actor {
            name: username.into(),
            via: "claim".into(),
        };
        let no = match self.assign(serial, username, otp, &actor).await {
            Ok(token) => return Ok(token),
            Err(no) => no,
        };
        let told = [
            codes::STS_YUBIOTP_0001,
            codes::STS_YUBIOTP_0003,
            codes::STS_YUBIOTP_0022,
            codes::STS_YUBIOTP_0023,
            codes::STS_YUBIOTP_0025,
        ];
        if !told.contains(&no.code) {
            return Err(no);
        }
        let code = codes::STS_YUBIOTP_0024;
        self.audit(
            "yubiotp.claim",
            username,
            username,
            "A claim of a YubiKey OTP was refused".into(),
            json!({ "serial": serial }),
            Some(code),
        );
        Err(refused(
            code,
            "No token waiting to be claimed has that serial and types that \
             OTP. Check the serial and touch the key again.",
        ))
    }

    /// What the hardware token register records of an assigned key. The
    /// credential stands without it.
    #[tracing::instrument(level = "debug", skip(self, register))]
    pub fn register_with(
        &self,
        register: &HardwareTokens,
        serial: &str,
        username: &str,
        actor: &Actor,
    ) {
        let Some(row) = self.p.inventory.get(serial) else {
            return;
        };
        let recorded = register.record_attested(&Attested {
            username: username.into(),
            vendor: "Yubico".into(),
            serial: serial.into(),
            credential: OnToken {
                kind: "yubico-otp",
                reference: held(&row, "credentialId"),
                label: "Yubico OTP".into(),
                ..OnToken::default()
            },
            evidence: Evidence {
                source: "yubiotp-import",
                detail: format!("imported {}", held(&row, "importedAt")),
                ..Evidence::default()
            },
            actor: actor.name.clone(),
            via: actor.via.clone(),
            ..Attested::default()
        });
        if let Err(no) = recorded {
            tracing::warn!(
                "{}yubiotp: token {serial} was assigned to {username} and \
                 the hardware token register did not record it ({}).",
                tag(no.code),
                no.why
            );
        }
    }

    /// `remove()`: an assigned key is retired first, by reporting it lost.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove(&self, serial: &str, actor: &Actor) -> Result<(), Refused> {
        let row = self.p.inventory.get(serial).ok_or_else(nowhere)?;
        if held(&row, "status") == "assigned" {
            return Err(refused(
                codes::STS_YUBIOTP_0022,
                "That YubiKey OTP is assigned. Report the token lost to \
                 retire it.",
            ));
        }
        self.p.inventory.delete(serial);
        self.audit(
            "yubiotp.remove",
            &actor.name,
            "",
            format!("YubiKey OTP {serial} was removed from the inventory"),
            json!({ "serial": serial }),
            None,
        );
        Ok(())
    }

    /// `list()`: `q` is a serial, or a person whose keys they are.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn list(
        &self,
        q: &str,
        status: &str,
        offset: usize,
        limit: usize,
    ) -> Page {
        let q = q.trim();
        let known = ["unassigned", "assigned", "retired"].contains(&status);
        let mut rows = self.p.inventory.entries();
        rows.retain(|(serial, row)| {
            let named = q.is_empty()
                || serial.as_str() == q
                || held(row, "holder") == q;
            named && (!known || held(row, "status") == status)
        });
        rows.sort_by(|a, b| {
            let at = |one: &(String, Json)| held(&one.1, "importedAt");
            at(b).cmp(&at(a)).then_with(|| a.0.cmp(&b.0))
        });
        Page {
            total: rows.len(),
            tokens: rows
                .iter()
                .skip(offset)
                .take(limit.clamp(1, MOST_ROWS))
                .map(|(serial, row)| view(serial, row))
                .collect(),
        }
    }

    fn holder_of(&self, username: &str) -> String {
        self.p
            .holders
            .id_of(username)
            .unwrap_or_else(|e| {
                tracing::debug!("Caught in holder_of(): {e}");
                None
            })
            .unwrap_or_default()
    }

    /// THE ENTRY FIRST, THEN THE INDEX. Answers whether the entry has it.
    fn put(&self, serial: &str, mut row: Json) -> bool {
        let who = held(&row, "holder");
        let holder = self.holder_of(&who);
        // Somebody whose entry is gone took its values with it.
        let written = holder.is_empty()
            || project(
                self.p.holders.as_ref(),
                &holder,
                ("serial", serial),
                Some(entry_value_of(serial, &row)),
            )
            .map_err(|e| {
                tracing::warn!(
                    "{}yubiotp: {ATTRIBUTE} of {who} could not be written \
                     for {serial} ({e}); the row is marked pending and the \
                     entries job writes it again.",
                    tag(codes::STS_HWTOKEN_0015)
                );
            })
            .is_ok();
        if let Some(row) = row.as_object_mut() {
            if written {
                row.remove("entrySync");
            } else {
                row.insert("entrySync".into(), json!("pending"));
            }
        }
        if self.p.inventory.get(serial).as_ref() != Some(&row) {
            self.p.inventory.set(serial, row);
        }
        written
    }

    /// What `syncEntries()` has to look at: the rows whose entry was not
    /// written, or every one with a holder.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn owing(&self, every: bool) -> Vec<String> {
        let mut rows = self.p.inventory.entries();
        rows.retain(|(_, row)| {
            !held(row, "holder").is_empty()
                && (every || held(row, "entrySync") == "pending")
        });
        rows.into_iter().map(|(key, _)| key).collect()
    }

    /// `syncEntries()` of one row, as it is now: whether nothing of it is
    /// owed any more.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn sync_one(&self, key: &str) -> bool {
        self.p.inventory.rely_on(key);
        let row = self.p.inventory.get(key);
        let row = row.filter(|row| !held(row, "holder").is_empty());
        row.is_none_or(|row| self.put(key, row))
    }

    fn told_retired(&self, serial: &str, loss: &Loss) {
        let who = &loss.username;
        self.p.signals.credential_changed(&json!({
            "username": who, "credentialType": CREDENTIAL_TYPE,
            "changeType": "delete",
            "initiatingEntity": if loss.by_admin { "admin" } else { "user" },
            "via": loss.via,
            "reasonAdmin": format!(
                "YubiKey OTP {serial} of {who} was reported lost, and its \
                 credential was retired."),
            "reasonUser": "A YubiKey of yours was reported lost, and its \
                           YubiKey OTP was removed.",
        }));
    }

    // -------------------------------------------------------------------
    // THE YK-VAL CLIENTS: an id and an HMAC-SHA1 key.
    // -------------------------------------------------------------------

    /// `addClient()`: its key, given once.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn add_client(
        &self,
        id: &str,
        actor: &Actor,
    ) -> Result<String, Refused> {
        let id = id.trim();
        let digits = (1..=MOST_CLIENT_ID).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_digit());
        let known = digits && self.p.clients.get(id).is_some();
        if !digits || known {
            return Err(refused(
                codes::STS_YUBIOTP_0029,
                if known {
                    "A YK-VAL client with that id already exists."
                } else {
                    "A YK-VAL client id is 1 to 16 digits."
                },
            ));
        }
        let key = sts_crypto::yubiotp::client_key(
            &self.p.env.random_bytes(CLIENT_KEY_BYTES),
        );
        let (secret, sealed) = self
            .sealed(&key, &self.binding("client", id))
            .ok_or_else(|| {
            refused(
                codes::STS_YUBIOTP_0009,
                "The client key could not be sealed, so the client was \
                     not kept.",
            )
        })?;
        self.p.clients.set(
            id,
            json!({ "id": id, "secret": secret, "sealed": sealed,
                    "createdAt": sts_core::time::iso_now() }),
        );
        self.audit(
            "yubiotp.client-add",
            &actor.name,
            id,
            format!("YK-VAL client {id} was created"),
            json!({ "id": id }),
            None,
        );
        Ok(key)
    }

    /// `clientKey()`: `None` for a client nobody made, and for one whose
    /// key does not open.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn client_key(&self, id: &str) -> Option<String> {
        let row = self.p.clients.get(id)?;
        self.opened(&row, self.binding("client", id))
    }

    /// `removeClient()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_client(
        &self,
        id: &str,
        actor: &Actor,
    ) -> Result<(), Refused> {
        if self.p.clients.get(id).is_none() {
            return Err(refused(
                codes::STS_YUBIOTP_0015,
                "No YK-VAL client has that id.",
            ));
        }
        self.p.clients.delete(id);
        self.audit(
            "yubiotp.client-remove",
            &actor.name,
            id,
            format!("YK-VAL client {id} was removed"),
            json!({ "id": id }),
            None,
        );
        Ok(())
    }
}

/// The lost-key retirer: the credential leaves the entry only where it is
/// still that serial's.
pub struct Retirer(pub Arc<YubiKeys>);

impl Retire for Retirer {
    fn label(&self) -> &'static str {
        "Yubico OTP secret"
    }

    fn retire(
        &self,
        token: &Json,
        _credential: &Json,
        loss: &Loss,
    ) -> Result<u64, StillLive> {
        let keys = &self.0;
        let serial = held(token, "serial");
        let gone = keys
            .p
            .credentials
            .remove_yubi_otp(&loss.username, Some(&serial));
        if !gone.ok() {
            // Still live, so its row stays assigned.
            return Err(StillLive {
                code: codes::STS_YUBIOTP_0028,
                why: "The YubiKey OTP credential could not be retired.".into(),
            });
        }
        if !held(&gone.value, "publicId").is_empty() {
            keys.told_retired(&serial, loss);
        }
        if let Some(mut row) = keys.p.inventory.get(&serial) {
            row["status"] = json!("retired");
            row["secret"] = json!("");
            row["sealed"] = json!(false);
            row["retiredAt"] = json!(sts_core::time::iso_now());
            keys.put(&serial, row);
        }
        Ok(0)
    }
}
