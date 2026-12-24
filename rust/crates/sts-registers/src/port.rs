// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PORTS: everything a register reaches that is not itself a register.
//!
//! In Node each register reaches the directory through a SLOT the directory
//! fills at its require (`roles.setDirectory()`, `admin_rbac.setDirectory()`,
//! `group_claims.setDirectory()`, `admin.setDirectoryWriter()`, …, rule 3e),
//! and the settings, the audit log and the other registers through plain
//! requires. Here every one of them is a trait object handed to the
//! register's constructor (rust/DESIGN.md 4.2): the slot's cycle does not
//! exist when the composition root builds in dependency order.
//!
//! The directory's half is written by the directory slice (`sts-directory`)
//! at the same time as this crate, so these traits are the SMALLEST surface
//! each register needs, in the shapes `ldap/ldap_server.js` answers today —
//! a role entry as `{name, dn, attributes}`, a group entry with its resolved
//! `members`, a refusal as `{ok: false, errors, reason}` carrying its code.
//! What the real implementation must provide is each method's doc comment;
//! the replay tests (tests/node_vectors.rs) hold every one to what Node's
//! directory answered.
//!
//! A port answer that Node marks with an error code comes back as a
//! [`Marked`], so the register that hands it up keeps the owner's code,
//! as `errorCodes.codeOf()` does.

use serde_json::{json, Value};
use sts_core::errors::ErrorCode;
pub use sts_directory::AccountLock;

/// A value a port answered, with the code its owner marked on it.
#[derive(Debug, Clone, PartialEq)]
pub struct Marked {
    pub value: Value,
    pub code: Option<ErrorCode>,
}

impl Marked {
    /// An unmarked answer.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn plain(value: Value) -> Marked {
        Marked { value, code: None }
    }
}

/// `config.value(key)`, the five-level resolution in the ambient realm
/// (`sts-core::Settings`, owned by the config slice). The registers read it
/// through this so that a test can hand them the values Node read.
pub trait Settings: Send + Sync {
    /// The effective value of a setting, as JSON.
    fn value(&self, key: &str) -> Value;
}

/// What `roles.js` asks of `ou=roles` (`ldap_server.js`'s hooks).
pub trait RoleDirectory: Send + Sync {
    /// Every role entry of the realm: `{dn, name, attributes, …}`, the
    /// attributes as the store holds them, canonically spelled, each a list.
    fn all_roles(&self) -> Vec<Value>;
    /// Writes (creates or replaces) `cn=<name>,ou=roles`. Node answers
    /// `true`, `false` (the directory is full) or a refusal
    /// `{ok: false, errors, reason}` (a NUL or an operator code in a value).
    fn write_role(&self, name: &str, attributes: &Value) -> Marked;
    /// Deletes the role entry; `false` when there was none.
    fn delete_role(&self, name: &str) -> bool;
    /// Resolves an owner given as a username, a group cn or a DN:
    /// `{kind: 'person'|'group'|'', dn, name}`.
    fn resolve_owner(&self, text: &str) -> Value;
    /// The cn of every group a person is in (both group rules).
    fn groups_of_user(&self, name: &str) -> Vec<String>;
    /// Creates a group when its DN is missing, leaving an existing one alone.
    fn ensure_group(&self, name: &str, options: &Value) -> Value;
    /// `helpers.nameForSubject(subject)`: the username a person's
    /// `urn:uuid:<entryUUID>` is filed under, or "" (one indexed lookup;
    /// the subject resolver `ldap/ldap_server.js` fills). "" by default: a
    /// directory that cannot say leaves the name as given.
    fn name_for_subject(&self, subject: &str) -> String {
        let _ = subject;
        String::new()
    }
    /// Somebody acts by being listed under one of `names` in the role entry
    /// at `dn`: an operation is refused at its end where the role no longer
    /// lists them (`unit::provided()`). Nothing, for a directory that has no
    /// units of work.
    fn act_while_listed(&self, dn: &str, names: &[String]) {
        let _ = (dn, names);
    }
}

/// What the console roster asks of the directory (`ldap_server.js`'s
/// `rosterViewFor(realm)`).
pub trait RosterDirectory: Send + Sync {
    /// `uid=…,ou=users,<base>` of the realm.
    fn users_dn(&self) -> String;
    /// The realm the view is bound to, when it says.
    fn realm_id(&self) -> Option<String>;
    /// `cn=<cn>,ou=groups,<base>`.
    fn group_dn_for(&self, cn: &str) -> String;
    /// `ou=groups,<base>`, the directory's `groupsDn`.
    fn groups_dn(&self) -> String {
        let probe = self.group_dn_for("x");
        probe.strip_prefix("cn=x,").unwrap_or(&probe).to_string()
    }
    /// A group entry with its resolved members, or `null`.
    fn read_group_entry(&self, dn: &str) -> Value;
    /// Writes a group entry: `{ok, created, reason, parent, entry}`.
    /// `claimed` is the roster state the caller holds a claim on, `""` for
    /// none: a write that takes a Security Administrator away needs it, and
    /// is refused `security-roster-claim` with the state as `claimKey`.
    fn write_group_entry(
        &self,
        dn: &str,
        attributes: &Value,
        origin: &str,
        claimed: &str,
    ) -> Value;
    /// A DN in the directory's comparison form.
    fn normalize_dn(&self, dn: &str) -> String;
    /// The person's entry, `{dn, …}`, or `null`.
    fn existing_user_entry(&self, name: &str) -> Value;
    /// Whether a name can be an RDN value without escaping.
    fn name_usable_in_dn(&self, name: &str) -> bool;
    /// A person's console flags (`bootstrapAdministrator`,
    /// `consoleClaimedAt`, `dn`), read with remembered user names.
    fn read_person_flags(&self, name: &str) -> Value;
    /// `groupsOfUser(name)`: `{dn, entryFound, groups: [{dn, cn, rule,
    /// via}]}`, the groups that LIST the person (#1622). What the roster's
    /// READ asks ([`crate::rbac::Rbac::roles_of`]); the writes never do,
    /// so a directory that cannot answer it answers no group.
    fn groups_of_user(&self, name: &str) -> Value {
        let _ = name;
        serde_json::json!({ "groups": [] })
    }
}

/// The audit log (`common/audit.js`): rows written, never read here.
pub trait Audit: Send + Sync {
    /// `audit.audit(row)`.
    fn audit(&self, row: &Value);
    /// `audit.record(row)`.
    fn record(&self, row: &Value);
    /// `audit.failure(code, row)`.
    fn failure(&self, code: ErrorCode, row: &Value);
}

/// What the registers ask of the application register
/// (`common/applications.js`). The register itself is ported in pieces;
/// these are the questions the others put to it.
pub trait Applications: Send + Sync {
    /// `applications.get(identifier)`: the view, or `null`.
    fn get(&self, identifier: &str) -> Value;
    /// `applications.list()`: every application's view.
    fn list(&self) -> Vec<Value>;
    /// `applications.requiredRolesOf(identifier)`.
    fn required_roles_of(&self, identifier: &str) -> Vec<String>;
    /// `applications.roleGatingFor(permissionId)`: `{gated, identifier,
    /// application, baseUri, name, description, id}` or `null`.
    fn role_gating_for(&self, id: &str) -> Value;
    /// `applications.forPermission(permissionId)`: as above without `gated`.
    fn for_permission(&self, id: &str) -> Value;
    /// `applications.forClientId(clientId)`: the view, or `null`.
    fn for_client_id(&self, client_id: &str) -> Value;
    /// `applications.settingFor(identifier, key, config)`: the
    /// application's own override of a setting, else the setting.
    fn setting_for(&self, identifier: &str, key: &str) -> Value;
    /// `applications.updateApplication(identifier, change)`:
    /// `{ok, application}` or a marked refusal.
    fn update_application(&self, identifier: &str, change: &Value) -> Marked;
    /// `applications.isInternalIdentifier(identifier)`.
    fn is_internal_identifier(&self, identifier: &str) -> bool;
    /// `applications.ownerProtected(identifier)`.
    fn owner_protected(&self, identifier: &str) -> bool;
    /// `applications.setOwnerProtected(identifier, flag)`.
    fn set_owner_protected(&self, identifier: &str, flag: bool) -> Marked;
    /// `applications.ownerValues()`: every application's `appOwner` values.
    fn owner_values(&self) -> Vec<Vec<String>>;
    /// Whether any of these, each in the form
    /// [`crate::ownership::dn_key`] gives, is one of them: asked at every
    /// administrator's request, so not of the whole list.
    fn owned_by_any(&self, keys: &[String]) -> bool {
        self.owner_values()
            .iter()
            .flatten()
            .any(|dn| keys.contains(&crate::ownership::dn_key(dn)))
    }
}

/// `mode.js`'s questions the registers ask, in a realm.
pub trait Mode: Send + Sync {
    /// `mode.opensConsoleToAnyone()` in the realm named.
    fn opens_console_to_anyone(&self, realm: &str) -> bool;
    /// `mode.verifiesCredentials()`.
    fn verifies_credentials(&self) -> bool;
    /// `mode.refusesTokenForGoneSubject()`.
    fn refuses_token_for_gone_subject(&self) -> bool;
    /// `mode.requiresEvidenceToClearFactor()`.
    fn requires_evidence_to_clear_factor(&self) -> bool;
}

/// `common/bootstrap_name.ts`: the bootstrap administrator's username.
pub trait BootstrapName: Send + Sync {
    /// `BootstrapName.current()`.
    fn current(&self) -> String;
}

/// `common/credentials.ts`: a person's credentials and account lock, kept
/// on their directory entry (`pwdAccountLockedTime`, the password hash).
/// The password policy — what a password must be, how one is generated —
/// is the policy slice's, behind `set_password` and `generate_password`.
pub trait Credentials: Send + Sync {
    /// `accountDisabledState(name)`: "could not tell" kept apart (#2865).
    fn account_disabled_state(&self, name: &str) -> AccountLock;
    /// `setAccountDisabled(name, disabled, {riscReason})`: `{ok, …}` or a
    /// marked refusal.
    fn set_account_disabled(
        &self,
        name: &str,
        disabled: bool,
        options: &Value,
    ) -> Marked;
    /// `generatePassword(name)`: one the person's policy accepts, or why
    /// none could be made.
    fn generate_password(&self, name: &str) -> Result<String, String>;
    /// `setPassword(name, password, {generated})`: `{ok, errors}`.
    fn set_password(
        &self,
        name: &str,
        password: &str,
        options: &Value,
    ) -> Marked;
    /// `setPasswordResetRequired(name, flag)`.
    fn set_password_reset_required(&self, name: &str, flag: bool) -> Value;
    /// `passwordResetRequired(name)`.
    fn password_reset_required(&self, name: &str) -> bool;
    /// `noteRecovery(name, door)` (#724): a pending recovery written where
    /// the person holds a passkey and the policy holds a recovery to it.
    fn note_recovery(&self, name: &str, door: &str) -> bool;
    /// `recoveryHoldRequired(name)`: whether a recovery must be recorded.
    fn recovery_hold_required(&self, _name: &str) -> bool {
        false
    }
    /// `issuePasswordReset(name)` for an operator: `{ok, token, expiresAt}`
    /// or a marked refusal.
    fn issue_password_reset(&self, _name: &str) -> Marked {
        Marked::plain(json!({"ok": false,
            "errors": ["No password reset link can be issued here."]}))
    }
    /// `removePassword(name)`: `{ok, removed}` or a marked refusal.
    fn remove_password(&self, _name: &str) -> Marked {
        Marked::plain(json!({"ok": false,
            "errors": ["A password cannot be removed here."]}))
    }
    /// `consumePasswordReset(name)`: a link outstanding is withdrawn.
    fn consume_password_reset(&self, _name: &str) -> bool {
        false
    }
    /// `removeTotp(name)` and its like, by the kind a session's factor
    /// has; `id` is a key's.
    fn remove_factor(&self, _name: &str, _kind: &str, _id: &str) -> Removed {
        Removed {
            said: Marked::plain(json!({"ok": false,
                "errors": ["No credential store is installed."]})),
            gone: Value::Null,
        }
    }
    /// `renameKey(name, id, label)`: `{ok, label, previous}` or a marked
    /// refusal.
    fn rename_key(&self, _name: &str, _id: &str, _label: &str) -> Marked {
        Marked::plain(json!({"ok": false,
            "errors": ["No credential store is installed."]}))
    }
    /// `removePrimaryKeys(name)`: `{ok, removed}` or a marked refusal.
    fn remove_primary_keys(&self, name: &str) -> Marked;
    /// `removeSecondFactors(name)`: `{ok, removed}`, or a marked refusal
    /// that says in `removed` what had gone before it.
    fn remove_second_factors(&self, name: &str) -> Marked;
    /// `setMfaRequired(name, required)`.
    fn set_mfa_required(&self, name: &str, required: bool) -> Marked;
    /// `mfaRequirementFor(name)`.
    fn mfa_requirement_for(&self, name: &str) -> Value;
    /// `mechanismsFor(name)`: what the person holds and must hold.
    fn mechanisms_for(&self, name: &str) -> Value;
    /// `createAppPassword(name, {name, doors, createdBy})`: the password is
    /// in the answer, this once.
    fn create_app_password(&self, name: &str, spec: &Value) -> Marked;
    /// `revokeAppPassword(name, id)`.
    fn revoke_app_password(&self, name: &str, id: &str) -> Marked;
    /// `issueActivation(name)`: `{ok, token, expiresAt}` or a marked
    /// refusal.
    fn issue_activation(&self, name: &str) -> Marked;
}

/// A factor taken away: what the store said, and for a key what it was
/// (`credentialType`, `aaguid`, `label`).
#[derive(Debug, Clone, PartialEq)]
pub struct Removed {
    pub said: Marked,
    pub gone: Value,
}

/// `admin_stats.identityKeyOf(name)`: the one key a person is counted
/// under.
pub trait IdentityKeys: Send + Sync {
    fn identity_key_of(&self, name: &str) -> String;
}

/// The sign-out model (`logout/logout.ts`): `terminate(key, selection,
/// options)`, ending everything a person holds.
pub trait Logout: Send + Sync {
    fn terminate(&self, key: &str, selection: &Value, options: &Value)
        -> Value;
    /// `endFactorSessions(name, factor, options)`: `{sessionsEnded,
    /// failed}`.
    fn end_factor_sessions(
        &self,
        _name: &str,
        _factor: &Value,
        _options: &Value,
    ) -> Value {
        json!({"ok": false, "sessionsEnded": 0, "failed": 0})
    }
}

/// The side effects of an account change that are not this register's:
/// `RevokingWrites.note(what)` and the account-disabled mail.
pub trait AccountEffects: Send + Sync {
    /// `RevokingWrites.note(what)`.
    fn note_revoking_write(&self, what: &str);
    /// `mail_uses.accountDisabled(name, why, bySystem)`.
    fn mail_account_disabled(&self, name: &str, why: &str, by_system: bool);
}

/// `ldap_server.js`'s person writer (`admin.setDirectoryWriter()`):
/// `createUser(name, options)`, `{ok, dn, username, typed, invented,
/// entry}` or a marked refusal.
pub trait PersonWriter: Send + Sync {
    fn create_user(&self, name: &str, options: &Value) -> Marked;
    /// `writePseudonyms(entryOrUsername, {op, value, source})`: `{ok,
    /// username, pseudonyms, pending}`, or `{ok: false, code, sentence}`
    /// (`code` empty for nobody). A directory with no writer has nobody.
    fn write_pseudonyms(
        &self,
        who: &str,
        op: &str,
        value: &str,
        source: &str,
    ) -> Value {
        let _ = (who, op, value, source);
        serde_json::json!({ "ok": false, "code": "" })
    }
    /// `mail_transports.addressProblem(text) === ''`: whether a value is
    /// an email address.
    fn is_email(&self, text: &str) -> bool {
        let _ = text;
        false
    }
}

/// `ldap_server.js`'s group writer (`admin.setGroupWriter()`): each act
/// answers `{ok, changed, …}` or a marked refusal.
pub trait GroupWriter: Send + Sync {
    fn create_group(&self, name: &str, options: &Value) -> Marked;
    fn add_group_member(
        &self,
        group: &str,
        member: &str,
        options: &Value,
    ) -> Marked;
    fn set_group_mail(
        &self,
        group: &str,
        mail: &str,
        options: &Value,
    ) -> Marked;
    fn set_group_policy(
        &self,
        group: &str,
        attribute: &str,
        policy: &str,
        options: &Value,
    ) -> Marked;
    fn add_group_owner(
        &self,
        group: &str,
        owner: &str,
        options: &Value,
    ) -> Marked;
    fn remove_group_owner(
        &self,
        group: &str,
        owner: &str,
        options: &Value,
    ) -> Marked;
}

/// What the directory answers about groups for the groups claim and for
/// ownership (`ldap_server.js`).
pub trait GroupDirectory: Send + Sync {
    /// `groupsOfUser(name)`: `{dn, entryFound, groups: [{dn, cn, rule,
    /// via}]}`, the groups that list the person (#1622).
    fn groups_of_user(&self, name: &str) -> Value;
    /// `groupsOwnedBy(dns)`: the groups naming any of them as an owner.
    fn groups_owned_by(&self, dns: &[String]) -> Vec<Value>;
    /// `groupOwnership(name)`: `{dn, cn, owners, ownerProtected}` or null.
    fn group_ownership(&self, name: &str) -> Value;
    /// `setGroupOwnerProtected(name, flag, options)`.
    fn set_group_owner_protected(
        &self,
        name: &str,
        flag: bool,
        options: &Value,
    ) -> Marked;
}

/// Service accounts (`common/service_accounts.ts`) and their policy
/// (`common/service_account_policy.ts`), the policy slice's.
pub trait ServiceAccounts: Send + Sync {
    /// `serviceAccountPolicy.writeRefusal(fields)`: the refusal, or none.
    fn write_refusal(&self, fields: &Value) -> Option<PolicyRefusal>;
    /// `check(body, existing)`.
    fn check(&self, body: &Value, existing: &str) -> Marked;
    /// `set(username, change)`.
    fn set(&self, username: &str, change: &Value) -> Value;
    /// `set(username, change, {caller})`, with the refusal's own code.
    fn set_by(&self, username: &str, change: &Value, caller: &str) -> Marked;
    /// `addOwner(username, owner, {caller})`, or `removeOwner()`.
    fn change_owner(
        &self,
        username: &str,
        owner: &str,
        add: bool,
        caller: &str,
    ) -> Marked;
    /// `setDestination(username, destination, secretName)`.
    fn set_destination(
        &self,
        username: &str,
        destination: &str,
        secret_name: &str,
    ) -> Marked;
    /// Whether its policy keeps a service account out of every browser.
    fn refuses_browser(&self, username: &str) -> bool;
    /// `list()`.
    fn list(&self) -> Vec<Value>;
    /// `of(name)`: `{username, dn, owners, ownerProtected}` or null.
    fn of(&self, name: &str) -> Value;
    /// `setOwnerProtected(name, flag)`.
    fn set_owner_protected(&self, name: &str, flag: bool) -> Marked;
    /// `isServiceAccountName(name)`; `false` where it could not be read.
    fn is_service_account_name(&self, name: &str) -> bool;
    /// Whether any of these DNs, a person's and their groups', owns one:
    /// asked at every administrator's request, so not of the whole list.
    fn owned_by_any(&self, dns: &[String]) -> bool {
        !self.owned_by(dns).is_empty()
    }
    /// The ones any of these DNs owns, each as [`ServiceAccounts::of`] says
    /// it.
    fn owned_by(&self, dns: &[String]) -> Vec<Value> {
        use crate::ownership::dn_key;
        let keys: Vec<String> = dns.iter().map(|dn| dn_key(dn)).collect();
        let mut all = self.list();
        all.retain(|one| {
            let mut owners = one["owners"].as_array().into_iter().flatten();
            owners.any(|o| keys.contains(&dn_key(&crate::js::string(&o["dn"]))))
        });
        all
    }
}

/// `xacml/role_eligibility.ts`: the eligibility policy a dynamic role owns
/// (#1072).
pub trait RolePolicies: Send + Sync {
    /// `setPolicy(role, {document, alfa}, {actor})`: `{ok, policy,
    /// created}` or a marked `{ok: false, why}`.
    fn set_policy(&self, role: &str, source: &Value, actor: &str) -> Marked;
    /// `removePolicy(role, policy, {actor})`: only a policy that role owns.
    fn remove_policy(&self, role: &str, policy: &str, actor: &str) -> bool;
}

/// `ssf/account_signals.ts`: the CAEP and RISC signals of a credential
/// change.
pub trait AccountSignals: Send + Sync {
    fn credential_changed(&self, change: &Value);
    /// RISC's account-credential-change-required.
    fn credential_change_required(&self, change: &Value);
    /// RISC's recovery-information-changed.
    fn recovery_information_changed(&self, change: &Value);
    /// RISC's recovery-activated.
    fn recovery_activated(&self, change: &Value);
    /// RISC's credential-compromise.
    fn credential_compromised(&self, change: &Value);
}

/// What other protocols hold in a person's name and give up when the person
/// is gone.
pub trait Approvals: Send + Sync {
    /// `gnap_signals.forgetApprover(name)`, in the ambient realm. It is
    /// asked with the directory's lock released and inside the act that
    /// deleted the person, and may take neither that lock nor the
    /// management API's turn.
    fn forget_approver(&self, name: &str);
}

/// `AdminActions.mailedLink(kind, who, token, body, actor, via)`: an
/// activation or reset link mailed, `{ok, mailedTo}` / `{ok: false,
/// errors}`, or null with no mail channel.
pub trait LinkMailer: Send + Sync {
    fn mailed_link(
        &self,
        kind: &str,
        who: &str,
        token: &str,
        body: &Value,
        actor: &str,
        via: &str,
    ) -> Value;
}

/// `common/scope_policy.ts`'s questions ownership asks.
pub trait ScopePolicy: Send + Sync {
    fn protected_scopes(&self) -> Vec<String>;
    fn declared_scopes(&self, identifier: &str) -> Vec<String>;
    fn delegated_permission_scopes(&self, identifier: &str) -> Vec<String>;
}

/// A refusal a policy decided before a write: its code and its sentence.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRefusal {
    pub code: ErrorCode,
    pub message: String,
}

/// The claim tables of `common/admin_stats.js` the groups claim reads.
pub trait ClaimTables: Send + Sync {
    /// `RESERVED_JWT_CLAIMS`: the names this service sets itself.
    fn reserved_jwt_claims(&self) -> Vec<String>;
    /// `CLAIM_SET_IDS`.
    fn claim_set_ids(&self) -> Vec<String>;
    /// `DEFAULT_SAML11_NAMESPACE`.
    fn default_saml11_namespace(&self) -> String;
}

/// The console roster's question role permissions ask
/// (`admin_rbac.rolesOf(name, realm)`): `{read, write, security,
/// claimPending, …}`, or null when it cannot be read. [`crate::rbac`]
/// ports the roster's writes; its reads are the API slice's.
pub trait RosterRoles: Send + Sync {
    fn roles_of(&self, name: &str, realm: &str) -> Value;
}

/// `ownership.ownsAnything(name)`, which [`crate::ownership::Ownership`]
/// answers.
pub trait OwnsAnything: Send + Sync {
    fn owns_anything(&self, name: &str) -> bool;
}

/// One scope's verdict from the issuance gate.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeVerdict {
    pub scope: String,
    /// `keep`, `drop` or `refuse`.
    pub verdict: String,
    pub code: Option<ErrorCode>,
}

/// `common/issuance_gate.js`'s `checkScopes(request)`: the per-scope
/// `issue-scope` verdicts (rule 3bs), decided by the XACML policy when the
/// XACML family is loaded and by the built-in policy otherwise — the
/// policy slice's.
pub trait IssuanceGate: Send + Sync {
    fn check_scopes(&self, request: &Value) -> Vec<ScopeVerdict>;
}

/// `helpers.subjectIsGone(sub)` and `helpers.nameForSubject(sub)`: a
/// token's `sub` resolved to a person (the session slice's).
pub trait Subjects: Send + Sync {
    fn subject_is_gone(&self, sub: &str) -> bool;
    fn name_for_subject(&self, sub: &str) -> String;
}
