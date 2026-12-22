// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The outbound client (`scim/scim_client.ts`): this realm's people and
//! groups, kept the same at a service provider.
//!
//! | Module | What of it |
//! |---|---|
//! | [`rules`] | `scim_client_rules.ts`, and what is wrong with a definition |
//! | [`outbound`] | the resource an entry is sent as |
//! | [`scope`] | who is sent, and who never is |
//! | [`pause`] | a failing service provider's queue, held and tried again |
//! | [`provider`] | the requests: authentication, discovery, lookups |
//! | [`send`] | one queued delivery, whole |
//! | [`reconcile`] | everything compared, and a directory change queued |
//!
//! **NOBODY WHO ADMINISTERS THE REALM IS SENT, AND NOTHING TURNS THAT OFF**
//! ([`scope`]). Where the roster cannot be read the answer is that nobody
//! knows, and nothing is sent until somebody does.
//!
//! **EVERY CALL GOES THROUGH A TRAIT**, [`Channels`]: a name is resolved,
//! its addresses are vetted and one of them is dialled there, over verified
//! TLS. Nothing here opens a socket, starts a timer or waits.
//!
//! **A ROW IS ONE SENDER'S AT A TIME.** The queue that calls
//! [`send::Provisioner::deliver`] claims the row first, as every outbound
//! queue does, so a link has one writer. What several rows share — a
//! client's pause — is changed by compare-and-set.
//!
//! **A SERVICE OF ONE CELL.** Which cell pushes a person who is homed
//! elsewhere, and a group whose members several cells push, are not here; a
//! service deployed as cells may not deliver through this module.

pub mod outbound;
pub mod pause;
pub mod provider;
pub mod reconcile;
pub mod rules;
pub mod scope;
pub mod send;

use std::fmt;

use indexmap::IndexMap;
use sts_core::errors::ErrorCode;

use pause::Pause;

/// What a delivery is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum What {
    User,
    Group,
}

impl What {
    // A hot path: a name, several times per delivery.
    /// `User` or `Group`.
    pub fn as_str(self) -> &'static str {
        match self {
            What::User => "User",
            What::Group => "Group",
        }
    }
}

/// A definition, as `rowOf()` reads it from the application's entry. The
/// members an administrator types are kept as they were typed, so that
/// [`rules::problems`] can say what is wrong with one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Client {
    pub identifier: String,
    pub enabled: bool,
    pub base_url: String,
    /// `basic`, `oauth2` or `none`.
    pub auth_method: String,
    pub username: String,
    pub password_set: bool,
    pub token_endpoint: String,
    pub oauth_client_id: String,
    pub oauth_client_secret_set: bool,
    /// `client_secret_basic` or `client_secret_post`.
    pub oauth_client_auth: String,
    pub oauth_scope: String,
    pub oauth_resource: String,
    /// `none`, `issued` or `uploaded`.
    pub tls_source: String,
    pub tls_certificate: String,
    pub tls_private_key_set: bool,
    /// `all`, `groups` or `filter`.
    pub scope_mode: String,
    pub scope_groups: Vec<String>,
    pub scope_filter: String,
    /// `none`, `selected`, `member-groups` or `all`.
    pub group_mode: String,
    pub groups: Vec<String>,
    /// `deactivate` or `delete`.
    pub deprovision: String,
    pub reconcile_minutes: String,
    pub max_requests_per_second: String,
}

/// A queued delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub client: String,
    pub what: What,
    pub uuid: String,
    pub name: String,
}

impl Row {
    /// `rowId()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn id(&self) -> String {
        format!("{}|{}|{}", self.client, self.what.as_str(), self.uuid)
    }
}

/// How many values a member was sent with, for the one that clears it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owned {
    One,
    Many,
}

/// What is known of an entry's resource at the service provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Remote {
    pub remote_id: String,
    pub etag: String,
    /// It was deactivated there.
    pub inactive: bool,
    pub dn: String,
    pub name: String,
    /// The members this service sent, so that one it stops sending is
    /// cleared.
    pub owned: IndexMap<String, Owned>,
    /// A group's members this service put there.
    pub members: Vec<String>,
}

/// Why somebody or some group is not sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// The realm's bootstrap administrator.
    Bootstrap(Vec<String>),
    /// Holds these console roles.
    ConsoleRole(Vec<String>),
    /// A group that confers this role.
    RoleGroup(String),
    /// It could not be read.
    NotKnown,
}

/// The store. **Every method is for one realm.**
pub trait ClientStore: Send + Sync {
    fn client(&self, identifier: &str) -> Option<Client>;
    fn clients(&self) -> Vec<Client>;

    fn link(&self, client: &str, what: What, uuid: &str) -> Option<Remote>;
    /// Writes a link, or takes it away.
    fn set_link(
        &self,
        client: &str,
        what: What,
        uuid: &str,
        link: Option<Remote>,
    );
    /// Every link of a client: the entry's id, and the link.
    fn links(&self, client: &str, what: What) -> Vec<(String, Remote)>;

    fn pause(&self, client: &str) -> Pause;
    /// Writes a client's pause if it is still `read`: ONE compare-and-set.
    /// Whether it was written.
    fn swap_pause(&self, client: &str, read: &Pause, next: &Pause) -> bool;

    /// Why one is kept out, and the name it was kept out under.
    fn kept(
        &self,
        client: &str,
        what: What,
        uuid: &str,
    ) -> Option<(String, Kept)>;
    fn set_kept(&self, row: &Row, kept: Option<Kept>);
    /// Everything kept out of a client.
    fn all_kept(&self, client: &str) -> Vec<Row>;

    fn reconciled(&self, client: &str, at: i64, how: &reconcile::Reconciled);
    fn reconciled_at(&self, client: &str) -> i64;
}

/// The queue the deliveries wait in (`cluster/outbound_delivery.ts`).
pub trait Queue: Send + Sync {
    /// Queues one, or notes on the one that is there that the entry changed
    /// again. Part of the caller's unit of work: what is queued by a change
    /// that is not kept is not sent.
    fn enqueue(&self, row: Row);
    /// Whether a delivery is waiting to be tried.
    fn is_pending(&self, row_id: &str) -> bool;
}

/// Who administers the realm. An `Err` is that nobody can say, and is never
/// taken as a no.
pub trait Roster: Send + Sync {
    /// `admin_rbac.administers()`: the console roles a person holds, and
    /// `bootstrap` for the realm's bootstrap administrator.
    fn administers(&self, user_name: &str) -> Result<Vec<String>, String>;
    /// The role a group of this name or DN confers.
    fn role_group_of(&self, group: &str) -> Result<Option<String>, String>;
}

/// A client's credentials, opened when a request needs one.
pub trait Secrets: Send + Sync {
    fn password(&self, client: &str) -> String;
    fn oauth_client_secret(&self, client: &str) -> String;
}

/// One HTTP request. Its headers hold a credential, so it prints without
/// them.
#[derive(Clone, PartialEq, Eq)]
pub struct Exchange<'a> {
    pub url: &'a str,
    pub method: &'a str,
    pub headers: &'a [(String, String)],
    pub body: Option<&'a str>,
    /// Whether it is one of the requests the client's rate counts
    /// ([`pause::Pace`]); the wait is after the host is vetted.
    pub paced: bool,
}

impl fmt::Debug for Exchange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("url", &self.url)
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// What was answered, whatever the status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    /// Their names in lower case.
    pub headers: Vec<(String, String)>,
    pub text: String,
}

/// How a request came to no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Not a URL that may be dialled.
    Url,
    Timeout,
    Network,
    /// It could not be made.
    Build,
    /// Something of this service's own could not be read.
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoReply {
    pub how: Failure,
    pub code: Option<ErrorCode>,
    /// What went wrong, with no credential in it.
    pub why: String,
}

/// The way to a service provider, its TLS material read and usable.
pub trait Channel {
    /// Sends one request.
    ///
    /// The implementation resolves the host once, refuses an address this
    /// service may not dial, dials the address it checked, verifies the
    /// server's certificate, follows no redirect, and bounds the time and
    /// the answer (16 MiB).
    fn send(&self, request: &Exchange<'_>) -> Result<Reply, NoReply>;
}

/// `tlsOptions()` and `exchange()`.
pub trait Channels: Send + Sync {
    /// The channel for a client, or why its TLS material is unusable.
    fn open(&self, client: &Client) -> Result<Box<dyn Channel>, String>;
    /// Why nothing that changes the service provider may be sent now: a unit
    /// of work is open, and could be taken back after it was.
    fn held_back(&self, what: &str) -> Option<String>;
}

/// The clock and the randomness.
pub trait Host: Send + Sync {
    fn now_ms(&self) -> i64;
    /// From 0 up to, and not, 1.
    fn random(&self) -> f64;
}

/// One audit row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub action: &'static str,
    /// `success`, `failure` or `refused`.
    pub outcome: &'static str,
    pub code: Option<ErrorCode>,
    pub target: String,
    pub summary: String,
}

/// `common/audit.js`.
pub trait Audit: Send + Sync {
    fn happened(&self, event: &Event);
}

/// The `scimClient.*` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Plain HTTP: `scimClient.allowHttp`, and only where the mode allows
    /// it.
    pub http_allowed: bool,
    pub backoff_ms: i64,
    pub max_backoff_ms: i64,
    pub etag_retries: u32,
    pub page_size: i64,
}
