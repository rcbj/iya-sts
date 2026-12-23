// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `scim/scim.ts`'s handlers: what each operation reads, writes and
//! answers.
//!
//! Nothing here can be asked without a [`Caller`], which only
//! [`crate::auth`] makes, from a credential it verified.
//!
//! The calls are synchronous and a write may hash or sign on its way into
//! the directory, so the runtime runs a request on its blocking pool (D22).

use std::cell::RefCell;
use std::sync::Arc;

use serde_json::{json, Map, Value};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_directory::{Attributes, DomainMap, Entry, FromOptions};

use crate::auth::Caller;
use crate::bounds;
use crate::error::{ScimError, ScimType, Thrown};
use crate::filter::user_names;
use crate::instance::Instance;
use crate::js;
use crate::list::{self, Params, Query, Search};
use crate::map::{self, GroupRef, Locations, MemberRef};
use crate::patch::{self, Patch};
use crate::realm_schema::{apply_to, RealmAttributes, RealmSchema, Verb};
use crate::schema::{custom_schema, Direction, ResourceKind};
use crate::store::{
    as_one, Audit, Authority, Configuration, Create, DeleteRefused, Directory,
    Done, FederationLinks, GroupEntry, NewPerson, NotHeld, PersonPolicy,
    Settings, Still, WriteRefused, Writing,
};

/// The name no person may have, so that a negative test has something to
/// fail on.
pub const REFUSED_USER_NAME: &str = "invalid";

const OWN_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:iya-sts:2.0:User";
const ENTERPRISE_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

// How often a change is worked out again when somebody else's came first.
// Each time, somebody's did.
const ATTEMPTS: usize = 64;

/// What the service rests on.
#[derive(Clone)]
pub struct Deps {
    pub directory: Arc<dyn Directory>,
    pub attributes: Arc<dyn RealmAttributes>,
    pub policy: Arc<dyn PersonPolicy>,
    pub links: Arc<dyn FederationLinks>,
    pub authority: Arc<dyn Authority>,
    pub audit: Arc<dyn Audit>,
    pub configuration: Arc<dyn Configuration>,
}

/// The verb a request arrived by. What a member left out means depends on
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    // A hot path: a name.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

/// A request, as far as an operation reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    /// This service's address in the request's realm, with no `/` at its
    /// end.
    pub base: String,
    /// The query, its names and values decoded.
    pub query: Vec<(String, String)>,
    pub body: String,
}

/// The outcome of an operation that did not refuse.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub status: u16,
    pub body: Option<Value>,
    pub location: Option<String>,
}

impl Outcome {
    // A hot path: builds a value, so no span.
    /// A document, 200.
    pub fn ok(body: Value) -> Outcome {
        Outcome {
            status: 200,
            body: Some(body),
            location: None,
        }
    }

    fn nothing() -> Outcome {
        Outcome {
            status: 204,
            body: None,
            location: None,
        }
    }
}

// Why a write stopped: for good, or because somebody else's came first.
enum Stop {
    For(Thrown),
    Changed,
}

impl From<Thrown> for Stop {
    fn from(e: Thrown) -> Stop {
        Stop::For(e)
    }
}

impl From<ScimError> for Stop {
    fn from(e: ScimError) -> Stop {
        Stop::For(e.into())
    }
}

fn refuse(
    code: ErrorCode,
    status: u16,
    kind: Option<ScimType>,
    detail: impl Into<String>,
) -> ScimError {
    ScimError::new(status, kind, detail).coded(code)
}

fn invalid(code: ErrorCode, detail: impl Into<String>) -> ScimError {
    refuse(code, 400, Some(ScimType::InvalidValue), detail)
}

fn unsaid() -> Thrown {
    Thrown::Type("The entry could not be read back.".to_string())
}

fn text_of(value: Option<&Value>) -> String {
    let said = value.filter(|v| js::truthy(v)).map(js::string);
    js::trim(&said.unwrap_or_default()).to_string()
}

/// One request's work: the service, the request and who made it.
pub(crate) struct Work<'r> {
    pub(crate) deps: &'r Deps,
    pub(crate) request: &'r Request,
    pub(crate) caller: &'r Caller,
    pub(crate) settings: Settings,
    pub(crate) realm: RealmSchema,
    // The body as it was sent, where a PUT asks what it left out.
    raw: Option<Value>,
}

impl<'r> Work<'r> {
    // A hot path: once per request, inside the operation's own span.
    pub(crate) fn new(
        deps: &'r Deps,
        request: &'r Request,
        caller: &'r Caller,
    ) -> Work<'r> {
        Work {
            deps,
            request,
            caller,
            settings: deps.configuration.settings(),
            realm: RealmSchema::read(deps.attributes.as_ref()),
            raw: None,
        }
    }

    fn directory(&self) -> &dyn Directory {
        self.deps.directory.as_ref()
    }

    fn locations(&self) -> Locations {
        let base = &self.request.base;
        Locations {
            users: format!("{base}/scim/v2/Users/"),
            groups: format!("{base}/scim/v2/Groups/"),
        }
    }

    // A hot path: once per request, inside the operation's own span.
    pub(crate) fn body(&self) -> Result<Option<Value>, Thrown> {
        Ok(bounds::read_body(&self.request.body)?)
    }

    // A hot path, as `body()`.
    pub(crate) fn params(&self) -> Result<Params, Thrown> {
        Params::from_query(&self.request.query, self.settings.max_results)
    }

    // -- who may -----------------------------------------------------------

    // `securityRefusal()`: what only a Security Administrator may do.
    fn security(&self, what: &str) -> Result<(), ScimError> {
        let name = self.caller.principal();
        let authority = &self.deps.authority;
        let holds = if self.caller.is_client() {
            authority.application_holds_security(name)
        } else {
            authority.holds_security(name)
        };
        let holds = holds.unwrap_or_else(|e| {
            tracing::debug!("Caught in security(): {e}");
            false
        });
        if holds {
            return Ok(());
        }
        tracing::info!(
            "scim: refusing {name}: {what} is a Security Administrator's \
             change."
        );
        Err(refuse(
            codes::STS_SCIM_0086,
            403,
            None,
            format!(
                "Only a Security Administrator may {what}. \"{name}\" does \
                 not hold SECURITY_ADMIN: a person is granted it on \
                 /admin/rbac, an application is made a member of the role \
                 on /admin/roles."
            ),
        ))
    }

    // `administratorRefusal()`.
    fn administrator(&self, what: &str) -> ScimError {
        tracing::info!(
            "{}scim: refusing {}: {what} (scim.protectAdministrators).",
            tag(codes::STS_SCIM_0091),
            self.caller.principal()
        );
        refuse(
            codes::STS_SCIM_0091,
            403,
            None,
            format!(
                "This realm does not let SCIM {what}: administrators and \
                 the groups that confer this service's roles are managed on \
                 the console, /admin-api or LDAP, never over SCIM \
                 (scim.protectAdministrators)."
            ),
        )
    }

    // `protectedRefusal()`.
    fn protected(&self, why: &str) -> ScimError {
        refuse(
            codes::STS_SCIM_0093,
            403,
            None,
            format!(
                "{} Make \"{}\" a member of ADMIN_WRITE on /admin/roles \
                 (POST /admin-api/roles/add-member), or leave the field out.",
                if why.is_empty() {
                    "This change reaches a protected field."
                } else {
                    why
                },
                self.caller.principal()
            ),
        )
    }

    // A question about an entry that cannot be answered is answered yes:
    // the entry is then the one that is protected.
    fn asked(&self, answer: Result<bool, String>) -> bool {
        answer.unwrap_or_else(|e| {
            tracing::debug!("Caught in asked(): {e}");
            true
        })
    }

    fn may_touch_person(
        &self,
        entry: Option<&Entry>,
        protected: &str,
        secured: &str,
    ) -> Result<(), ScimError> {
        let Some(entry) = entry else {
            return Ok(());
        };
        let own = self.directory().user_name_of(entry);
        let shown = if own.is_empty() { &entry.dn } else { &own };
        let authority = &self.deps.authority;
        if self.settings.protect_administrators
            && self.asked(authority.administers(shown))
        {
            return Err(self.administrator(protected));
        }
        if self.asked(authority.holds_security(&own)) {
            self.security(secured)?;
        }
        Ok(())
    }

    fn may_touch_group(
        &self,
        names: &[&str],
        own: &str,
        protected: &str,
        secured: &str,
    ) -> Result<(), ScimError> {
        let confers = |name: &&str| {
            !js::trim(name).is_empty()
                && self.asked(self.deps.authority.confers_role(name))
        };
        if self.settings.protect_administrators && names.iter().any(confers) {
            return Err(self.administrator(protected));
        }
        let wanted = js::trim(&self.settings.security_group).to_lowercase();
        if !wanted.is_empty() && js::trim(own).to_lowercase() == wanted {
            self.security(secured)?;
        }
        Ok(())
    }

    // Whether the caller's own account may still be used: it was when the
    // credential was checked. Node does not ask again. An application's is
    // no account.
    fn may_act(&self) -> Result<(), ScimError> {
        let name = self.caller.principal();
        if self.caller.is_client()
            || !self.asked(self.deps.authority.is_disabled(name))
        {
            return Ok(());
        }
        tracing::info!("scim: refusing {name}: the account is disabled.");
        Err(refuse(
            codes::STS_AUTHN_0200,
            403,
            None,
            format!(
                "The account \"{name}\" was disabled while this request was \
                 being answered. Nothing was written."
            ),
        ))
    }

    // Makes a write that `may` allows, asked again in the act that writes.
    fn allowed<T>(
        &self,
        may: impl Fn() -> Result<(), ScimError>,
        write: impl FnOnce(Still<'_>) -> T,
    ) -> Result<T, ScimError> {
        may()?;
        let refusal = RefCell::new(None);
        let done = write(&|| {
            let now = self.may_act().and_then(|()| may());
            let still = now.is_ok();
            *refusal.borrow_mut() = now.err();
            still
        });
        refusal.into_inner().map_or(Ok(done), Err)
    }

    fn may_change_person(
        &self,
        entry: Option<&Entry>,
    ) -> Result<(), ScimError> {
        self.may_touch_person(
            entry,
            "change the User of an administrator of this realm",
            "change the User of a person who holds the Security \
             Administrator's role",
        )
    }

    fn audit(&self, action: &'static str, target: &str, held: &Attributes) {
        let mut names: Vec<&str> = held.keys().map(String::as_str).collect();
        // By code unit, as a JavaScript sort puts them.
        names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
        self.deps.audit.done(&Done {
            action,
            by: self.caller,
            target,
            attributes: names.join(", "),
        });
    }

    // -- what an entry is --------------------------------------------------

    // `userResourceFor()`.
    fn user_of(&self, entry: &Entry) -> Value {
        let directory = self.directory();
        let at = self.locations();
        let groups: Vec<GroupRef> = directory
            .groups_of(&entry.dn)
            .into_iter()
            .map(|(dn, cn)| GroupRef {
                id: directory.id_of_dn(&dn),
                dn,
                cn,
            })
            .collect();
        let name = directory.user_name_of(entry);
        let mut resource = map::to_scim_user(entry, &groups, &at, &name);
        let Some(out) = resource.as_object_mut() else {
            return resource;
        };
        let links: Vec<Value> = links_of(entry)
            .iter()
            .filter_map(|value| self.deps.links.parse(value))
            .map(|one| {
                json!({
                    "relationship": one.relationship,
                    "issuer": one.issuer,
                    "subject": one.subject,
                })
            })
            .collect();
        if !links.is_empty() {
            let own = out
                .entry(OWN_SCHEMA)
                .or_insert_with(|| Value::Object(Map::new()));
            own["federationLinks"] = Value::Array(links);
        }
        if let Some(custom) = self.realm.to_scim(&entry.attributes) {
            for (name, value) in custom {
                out.insert(format!("{}:{name}", custom_schema()), value);
            }
        }
        let key = format!("{ENTERPRISE_SCHEMA}:manager");
        let manager = out
            .get_mut(&key)
            .filter(|m| m.get("value").is_some_and(js::truthy));
        if let Some(manager) = manager {
            let dn = js::string(&manager["value"]);
            let id = directory.id_of_dn(&dn);
            if directory.person(&dn).is_some() {
                let id = js::encode_uri_component(&id);
                manager["$ref"] = json!(format!("{}{id}", at.users));
            }
            manager["value"] = json!(id);
        }
        resource
    }

    // `groupResourceFor()`.
    fn group_of(&self, group: &GroupEntry) -> Value {
        let members: Vec<MemberRef> = group
            .members
            .iter()
            .map(|m| MemberRef {
                dn: m.dn.clone(),
                id: self.directory().id_of_dn(&m.dn),
                is_group: m.is_group,
                present: m.present,
            })
            .collect();
        map::to_scim_group(&group.entry, &members, &self.locations())
    }

    fn no_person(&self, id: &str) -> ScimError {
        refuse(
            codes::STS_SCIM_0007,
            404,
            None,
            format!(
                "There is no entry at {id} under {}.",
                self.directory().users_dn()
            ),
        )
    }

    // -- reading -----------------------------------------------------------

    // The resource as it is answered, cut to what was asked for.
    fn shown<'s>(
        &'s self,
        kind: ResourceKind,
        resource: &Value,
        query: &Query,
    ) -> Result<Instance<'s>, Thrown> {
        let schema = self.realm.schemas().of(kind);
        Instance::new(schema, resource, Direction::Out, query.cut.as_ref())
            .map_err(|e| Thrown::Scim(e.as_invalid_value()))
    }

    // `userNameLookups()`: the people a filter names, where all it does is
    // name them.
    fn named(&self, query: &Query) -> Option<Vec<Entry>> {
        let directory = self.directory();
        if !directory.is_windowed() {
            return None;
        }
        let names = query.filter.as_ref().and_then(user_names)?;
        let mut seen: Vec<String> = Vec::new();
        let mut out = Vec::new();
        for name in names {
            let found = directory.person_named(&name);
            let Some(entry) = found.and_then(|e| directory.person(&e.dn))
            else {
                continue;
            };
            let key = entry.dn.to_lowercase();
            if !seen.contains(&key) {
                seen.push(key);
                out.push(entry);
            }
        }
        Some(out)
    }

    // Every resource of a type a query keeps, as it is answered.
    fn found<'s>(
        &'s self,
        kind: ResourceKind,
        query: &Query,
    ) -> Result<Vec<Instance<'s>>, Thrown> {
        let all: Vec<Value> = match kind {
            ResourceKind::User => self
                .named(query)
                .unwrap_or_else(|| self.directory().people())
                .iter()
                .map(|e| self.user_of(e))
                .collect(),
            ResourceKind::Group => self
                .directory()
                .groups()
                .iter()
                .map(|g| self.group_of(g))
                .collect(),
        };
        let schema = self.realm.schemas().of(kind);
        list::keep(query.filter.as_ref(), &all, schema)?
            .into_iter()
            .filter_map(|at| all.get(at))
            .map(|one| self.shown(kind, &map::prune(one), query))
            .collect()
    }

    // A hot path: one read, inside the operation's own span.
    pub(crate) fn list(
        &self,
        kind: ResourceKind,
        params: &Params,
    ) -> Result<Outcome, Thrown> {
        let query = Query::many(params)?;
        Ok(Outcome::ok(list::page(self.found(kind, &query)?, &query)))
    }

    // A hot path, as `list()`.
    /// `/.search` at the root: both types at once.
    pub(crate) fn search_all(&self, body: &Value) -> Result<Outcome, Thrown> {
        let params = Params::from_search(body, self.settings.max_results)?;
        let search = Search::new(&params)?;
        let mut found = Vec::new();
        for kind in [ResourceKind::User, ResourceKind::Group] {
            found.extend(search.first_page(self.found(kind, &search.each)?));
        }
        Ok(Outcome::ok(list::page(found, &search.all)))
    }

    // A hot path, as `list()`.
    pub(crate) fn read(
        &self,
        kind: ResourceKind,
        id: &str,
        params: &Params,
    ) -> Result<Outcome, Thrown> {
        let query = Query::one(id, params)?;
        let one = match kind {
            ResourceKind::User => self.user_at(id, &query)?.0,
            ResourceKind::Group => self.group_at(id, &query)?.0,
        };
        Ok(Outcome::ok(one.into_value()))
    }

    fn user_at<'s>(
        &'s self,
        id: &str,
        query: &Query,
    ) -> Result<(Instance<'s>, Entry), Thrown> {
        let entry = self
            .directory()
            .person(id)
            .ok_or_else(|| self.no_person(id))?;
        let resource = self.user_of(&entry);
        Ok((self.shown(ResourceKind::User, &resource, query)?, entry))
    }

    fn group_at<'s>(
        &'s self,
        id: &str,
        query: &Query,
    ) -> Result<(Instance<'s>, GroupEntry), Thrown> {
        let group = self.directory().group(id).ok_or_else(|| {
            refuse(
                codes::STS_SCIM_0013,
                404,
                None,
                format!(
                    "There is no group at {id}. An entry that exists and is \
                     not a group answers the same way: it is not a Group \
                     resource either."
                ),
            )
        })?;
        let resource = self.group_of(&group);
        Ok((self.shown(ResourceKind::Group, &resource, query)?, group))
    }

    // -- writing -----------------------------------------------------------

    // What a write is given, read through the schema.
    fn taken(
        &self,
        kind: ResourceKind,
        id: Option<&str>,
        body: Option<&Value>,
    ) -> Result<Value, Thrown> {
        let verb = if id.is_some() { "PUT" } else { "POST" };
        let syntax = |detail: String| {
            Thrown::scim(400, Some(ScimType::InvalidSyntax), detail)
        };
        let Some(body) = body else {
            return Err(syntax(format!(
                "Missing request body payload for {verb} operation"
            )));
        };
        if !body.is_object() {
            return Err(syntax(format!(
                "Operation {verb} expected request body payload to be \
                 single complex value"
            )));
        }
        let schema = self.realm.schemas().of(kind);
        Instance::new(schema, body, Direction::In, None)
            .map(Instance::into_value)
            .map_err(|e| Thrown::Scim(e.as_invalid_value()))
    }

    fn not_held(why: NotHeld) -> ScimError {
        match why {
            NotHeld::Name(why) => invalid(codes::STS_LDAP_0210, why),
            NotHeld::Store(why) => refuse(codes::STS_LDAP_0093, 500, None, why),
            NotHeld::Taken(why) => refuse(
                codes::STS_LDAP_0092,
                409,
                Some(ScimType::Uniqueness),
                why,
            ),
        }
    }

    // One create of a name at a time, on any node, whatever becomes of it.
    fn holding<T>(
        &self,
        kind: ResourceKind,
        name: &str,
        make: impl FnMut() -> Result<T, Thrown>,
    ) -> Result<T, Thrown> {
        let what = match kind {
            ResourceKind::User => Create::Person(name),
            ResourceKind::Group => Create::Group(name),
        };
        let held = self.directory().hold(what).map_err(Work::not_held)?;
        let made = as_one(self.directory(), make);
        held.settle(made.is_ok());
        made
    }

    // A hot path, as `list()`.
    /// `POST /Users` and `POST /Groups`.
    pub(crate) fn create(&self, kind: ResourceKind) -> Result<Outcome, Thrown> {
        let body = self.body()?;
        let member = match kind {
            ResourceKind::User => "userName",
            ResourceKind::Group => "displayName",
        };
        let name = body
            .as_ref()
            .and_then(|b| b.get(member))
            .map(js::string)
            .unwrap_or_default();
        let made = self.holding(kind, &name, || {
            let query = Query::many(&self.params()?)?;
            self.make(kind, body.as_ref(), &query)
        })?;
        let at = self.locations();
        let prefix = match kind {
            ResourceKind::User => at.users,
            ResourceKind::Group => at.groups,
        };
        // An answer cut to leave the id out still says where it is, as Node
        // spells it.
        let id = made.get("id").map_or("undefined".to_string(), js::string);
        Ok(Outcome {
            status: 201,
            location: Some(format!(
                "{prefix}{}",
                js::encode_uri_component(&id)
            )),
            body: Some(made),
        })
    }

    // A hot path: one create of a Bulk, inside its span.
    /// A create that holds its own name.
    pub(crate) fn create_held(
        &self,
        kind: ResourceKind,
        body: Option<&Value>,
    ) -> Result<Value, Thrown> {
        let query = Query::many(&Params::default())?;
        let data = self.taken(kind, None, body)?;
        let member = match kind {
            ResourceKind::User => "userName",
            ResourceKind::Group => "displayName",
        };
        let name = text_of(data.get(member));
        self.holding(kind, &name, || self.made(kind, &data, &query))
    }

    fn make(
        &self,
        kind: ResourceKind,
        body: Option<&Value>,
        query: &Query,
    ) -> Result<Value, Thrown> {
        let data = self.taken(kind, None, body)?;
        self.made(kind, &data, query)
    }

    fn made(
        &self,
        kind: ResourceKind,
        data: &Value,
        query: &Query,
    ) -> Result<Value, Thrown> {
        let written = match kind {
            ResourceKind::User => self.write_user(None, data),
            ResourceKind::Group => self.write_group(None, "", data),
        };
        let resource = match written {
            Ok(resource) => resource,
            Err(Stop::For(e)) => return Err(e),
            Err(Stop::Changed) => return Err(contended()),
        };
        self.shown(kind, &resource, query).map(Instance::into_value)
    }

    // A hot path, as `list()`.
    /// PUT.
    pub(crate) fn replace(
        &mut self,
        kind: ResourceKind,
        id: &str,
    ) -> Result<Outcome, Thrown> {
        let body = self.body()?;
        let query = Query::one(id, &self.params()?)?;
        self.raw = body.clone();
        self.replaced(kind, id, body.as_ref(), &query)
            .map(Outcome::ok)
    }

    // A hot path: one operation of a Bulk, inside its span.
    pub(crate) fn replaced(
        &self,
        kind: ResourceKind,
        id: &str,
        body: Option<&Value>,
        query: &Query,
    ) -> Result<Value, Thrown> {
        let write = || self.replaced_with(kind, id, body, query);
        as_one(self.directory(), write)
    }

    fn replaced_with(
        &self,
        kind: ResourceKind,
        id: &str,
        body: Option<&Value>,
        query: &Query,
    ) -> Result<Value, Thrown> {
        let data = self.taken(kind, Some(id), body)?;
        for _ in 0..ATTEMPTS {
            let written = match kind {
                ResourceKind::User => {
                    let entry = self.directory().person(id);
                    let entry = entry.ok_or_else(|| self.no_person(id));
                    // The name `invalid` is refused before the id is.
                    self.check_name(&data)?;
                    self.write_user(Some(&entry?), &data)
                }
                ResourceKind::Group => {
                    let group = self.directory().group(id);
                    let group = group.ok_or_else(|| no_group(id))?;
                    self.write_group(Some(&group), id, &data)
                }
            };
            match written {
                Ok(one) => {
                    return self
                        .shown(kind, &one, query)
                        .map(Instance::into_value)
                }
                Err(Stop::For(e)) => return Err(e),
                Err(Stop::Changed) => {}
            }
        }
        Err(contended())
    }

    // A hot path, as `list()`.
    /// PATCH.
    pub(crate) fn modify(
        &self,
        kind: ResourceKind,
        id: &str,
        whole_extensions: bool,
    ) -> Result<Outcome, Thrown> {
        let mut body = self.body()?;
        if whole_extensions {
            let schema = self.realm.schemas().of(kind);
            body = body.map(|b| patch::normalise(schema, b));
        }
        let query = Query::one(id, &self.params()?)?;
        let changed = self.modified(kind, id, body.as_ref(), &query)?;
        Ok(changed.map_or_else(Outcome::nothing, Outcome::ok))
    }

    // A hot path: one operation of a Bulk, inside its span.
    /// What a PATCH left, or nothing where it changed nothing.
    pub(crate) fn modified(
        &self,
        kind: ResourceKind,
        id: &str,
        body: Option<&Value>,
        query: &Query,
    ) -> Result<Option<Value>, Thrown> {
        let write = || self.modified_with(kind, id, body, query);
        as_one(self.directory(), write)
    }

    fn modified_with(
        &self,
        kind: ResourceKind,
        id: &str,
        body: Option<&Value>,
        query: &Query,
    ) -> Result<Option<Value>, Thrown> {
        let patch = Patch::read(body)?;
        for _ in 0..ATTEMPTS {
            // The entry the change is worked out from is the one it is
            // written over.
            let (source, written) = match kind {
                ResourceKind::User => {
                    let (source, entry) = self.user_at(id, query)?;
                    let target = patch.apply(&source)?.into_value();
                    let data = self.taken(kind, Some(id), Some(&target))?;
                    (source, self.write_user(Some(&entry), &data))
                }
                ResourceKind::Group => {
                    let (source, group) = self.group_at(id, query)?;
                    let target = patch.apply(&source)?.into_value();
                    let data = self.taken(kind, Some(id), Some(&target))?;
                    (source, self.write_group(Some(&group), id, &data))
                }
            };
            let written = match written {
                Ok(one) => one,
                Err(Stop::For(e)) => return Err(e),
                Err(Stop::Changed) => continue,
            };
            let out = self.shown(kind, &written, query)?.into_value();
            let schema = self.realm.schemas().of(kind);
            let now = Instance::new(schema, &out, Direction::Both, None)?;
            if !now.differs(&source) {
                return Ok(None);
            }
            return Instance::new(
                schema,
                &now.into_value(),
                Direction::Out,
                query.cut.as_ref(),
            )
            .map(|one| Some(one.into_value()));
        }
        Err(contended())
    }

    fn check_name(&self, data: &Value) -> Result<(), ScimError> {
        let name = text_of(data.get("userName"));
        if name.to_lowercase() != REFUSED_USER_NAME {
            return Ok(());
        }
        Err(invalid(
            codes::STS_SCIM_0008,
            format!(
                "The userName \"{REFUSED_USER_NAME}\" is refused on purpose, \
                 so that a negative test has something to fail on — the same \
                 reserved value the password grant, WS-Trust, the \
                 WS-Federation sign-in screen and every LDAP bind here \
                 refuse. Nothing else about this request was wrong."
            ),
        ))
    }

    // `federationLinksFrom()`: the links a resource gives a person, or
    // nothing where it leaves them alone.
    fn links_from(
        &self,
        data: &Value,
        existing: Option<&Entry>,
    ) -> Result<Option<Vec<String>>, ScimError> {
        let said = |of: Option<&Value>| -> Option<Value> {
            of?.get(OWN_SCHEMA)?.get("federationLinks").cloned()
        };
        let method = self.request.method;
        let asked = match said(Some(data)).filter(|v| !v.is_null()) {
            Some(Value::Array(items)) => items,
            Some(one) => vec![one],
            None => {
                let emptied = said(self.raw.as_ref())
                    .is_some_and(|v| v == Value::Array(Vec::new()));
                let clears = method == Method::Patch
                    || (method == Method::Put && emptied);
                if !clears {
                    let whole = method == Method::Post || existing.is_none();
                    return Ok(whole.then(Vec::new));
                }
                Vec::new()
            }
        };
        let mut out: Vec<String> = Vec::new();
        for one in &asked {
            let value = self
                .deps
                .links
                .resolve(
                    one.get("relationship"),
                    one.get("issuer"),
                    one.get("subject"),
                )
                .map_err(|e| ScimError {
                    code: e.code,
                    ..ScimError::new(400, Some(ScimType::InvalidValue), e.why)
                })?;
            let others: Vec<String> = self
                .deps
                .links
                .holders(&value)
                .into_iter()
                .filter(|(dn, _)| {
                    existing
                        .is_none_or(|e| !self.directory().same_dn(dn, &e.dn))
                })
                .map(|(_, name)| name)
                .collect();
            if !others.is_empty() {
                return Err(refuse(
                    codes::STS_FED_0107,
                    409,
                    Some(ScimType::Uniqueness),
                    format!(
                        "The federation link {value} is already carried by \
                         {}; a partner's subject names one person here.",
                        others.join(", ")
                    ),
                ));
            }
            if !out.contains(&value) {
                out.push(value);
            }
        }
        Ok(Some(out))
    }

    // Takes a create back that is being refused, and answers the refusal.
    fn undo(&self, made: Option<&str>, why: Thrown) -> Thrown {
        if let Some(dn) = made {
            if let Err(e) = self.directory().undo_create(dn) {
                tracing::warn!(
                    "{}scim: a refused create left {dn} behind: {e}.",
                    tag(codes::STS_SCIM_0090)
                );
            }
        }
        why
    }

    fn full(&self) -> String {
        format!(
            "The directory holds its maximum of {} entries \
             (ldap.maxEntries). Nothing was written.",
            self.directory().max_entries()
        )
    }

    // The User ingress handler.
    fn write_user(
        &self,
        existing: Option<&Entry>,
        data: &Value,
    ) -> Result<Value, Stop> {
        self.check_name(data)?;
        let user_name = text_of(data.get("userName"));
        let mut data = data.clone();
        data["userName"] = json!(user_name);
        self.may_change_person(existing)?;
        // A new name for somebody is claimed as a created one is, so that
        // no two nodes give one name to two people.
        let renamed = existing
            .is_some_and(|e| self.directory().user_name_of(e) != user_name);
        let held = if renamed {
            let what = Create::Rename(&user_name);
            Some(self.directory().hold(what).map_err(Work::not_held)?)
        } else {
            None
        };
        let done = self.write_user_held(existing, data, &user_name);
        if let Some(held) = held {
            held.settle(done.is_ok());
        }
        done
    }

    fn write_user_held(
        &self,
        existing: Option<&Entry>,
        data: Value,
        user_name: &str,
    ) -> Result<Value, Stop> {
        let mut links = self.links_from(&data, existing)?;
        let method = self.request.method;
        let (verb, raw) = match (existing, method) {
            (None, _) => (Verb::Create, None),
            (_, Method::Patch) => (Verb::Modify, None),
            (_, Method::Put) => (Verb::Replace, self.raw.as_ref()),
            _ => (Verb::Replace, None),
        };
        let custom = self
            .realm
            .from_scim(&data, verb, raw, self.deps.attributes.as_ref())
            .map_err(|why| invalid(codes::STS_SCIM_0087, why))?;
        let policy = &self.deps.policy;
        let (before, made) = match existing {
            Some(entry) => {
                let clash = self
                    .directory()
                    .person_named(user_name)
                    .filter(|c| !self.directory().same_dn(&c.dn, &entry.dn));
                if let Some(clash) = clash {
                    return Err(refuse(
                        codes::STS_LDAP_0005,
                        409,
                        Some(ScimType::Uniqueness),
                        format!(
                            "There is already a user called \"{user_name}\" \
                             here, at {}. RFC 7643 section 4.1.1 makes \
                             userName unique, and this directory keeps one \
                             entry per person at every door.",
                            clash.dn
                        ),
                    )
                    .into());
                }
                (entry.clone(), None)
            }
            None => {
                let preview = map::from_scim_user(&data, &Attributes::new());
                if preview.errors.is_empty() {
                    let mut whole = Attributes::new();
                    whole
                        .insert("uid".to_string(), vec![user_name.to_string()]);
                    whole.extend(preview.attributes);
                    if let Some(custom) = &custom {
                        apply_to(&mut whole, custom);
                    }
                    policy.derive_common_name(&mut whole);
                    if let Some(why) = policy.create_refusal(user_name, &whole)
                    {
                        return Err(invalid(
                            codes::STS_LDAP_0162,
                            format!(
                                "{why} Over SCIM: userName is uid, \
                                 name.givenName givenName, name.familyName \
                                 sn, displayName cn and emails mail."
                            ),
                        )
                        .into());
                    }
                }
                let person = NewPerson {
                    user_name,
                    invent: self.settings.invent_on_create,
                    by: Some(self.caller),
                };
                let dn = self
                    .allowed(
                        || Ok(()),
                        |still| self.directory().create_person(&person, still),
                    )?
                    .map_err(|e| {
                        let (status, kind) = if e.existing {
                            (409, ScimType::Uniqueness)
                        } else {
                            (400, ScimType::InvalidValue)
                        };
                        refuse(
                            e.code.unwrap_or(codes::STS_SCIM_0009),
                            status,
                            Some(kind),
                            e.errors.join(" "),
                        )
                    })?;
                let Some(entry) = self.directory().person(&dn) else {
                    return Err(self.undo(Some(&dn), unsaid()).into());
                };
                (entry, Some(dn))
            }
        };
        let mut before = before;
        for _ in 0..ATTEMPTS {
            let done = self.write_attributes(
                &before,
                user_name,
                &data,
                links.as_deref(),
                custom.as_ref(),
                made.is_some(),
            );
            match (done, &made) {
                (Ok(held), _) => {
                    let dn = &before.dn;
                    if made.is_some() {
                        if self.settings.invent_on_create {
                            self.directory().invent(dn);
                        }
                    } else {
                        self.audit("user.update", dn, &held);
                    }
                    let entry =
                        self.directory().person(dn).ok_or_else(unsaid)?;
                    return Ok(map::prune(&self.user_of(&entry)));
                }
                (Err(Stop::For(e)), _) => {
                    return Err(self.undo(made.as_deref(), e).into())
                }
                (Err(Stop::Changed), None) => return Err(Stop::Changed),
                // Only this request knows the entry it has just made, and
                // the directory's own bookkeeping may still have changed it.
                (Err(Stop::Changed), Some(dn)) => {
                    let Some(entry) = self.directory().person(dn) else {
                        return Err(self.undo(Some(dn), unsaid()).into());
                    };
                    // Or somebody else was given its federated subject.
                    links = match self.links_from(&data, Some(&entry)) {
                        Ok(links) => links,
                        Err(e) => {
                            return Err(self.undo(Some(dn), e.into()).into())
                        }
                    };
                    before = entry;
                }
            }
        }
        Err(self.undo(made.as_deref(), contended()).into())
    }

    fn write_attributes(
        &self,
        before: &Entry,
        user_name: &str,
        data: &Value,
        links: Option<&[String]>,
        custom: Option<&crate::realm_schema::CustomValues>,
        completes_create: bool,
    ) -> Result<Attributes, Stop> {
        let converted = map::from_scim_user(data, &before.attributes);
        let mut held = converted.attributes;
        let speaks =
            |k: &String| k == "preferredLanguage" || k == "preferredlanguage";
        if completes_create && !held.keys().any(speaks) {
            // What the create made up stands where nobody sent a language.
            let given = ["preferredlanguage", "preferredLanguage"]
                .iter()
                .find_map(|n| before.attributes.get(*n))
                .filter(|v| !v.is_empty());
            if let Some(given) = given {
                held.insert("preferredLanguage".to_string(), given.clone());
            }
        }
        if !converted.errors.is_empty() {
            return Err(invalid(
                codes::STS_SCIM_0010,
                converted.errors.join(" "),
            )
            .into());
        }
        if let Some(custom) = custom {
            apply_to(&mut held, custom);
        }
        let policy = &self.deps.policy;
        let derived_name = policy.derive_common_name(&mut held);
        if !completes_create {
            let taken =
                policy.edit_refusal(user_name, &before.attributes, &held);
            if let Some(why) = taken {
                return Err(invalid(codes::STS_LDAP_0164, why).into());
            }
        }
        if let Some(managers) = held.get_mut("manager") {
            for one in managers {
                *one = self.dn_of(one)?;
            }
        }
        if let Some(links) = links {
            held.retain(|k, _| k.to_lowercase() != "federationlink");
            if !links.is_empty() {
                held.insert("federationLink".to_string(), links.to_vec());
            }
        }
        let writing = Writing {
            by: (!completes_create).then_some(self.caller),
            completes_create,
            derived_name,
        };
        self.allowed(
            || self.may_change_person((!completes_create).then_some(before)),
            |still| {
                self.directory().write_person(before, &held, writing, still)
            },
        )?
        .map_err(|e| self.not_written(&before.dn, e))?;
        Ok(held)
    }

    fn dn_of(&self, id: &str) -> Result<String, Thrown> {
        self.directory()
            .dn_of_id(id)
            .map_err(|why| refuse(codes::STS_SCIM_0020, 500, None, why).into())
    }

    fn not_written(&self, dn: &str, why: WriteRefused) -> Stop {
        let own =
            |code: Option<ErrorCode>| code.unwrap_or(codes::STS_SCIM_0011);
        match why {
            WriteRefused::Changed => return Stop::Changed,
            WriteRefused::Protected(why) => self.protected(&why),
            WriteRefused::Roster(e) => refuse(
                e.code.unwrap_or(codes::STS_ADMIN_1135),
                400,
                Some(ScimType::Mutability),
                e.why,
            ),
            WriteRefused::Full(code) => {
                refuse(own(code), 500, None, self.full())
            }
            WriteRefused::Dangling(code, members) => invalid(
                own(code),
                format!(
                    "Nothing is stored at {}, so it cannot be a member of \
                     this group. A group lists only people, groups and \
                     applications that are there: create them first. Nothing \
                     was written.",
                    members.join(", ")
                ),
            ),
            WriteRefused::Other(e) => invalid(
                own(e.code),
                format!("The entry could not be written at {dn} ({}).", e.why),
            ),
        }
        .into()
    }

    // The Group ingress handler.
    fn write_group(
        &self,
        existing: Option<&GroupEntry>,
        id: &str,
        data: &Value,
    ) -> Result<Value, Stop> {
        let name = text_of(data.get("displayName"));
        let mut data = data.clone();
        let renames = data.get("displayName").is_some();
        if renames {
            data["displayName"] = json!(name);
        }
        let own = existing.map(|g| group_name(&g.entry, id));
        let (names, what): (Vec<&str>, _) = match (existing, &own) {
            (Some(g), Some(own)) => (
                vec![own, &g.entry.dn, if renames { &name } else { "" }],
                "change a group that confers one of this service's roles",
            ),
            _ => (
                vec![&name],
                "create a group that confers one of this service's roles",
            ),
        };
        let may = || {
            self.may_touch_group(
                &names,
                own.as_deref().unwrap_or(&name),
                what,
                "change the Security Administrator's group",
            )
        };
        may()?;
        let nobody = Attributes::new();
        let held = existing.map_or(&nobody, |g| &g.entry.attributes);
        let converted = map::from_scim_group(&data, held);
        if !converted.errors.is_empty() {
            return Err(invalid(
                codes::STS_SCIM_0014,
                converted.errors.join(" "),
            )
            .into());
        }
        let directory = self.directory();
        let taken = |dn: &str| {
            refuse(
                codes::STS_LDAP_0004,
                409,
                Some(ScimType::Uniqueness),
                format!("There is already a group at {dn}."),
            )
        };
        let dn = match existing {
            Some(g) => g.entry.dn.clone(),
            None => {
                if !directory.name_usable_in_dn(&name) {
                    return Err(invalid(codes::STS_LDAP_0046, UNUSABLE).into());
                }
                let dn = directory.group_dn_for(&name);
                if directory.group(&dn).is_some() {
                    return Err(taken(&dn).into());
                }
                dn
            }
        };
        let mut attributes = converted.attributes;
        if let Some(members) = attributes.get_mut("member") {
            for one in members {
                *one = self.dn_of(one)?;
            }
        }
        let read = existing.map(|g| &g.entry);
        let created = self
            .allowed(may, |still| {
                directory.write_group(
                    &dn,
                    read,
                    &attributes,
                    self.caller,
                    still,
                )
            })?
            .map_err(|e| match (e, read) {
                // Somebody made it between the look and the write.
                (WriteRefused::Changed, None) => taken(&dn).into(),
                (e, _) => self.not_written(&dn, e),
            })?;
        let action = if created {
            "group.create"
        } else {
            "group.update"
        };
        self.audit(action, &dn, &attributes);
        let group = directory.group(&dn).ok_or_else(unsaid)?;
        Ok(map::prune(&self.group_of(&group)))
    }

    // A hot path, as `list()`.
    /// DELETE.
    pub(crate) fn delete(
        &self,
        kind: ResourceKind,
        id: &str,
    ) -> Result<Outcome, Thrown> {
        as_one(self.directory(), || self.deleted(kind, id))
    }

    fn deleted(&self, kind: ResourceKind, id: &str) -> Result<Outcome, Thrown> {
        Query::one(id, &Params::default())?;
        for _ in 0..ATTEMPTS {
            let done = match kind {
                ResourceKind::User => self.delete_user(id)?,
                ResourceKind::Group => self.delete_group(id)?,
            };
            match done {
                Ok(()) => return Ok(Outcome::nothing()),
                Err(DeleteRefused::Changed) => {}
                Err(why) => return Err(self.not_deleted(kind, id, why).into()),
            }
        }
        Err(contended())
    }

    fn delete_user(
        &self,
        id: &str,
    ) -> Result<Result<(), DeleteRefused>, ScimError> {
        let entry = self.directory().person(id);
        let entry = entry.as_ref();
        let may = || {
            self.may_touch_person(
                entry,
                "delete the User of an administrator of this realm",
                "delete the User of a person who holds the Security \
                 Administrator's role",
            )
        };
        let done = self.allowed(may, |still| {
            self.directory().delete_person(id, entry, still)
        })?;
        if done.is_ok() {
            self.audit("user.delete", id, &Attributes::new());
        }
        Ok(done)
    }

    fn delete_group(
        &self,
        id: &str,
    ) -> Result<Result<(), DeleteRefused>, ScimError> {
        let group = self.directory().group(id);
        let read = group.as_ref().map(|g| &g.entry);
        let may = || {
            let Some(entry) = read else {
                return Ok(());
            };
            let own = group_name(entry, id);
            self.may_touch_group(
                &[&own, &entry.dn],
                &own,
                "delete a group that confers one of this service's roles",
                "delete the Security Administrator's group",
            )
        };
        let done = self.allowed(may, |still| {
            self.directory().delete_group(id, read, still)
        })?;
        if done.is_ok() {
            self.audit("group.delete", id, &Attributes::new());
        }
        Ok(done)
    }

    fn not_deleted(
        &self,
        kind: ResourceKind,
        id: &str,
        why: DeleteRefused,
    ) -> ScimError {
        let own =
            |code: Option<ErrorCode>| code.unwrap_or(codes::STS_SCIM_0012);
        let user = kind == ResourceKind::User;
        match why {
            DeleteRefused::Changed => contended_error(),
            DeleteRefused::LastSecurityAdministrator(why) => refuse(
                codes::STS_ADMIN_1135,
                400,
                Some(ScimType::Mutability),
                why,
            ),
            DeleteRefused::Bootstrap(code) => refuse(
                own(code),
                403,
                None,
                format!(
                    "The entry at {id} is its realm's bootstrap \
                     administrator (admin.bootstrapUsername), and it cannot \
                     be deleted."
                ),
            ),
            DeleteRefused::NotLeaf(code) => invalid(
                own(code),
                if user {
                    format!(
                        "The entry at {id} has children, and this directory \
                         refuses a delete of anything that is not a leaf \
                         (RFC 4511 section 4.8). Delete what is under it \
                         first."
                    )
                } else {
                    format!(
                        "The entry at {id} has children and this directory \
                         refuses a delete of anything that is not a leaf."
                    )
                },
            ),
            DeleteRefused::Absent(code) if user => ScimError {
                code: Some(own(code)),
                ..self.no_person(id)
            },
            DeleteRefused::Absent(code) => refuse(
                own(code),
                404,
                None,
                format!("There is no group at {id}."),
            ),
        }
    }

    // A hot path, as `list()`.
    /// `meSubject()`: the DN of who asked.
    pub(crate) fn me(&self) -> Result<String, Thrown> {
        let who = self.caller.principal();
        let directory = self.directory();
        directory.find_principal(who).ok_or_else(|| {
            refuse(
                codes::STS_SCIM_0016,
                404,
                None,
                format!(
                    "This request authenticated as \"{who}\", and there is \
                     no entry for them under {} — so the alias resolves to \
                     nothing. That is the ordinary answer for a \
                     client_credentials token or a client certificate, \
                     neither of which has a person behind it: both are good \
                     credentials for provisioning somebody else, and neither \
                     is anybody /Me could be. Create the entry first, or use \
                     /Users.",
                    directory.users_dn()
                ),
            )
            .into()
        })
    }
}

const UNUSABLE: &str = "This displayName carries a character RFC 4514 \
    section 2.4 reserves in a DN (one of , = + < > # ; \" \\). A group here \
    is stored at a its entry's DN, so such a name would produce a group that \
    cannot be read back. Refused rather than escaped, for the reason \
    createUser() refuses the same characters in a username: an `ldapadd` can \
    still create it, with the escaping written out by the client.";

fn no_group(id: &str) -> ScimError {
    refuse(
        codes::STS_SCIM_0013,
        404,
        None,
        format!("There is no group at {id}."),
    )
}

fn contended_error() -> ScimError {
    refuse(
        codes::STS_SCIM_0011,
        409,
        None,
        "The entry changed each time this change was about to be written. \
         Nothing was written: send the request again.",
    )
}

fn contended() -> Thrown {
    contended_error().into()
}

// `groupCnOf()`: a group's own name, or its RDN's.
fn group_name(entry: &Entry, dn: &str) -> String {
    let named = domain_text(entry, "Group", "name").into_iter().next();
    named.unwrap_or_else(|| {
        let rdn = dn.split(',').next().unwrap_or_default();
        rdn.split_once('=').map_or(rdn, |(_, v)| v).to_string()
    })
}

fn links_of(entry: &Entry) -> Vec<String> {
    domain_text(entry, "PersonRecord", "federationLink")
}

fn domain_text(entry: &Entry, class: &str, field: &str) -> Vec<String> {
    let read = DomainMap::default().field_of(
        class,
        field,
        &entry.attributes,
        &FromOptions::default(),
    );
    match read {
        Ok(Some(Value::Array(items))) => items.iter().map(js::string).collect(),
        Ok(Some(one)) => vec![js::string(&one)],
        Ok(None) => Vec::new(),
        Err(e) => {
            tracing::debug!("Caught in domain_text(): {e}");
            Vec::new()
        }
    }
}
