// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE POLICY OF A REVERSE PROXY'S ROUTE
//! (`xacml/xacml_pep_route_policies.ts`): the one it chooses, or the one
//! generated for its simple or public choice. A generated policy denies what
//! it does not name, is never the repository's root, and is written over
//! nothing that was not generated for the same route.

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_pdp::js;
use sts_pdp::ports::Asked;
use sts_pdp::store::{Changing, PolicyRow, Refused, Snapshot, WriteOptions};
use sts_xacml::xml::write_policy;
use url::Url;

use super::ports::PepRegisters;
use super::proxy;
use super::registry::{some, PepRow};
use crate::alfa;

const PROXY_HTTPS_PORT: u64 = 9543;
const ROLE_ATTRIBUTE: &str = "urn:sts:xacml:role";

/// `ownerLabel()`: a cluster's owner starts with `@`.
#[tracing::instrument(level = "debug")]
pub fn owner_label(owner: &str) -> String {
    match owner.strip_prefix('@') {
        Some(cluster) => format!("remote PEP cluster {cluster}"),
        None => format!("remote PEP {owner}"),
    }
}

/// `markOf()`.
/// A hot path, so it carries no span (the logging rule's exemption).
pub fn mark_of(owner: &str, route: &str) -> String {
    format!("{owner}/{route}")
}

/// `defaultResource()`: the URL a route's policy is about where its choice
/// names none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultResource {
    pub resource: String,
    pub base: String,
    pub source: &'static str,
}

impl DefaultResource {
    /// A cluster with no public base URL has none.
    #[tracing::instrument(level = "debug")]
    pub fn none() -> DefaultResource {
        DefaultResource {
            resource: String::new(),
            base: String::new(),
            source: "publicBaseUrl",
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self) -> Json {
        json!({ "resource": self.resource, "base": self.base,
                "source": self.source })
    }
}

fn clean_path(path: &str) -> &str {
    if path.is_empty() || path == "/" {
        "/"
    } else {
        path.trim_end_matches('/')
    }
}

/// `defaultResource()`.
#[tracing::instrument(level = "debug", skip(row))]
pub fn default_resource(
    row: &PepRow,
    public_base_url: &str,
    path: &str,
) -> DefaultResource {
    let given = public_base_url.trim_end_matches('/');
    let (base, source) = if given.is_empty() {
        let port = some(&row.listeners_in_use)
            .and_then(|held| held["listeners"].as_array())
            .and_then(|all| all.iter().find(|one| one["id"] == "proxy-https"))
            .and_then(|one| one["port"].as_u64())
            .filter(|port| *port > 0)
            .unwrap_or(PROXY_HTTPS_PORT);
        let host = [&row.hostname, &row.name]
            .into_iter()
            .find(|one| !one.is_empty())
            .map_or("localhost".to_string(), |one| one.to_lowercase());
        let port = if port == 443 {
            String::new()
        } else {
            format!(":{port}")
        };
        (format!("https://{host}{port}"), "listener")
    } else {
        (given.to_string(), "publicBaseUrl")
    };
    DefaultResource {
        resource: format!("{base}{}", clean_path(path)),
        base,
        source,
    }
}

/// `applicationUrl()`: the application's own home page beside the resource,
/// and whether the two are on different origins.
#[tracing::instrument(level = "debug", skip(registers))]
pub fn application_url(
    registers: &dyn PepRegisters,
    realm: &str,
    application: &str,
    path: &str,
    resource: &str,
) -> Asked<Json> {
    let fields = if application.is_empty() {
        None
    } else {
        registers.fields(realm, application)?
    };
    let held = fields.and_then(|mut fields| fields.remove("appHomePageUrl"));
    let first = match &held {
        Some(Json::Array(list)) => js::text(list.first()),
        other => js::text(other.as_ref()),
    };
    let url = js::trim(&first).to_string();
    let home = Url::parse(&url).ok();
    let asked = Url::parse(resource).ok();
    // An address that cannot be read is nobody's, and mismatches nothing.
    let home = home.filter(|_| resource.is_empty() || asked.is_some());
    let suggested = home.as_ref().map_or_else(String::new, |home| {
        format!(
            "{}{}",
            home.origin().ascii_serialization(),
            clean_path(path)
        )
    });
    let mismatch = match (&home, &asked) {
        (Some(home), Some(asked)) => asked.origin() != home.origin(),
        _ => false,
    };
    Ok(json!({ "attribute": "appHomePageUrl", "url": url,
               "resource": suggested, "mismatch": mismatch }))
}

/// One route's choice, read once.
struct Choice<'a> {
    route: &'a Json,
    id: &'a str,
    kind: &'a str,
    policy: &'a str,
    resource: &'a str,
    model: &'a str,
}

impl<'a> Choice<'a> {
    fn of(route: &'a Json) -> Choice<'a> {
        let choice = &route["authorization"];
        let text = |value: &'a Json| value.as_str().unwrap_or_default();
        Choice {
            route,
            id: text(&route["id"]),
            kind: text(&choice["kind"]),
            policy: text(&choice["policy"]),
            resource: text(&choice["resource"]),
            model: text(&choice["actionModel"]),
        }
    }

    // The actions given a role each, in the model's order.
    fn roles(&self) -> Vec<(&str, Vec<String>)> {
        let held = self.route["authorization"]["roles"].as_object();
        held.into_iter()
            .flatten()
            .map(|(action, roles)| (action.as_str(), js::strings(Some(roles))))
            .collect()
    }

    fn methods(&self) -> Vec<String> {
        js::strings(self.route.get("methods"))
    }
}

fn is_withheld(row: &PolicyRow, withheld: &[String]) -> bool {
    row.owned() || withheld.contains(&row.name.to_lowercase())
}

fn refused(code: sts_core::errors::ErrorCode, why: String) -> Refused {
    Refused::new(code, why)
}

/// `routeProblem()`: why the route's choice cannot be decided by.
#[tracing::instrument(level = "debug", skip_all)]
pub fn route_problem(
    registers: &dyn PepRegisters,
    realm: &str,
    now: &Snapshot,
    withheld: &[String],
    route: &Json,
    owner: &str,
) -> Asked<Option<Refused>> {
    let choice = Choice::of(route);
    let (id, policy) = (choice.id, choice.policy);
    let held = now.read(policy);
    if choice.kind == "policy" {
        let which = match held {
            None => "this realm's repository does not hold",
            Some(row) if !row.enabled => "is disabled",
            Some(row) if is_withheld(row, withheld) => {
                "is never sent to a remote PEP (this service's own access, \
                 issuance, risk-response or signal-response policy, or an \
                 application's fine-grained policy)"
            }
            Some(_) => return Ok(None),
        };
        return Ok(Some(refused(
            codes::STS_XACML_0265,
            format!(
                "Route \"{id}\" chooses the policy \"{policy}\", which \
                 {which}, so the PEP would refuse every request on the \
                 route. Choose a policy of the repository, or a simple or \
                 public choice."
            ),
        )));
    }
    if choice.kind == "simple" {
        for (action, roles) in choice.roles() {
            for role in roles {
                if !registers.role_exists(realm, &role)? {
                    return Ok(Some(refused(
                        codes::STS_XACML_0266,
                        format!(
                            "Route \"{id}\" lets the role \"{role}\" \
                             {action}, and this realm has no configured \
                             role of that name. A role must exist (Roles); \
                             the built-in ones describe a request, not a \
                             person, and the PIP never answers them."
                        ),
                    )));
                }
            }
        }
    }
    let mark = mark_of(owner, id);
    let other = held.filter(|row| row.pep_route.as_ref() != Some(&mark));
    Ok(other.map(|row| {
        let whose = row
            .pep_route
            .as_ref()
            .map(|of| format!(" (it is {of}'s)"))
            .unwrap_or_default();
        refused(
            codes::STS_XACML_0267,
            format!(
                "Route \"{id}\"'s generated policy is named \"{policy}\", \
                 and a policy of that name already exists that was not \
                 generated for this route{whose}. It is never overwritten: \
                 choose it as an existing policy, or rename it."
            ),
        )
    }))
}

/// `problem()`: the first route's that has one.
#[tracing::instrument(level = "debug", skip_all)]
pub fn problem(
    registers: &dyn PepRegisters,
    realm: &str,
    now: &Snapshot,
    withheld: &[String],
    document: &Json,
    owner: &str,
) -> Asked<Option<Refused>> {
    for route in proxy::routes(document) {
        let found =
            route_problem(registers, realm, now, withheld, route, owner)?;
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `alfaFor()`: the generated policy, as ALFA.
#[tracing::instrument(level = "debug", skip(route))]
pub fn alfa_for(owner: &str, route: &Json) -> String {
    let choice = Choice::of(route);
    let named;
    let name = if choice.policy.is_empty() {
        named = proxy::generated_policy_name(owner, choice.id);
        &named
    } else {
        choice.policy
    };
    let on = choice.resource;
    let resource = format!("resourceId == anyURI({})", quote(on));
    let methods = choice.methods();
    let any_of = |attribute: &str, values: &[String]| {
        let each: Vec<String> = values
            .iter()
            .map(|one| format!("{attribute} == {}", quote(one)))
            .collect();
        each.join(" or ")
    };
    let mut rules = String::new();
    if !methods.is_empty() && choice.kind == "public" {
        let what = format!(
            "Anyone, signed in or not, may {} {on}.",
            methods.join(", ")
        );
        rules += &format!(
            "        rule permitAnyone {{\n            description = {}\n            \
             permit\n            target clause {resource}\n            \
             target clause {}\n        }}\n",
            quote(&what),
            any_of("actionId", &methods)
        );
    }
    if !methods.is_empty() && choice.kind == "simple" {
        let held = choice.roles();
        for action in proxy::actions_of(choice.model).unwrap_or_default() {
            let Some((_, roles)) = held.iter().find(|(a, _)| a == action)
            else {
                continue;
            };
            let taken: Vec<&str> = methods
                .iter()
                .map(String::as_str)
                .filter(|m| proxy::action_of(choice.model, m) == *action)
                .collect();
            let what = format!(
                "Holders of {} may {action} {on} ({}).",
                roles.join(" or "),
                taken.join(", ")
            );
            let (head, tail) = action.split_at(1);
            rules += &format!(
                "        rule permit{}{tail} {{\n            description = \
                 {}\n            permit\n            target clause \
                 {resource}\n            target clause actionId == {}\n            \
                 target clause {}\n        }}\n",
                head.to_uppercase(),
                quote(&what),
                quote(action),
                any_of("role", roles)
            );
        }
    }
    let denied = if methods.is_empty() {
        "The route allows no method (deny-all): every request is denied."
    } else {
        "Anything not permitted above is denied, so a permit-biased PEP \
         admits nothing this policy does not name."
    };
    rules += &format!(
        "        rule denyEverythingElse {{\n            description = {}\n            \
         deny\n        }}\n",
        quote(denied)
    );
    let what = if choice.kind == "public" {
        "Public: anyone may take the route's methods".to_string()
    } else {
        format!("Simple: {} actions by role", choice.model)
    };
    let description = format!(
        "GENERATED by the reverse-proxy route form for {}, route {} ({}). \
         {what} on {on}. Edit it here, or choose an existing policy on the \
         route to keep a hand-written one: the next save of the route's \
         simple or public choice writes this policy again.",
        owner_label(owner),
        choice.id,
        js::text(route.get("path")),
    );
    let attribute = |name: &str, category: &str, id: &str, kind: &str| {
        format!(
            "    attribute {name} {{\n        category = {category}\n        \
             id = {}\n        type = {kind}\n    }}\n",
            quote(id)
        )
    };
    [
        "namespace pepRoute {\n".to_string(),
        attribute("role", "subjectCat", ROLE_ATTRIBUTE, "string"),
        attribute(
            "resourceId",
            "resourceCat",
            "urn:oasis:names:tc:xacml:1.0:resource:resource-id",
            "anyURI",
        ),
        attribute(
            "actionId",
            "actionCat",
            "urn:oasis:names:tc:xacml:1.0:action:action-id",
            "string",
        ),
        format!(
            "    policy routePolicy {{\n        id = {}\n        version = \
             \"1.0\"\n        description = {}\n        apply \
             firstApplicable\n{rules}    }}\n}}\n",
            quote(&format!("urn:sts:xacml:policy:{name}")),
            quote(&description)
        ),
    ]
    .concat()
}

/// A route's generated policy, compiled and not yet written.
#[derive(Debug, Clone)]
pub struct Generated {
    name: String,
    document: String,
    route: String,
}

/// The policies the routes of a document are decided by, compiled: every one
/// or none, so that a save writes all of them or nothing.
#[tracing::instrument(level = "debug", skip(document))]
pub fn generated(
    owner: &str,
    document: &Json,
) -> Result<Vec<Generated>, Refused> {
    let mut out = Vec::new();
    for route in proxy::routes(document) {
        let choice = Choice::of(route);
        if choice.kind == "policy" {
            continue;
        }
        let policy = alfa::parse(&alfa_for(owner, route)).map_err(|why| {
            refused(
                codes::STS_XACML_0267,
                format!(
                    "The policy generated for route \"{}\" did not compile: \
                     {why}.",
                    choice.id
                ),
            )
        })?;
        out.push(Generated {
            name: choice.policy.to_string(),
            document: write_policy(&policy),
            route: choice.id.to_string(),
        });
    }
    Ok(out)
}

/// `write()` of each: the names of those that were not already so.
#[tracing::instrument(level = "debug", skip_all)]
pub fn write(
    now: &mut Changing<'_>,
    owner: &str,
    policies: &[Generated],
) -> Asked<Result<Vec<String>, Refused>> {
    let mut written = Vec::new();
    for one in policies {
        let rows = now.rows()?;
        let is_there = rows
            .read(&one.name)
            .is_some_and(|row| row.enabled && row.document == one.document);
        if is_there {
            continue;
        }
        let options = WriteOptions {
            is_root: false,
            enabled: Some(true),
            description: format!(
                "Generated for {}, route {}.",
                owner_label(owner),
                one.route
            ),
            pep_route: Some(mark_of(owner, &one.route)),
            ..WriteOptions::default()
        };
        if let Err(r) = now.write(&one.name, &one.document, &options)? {
            return Ok(Err(refused(
                codes::STS_XACML_0267,
                format!(
                    "The policy generated for route \"{}\" was refused by \
                     the repository: {}.",
                    one.route, r.why
                ),
            )));
        }
        written.push(one.name.clone());
    }
    Ok(Ok(written))
}

/// `generatedFor()`.
#[tracing::instrument(level = "debug", skip(now))]
pub fn generated_for<'s>(
    now: &'s Snapshot,
    owner: &str,
    route: &str,
) -> Option<&'s PolicyRow> {
    let mark = mark_of(owner, route);
    now.rows
        .iter()
        .find(|row| row.pep_route.as_ref() == Some(&mark))
}

/// `stateOf()`: the route's policy as the repository has it now.
#[tracing::instrument(level = "debug", skip_all)]
pub fn state_of(
    now: &Snapshot,
    withheld: &[String],
    owner: &str,
    route: &Json,
) -> Json {
    let choice = Choice::of(route);
    let row = now.read(choice.policy);
    let withheld = row.is_some_and(|row| is_withheld(row, withheld));
    let problem = match row {
        None => Some("missing"),
        Some(row) if !row.enabled => Some("disabled"),
        Some(_) if withheld => Some("withheld"),
        Some(_) => None,
    };
    let mark = mark_of(owner, choice.id);
    json!({
        "name": choice.policy, "found": row.is_some(),
        "enabled": row.is_some_and(|row| row.enabled),
        "generated": row.is_some_and(|r| r.pep_route.as_ref() == Some(&mark)),
        "generatedFor": row.and_then(|row| row.pep_route.clone()),
        "withheld": withheld, "problem": problem,
    })
}
