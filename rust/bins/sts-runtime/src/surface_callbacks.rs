// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A HOSTED SURFACE'S CALLBACK ON ITS OWN CLIENT
//! (`common/oidc_rp.ts`'s `ensureSurfaceCallback()`): the console, the
//! portal and the reports sign in at whatever address the browser reached
//! them at, and the client entry has to name it. Development LEARNS an
//! address, as an observed one, up to `oidcRp.maxRedirectUris`. A pinned
//! `global.publicBaseUrl` is never learnt, and product refuses: a `Host`
//! header anybody can send would otherwise plant a callback on this
//! service's own client.
//!
//! Not ported: a configured cell's console address (#361) and a listener's
//! own base (#1086), which this runtime does not have.

use std::sync::{Arc, OnceLock};

use serde_json::json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::mode::Mode;
use sts_core::realm::RealmRegistry;
use sts_core::settings::Settings;
use sts_directory::{Directory, EntryExt};
use sts_http::Ask;
use sts_registers::applications::ApplicationRegistry;

use crate::family::Door;

/// A surface: its client, its name and where its sign-in comes back to.
struct Surface {
    client: &'static str,
    label: &'static str,
    callback: &'static str,
}

fn surface_of(id: &str) -> Option<Surface> {
    let (client, label, callback) = match id {
        "admin" => ("sts-admin-console", "Admin console", "/admin/callback"),
        "portal" => ("sts-user-portal", "User portal", "/portal/callback"),
        "report" => ("sts-report", "Reports", "/report/callback"),
        _ => return None,
    };
    Some(Surface {
        client,
        label,
        callback,
    })
}

/// The application register a callback is written through.
struct Register {
    door: Door,
    apps: Arc<ApplicationRegistry>,
}

/// What a surface's client entry says of an address.
enum Held {
    Named,
    /// Learnt from a request and never confirmed.
    Observed,
    /// Not there; how many others are.
    Missing(usize),
    /// No such entry in the realm.
    NoClient,
}

pub struct SurfaceCallbacks {
    registry: Arc<RealmRegistry>,
    settings: Arc<Settings>,
    mode: Arc<Mode>,
    register: OnceLock<Register>,
}

impl SurfaceCallbacks {
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(
        registry: Arc<RealmRegistry>,
        settings: Arc<Settings>,
        mode: Arc<Mode>,
    ) -> Arc<Self> {
        Arc::new(SurfaceCallbacks {
            registry,
            settings,
            mode,
            register: OnceLock::new(),
        })
    }

    /// Names the register, once it is made: the surfaces are answered by
    /// the listener, which is built before it.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn over(&self, door: Door, apps: Arc<ApplicationRegistry>) {
        if self.register.set(Register { door, apps }).is_err() {
            tracing::debug!("the surfaces' register was named already");
        }
    }

    fn held(tree: &Directory, r: usize, client: &str, uri: &str) -> Held {
        let base = &tree.realms()[r].base;
        let dn = format!("cn={client},ou=applications,{base}");
        let Some(entry) = tree.get(r, &dn) else {
            return Held::NoClient;
        };
        let uris = entry.values("oauthredirecturi");
        if !uris.iter().any(|one| one == uri) {
            return Held::Missing(uris.len());
        }
        let marks = entry.values("appreturnaddressobserved");
        let mark = format!("oauthRedirectUri {uri}");
        if marks.contains(&mark) {
            return Held::Observed;
        }
        Held::Named
    }

    /// Why the surface cannot be signed in to at this address, or `None`.
    #[tracing::instrument(level = "debug", skip(self, ask))]
    pub fn refused(&self, surface: &str, ask: &Ask<'_>) -> Option<String> {
        let surface = surface_of(surface)?;
        let register = self.register.get()?;
        let prefix = self.registry.current_prefix();
        let https = self.settings.value_of("global.https").as_bool();
        let uri = format!(
            "{}{}",
            sts_authn_api::router::base_of(
                &self.settings,
                ask.headers,
                https,
                &prefix,
            ),
            surface.callback
        );
        let look = || {
            let read =
                |t: &Directory, r| Self::held(t, r, surface.client, &uri);
            register.door.read(read).unwrap_or(Held::NoClient)
        };
        let learns = self.mode.accepts_unregistered_addresses();
        let mut held = look();
        if !matches!(held, Held::Named) {
            tokio::task::block_in_place(|| {
                let _turn = register.door.turn();
                register.door.refresh();
            });
            held = look();
        }
        let refuse = |code: ErrorCode, why: String| {
            tracing::warn!(
                "{}oidc_rp: the {} refused to start a sign-in. {why}",
                sts_core::log::tag(code),
                surface.label
            );
            Some(why)
        };
        match held {
            Held::Named => None,
            Held::Observed if learns => None,
            Held::NoClient => refuse(
                codes::STS_AUTHN_0112,
                format!(
                    "the application \"{}\" is not in this realm's registry. \
                     It is seeded at startup (applications.seedInternal) and \
                     something has deleted it, or seeding is off. Recreate \
                     it on /admin/applications, or restart this service.",
                    surface.client
                ),
            ),
            Held::Observed => refuse(
                codes::STS_REG_0049,
                format!(
                    "{uri} is on the oauthRedirectUri of \"{}\", but this \
                     service LEARNT it from a request while the realm was in \
                     development mode and nobody has confirmed it, so in \
                     product mode it is not a registered redirect URI. \
                     Confirm it on that application's page under \
                     /admin/applications, or with POST \
                     /admin-api/applications/confirm-address, if people \
                     really reach this service at that address.",
                    surface.client
                ),
            ),
            Held::Missing(_) if !learns => {
                refuse(codes::STS_AUTHN_0114, self.unknown(&surface, &uri))
            }
            Held::Missing(others) => {
                self.learn(register, &surface, &uri, others);
                None
            }
        }
    }

    fn pinned(&self) -> bool {
        let base = self.settings.value_of("global.publicBaseUrl");
        !base.as_str().trim().is_empty()
    }

    fn unknown(&self, surface: &Surface, uri: &str) -> String {
        let what = if self.pinned() {
            format!(
                "global.publicBaseUrl is set, so add {uri} to that entry's \
                 oauthRedirectUri on /admin/applications or through POST \
                 /admin-api/applications/add."
            )
        } else {
            format!(
                "Set global.publicBaseUrl to the address people reach this \
                 service at, and register its {} on that entry's \
                 oauthRedirectUri.",
                surface.callback
            )
        };
        format!(
            "this service is being reached at an address that is not a \
             redirect URI of \"{}\" ({uri}), and in product mode that entry \
             is not taught new addresses by the requests that arrive at them \
             — an invented Host header would otherwise plant a callback on \
             this service's own client. {what}",
            surface.client
        )
    }

    // Adds the address as an observed one. The sign-in goes ahead whatever
    // comes of it: only an exact match of redirect URIs would miss it.
    fn learn(
        &self,
        register: &Register,
        surface: &Surface,
        uri: &str,
        others: usize,
    ) {
        if self.pinned() {
            tracing::info!(
                "oidc_rp: \"{}\" does not carry the pinned callback {uri}. A \
                 pinned address is never learnt; register it on the entry if \
                 oauth2.rfc9700 is on.",
                surface.client
            );
            return;
        }
        let cap = self.settings.value_of("oidcRp.maxRedirectUris").as_int();
        if others as i64 >= cap {
            tracing::warn!(
                "oidc_rp: \"{}\" already carries {others} redirect URI(s), \
                 the most oidcRp.maxRedirectUris allows ({cap}), so {uri} \
                 was NOT added. Set global.publicBaseUrl rather than raising \
                 the cap.",
                surface.client
            );
            return;
        }
        // Worked out again where another request wrote meanwhile, so two
        // browsers at once leave one value.
        let done = tokio::task::block_in_place(|| {
            register.door.act(
                |dir| {
                    let id = sts_core::realm::current_id();
                    let there = dir.with(|t| {
                        let r = crate::admin_api::LiveDir::realm_index(t, &id)?;
                        let held = Self::held(t, r, surface.client, uri);
                        (!matches!(held, Held::Missing(_))).then_some(())
                    });
                    if there.is_some() {
                        return Ok(());
                    }
                    let answer = register.apps.update_application(
                        surface.client,
                        &json!({
                            "attribute": "oauthRedirectUri", "mode": "add",
                            "value": uri, "observed": true,
                            "actor": format!("the {}", surface.label),
                        }),
                    );
                    if answer.answer["ok"] == json!(true) {
                        return Ok(());
                    }
                    Err(answer.answer["errors"].to_string())
                },
                || "the directory was being written by others".to_string(),
            )
        });
        match done {
            Ok(()) => tracing::info!(
                "oidc_rp: \"{}\" learnt the redirect URI {uri}. Development \
                 mode only; set global.publicBaseUrl to stop it.",
                surface.client
            ),
            Err(why) => tracing::warn!(
                "{}oidc_rp: {uri} could not be added to \"{}\" ({why}).",
                sts_core::log::tag(codes::STS_AUTHN_0115),
                surface.client
            ),
        }
    }
}
