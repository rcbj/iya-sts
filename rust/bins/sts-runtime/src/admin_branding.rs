// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `/admin-api/branding`: a realm's sign-in appearance as an administrator
//! reads and changes it (`mgmt-api/branding_api.ts`), and the store its logo
//! is in. What the appearance IS, and how it is drawn, is
//! `sts_http::branding`.
//!
//! A LOGO IS SERVED TO EVERYBODY, so what is kept is a PNG, a JPEG or a WebP
//! by its own bytes, of a bounded size, passed by the operator's scanner
//! where there is one, and without its metadata.

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Map, Value as Json};
use sts_core::errors::{codes, ErrorCode};
use sts_core::realm::{self, RealmRegistry};
use sts_core::realm_store::{RealmMap, StoreSpec};
use sts_core::settings::{SettingValue, Settings, WriteRule};
use sts_http::branding::{
    colour, contrast, logo_url, Branding, Logo, LogoStore, Palette,
    AA_CONTRAST, LAYOUTS, PREVIEW_PATH,
};
use sts_http::image_metadata::{sniff, stripped};
use sts_mgmt_api::families::Asked;
use sts_mgmt_api::router::InTurn;
use sts_mgmt_api::setup::{Answered, Later};

use super::AdminParts;
use crate::malware::MalwareScan;

/// The store's one row.
const LOGO: &str = "logo";
const PAGE: &str = "/admin/sign-in-appearance";
/// The logo's bounds in pixels, each side.
const SIDES: std::ops::RangeInclusive<u32> = 16..=2048;

/// The realms' logos: `{ type, data (base64), sha256, width, height, bytes,
/// updatedAt, updatedBy }`. Not sealed: a logo is public.
#[derive(Clone)]
struct Assets(RealmMap<Json>);

fn text<'a>(row: &'a Json, member: &str) -> &'a str {
    row[member].as_str().unwrap_or("")
}

impl LogoStore for Assets {
    fn logo(&self) -> Option<Logo> {
        let row = self.0.get(LOGO)?;
        match STANDARD.decode(text(&row, "data")) {
            Ok(bytes) => Some(Logo {
                content_type: text(&row, "type").to_string(),
                bytes,
                sha256: text(&row, "sha256").to_string(),
            }),
            Err(e) => {
                tracing::warn!("branding: the logo cannot be read: {e}");
                None
            }
        }
    }

    // Asked for every page a realm draws: the row is looked at where it is,
    // and never copied.
    fn digest(&self) -> Option<String> {
        let mut found = None;
        self.0.in_realm(&realm::current_id()).pick(|key, row| {
            if key == LOGO && !text(row, "data").is_empty() {
                found = Some(text(row, "sha256").to_string());
            }
            false
        });
        found
    }
}

/// `branding.logoAlt` is not emptied while there is a logo a screen reader
/// reads it for.
struct AltRule(Assets);

impl WriteRule for AltRule {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let emptied =
            key == "branding.logoAlt" && parsed.as_str().trim().is_empty();
        if !emptied || self.0.digest().is_none() {
            return None;
        }
        Some((
            "\"branding.logoAlt\" cannot be emptied while this realm has a \
             sign-in logo: a screen reader reads it in the logo's place. \
             Remove the logo first."
                .to_string(),
            codes::STS_AUTHN_0548,
        ))
    }
}

/// `testMalwareScanning`: whether the scanner flags the test file.
#[tracing::instrument(level = "debug", skip_all)]
pub async fn scanner_test(malware: &MalwareScan, asked: &Later) -> Answered {
    let mut tested = Err(String::new());
    let test = sts_core::unit::outside(async {
        let test = Box::pin(async { tested = malware.test().await });
        match &asked.turn {
            Some(InTurn(turn)) => turn.aside(test).await,
            None => test.await,
        }
    });
    if let Err(why) = test.await {
        return refused(503, why.code, why.to_string());
    }
    match tested {
        Ok(()) => Answered::ok(json!({
            "ok": true, "message": "The service flagged the EICAR test file, \
                                    so it is scanning.",
        })),
        Err(why) => Answered::refused(codes::STS_CORE_0169, vec![why]),
    }
}

/// Sign-in appearance, as `/admin-api` answers it.
pub struct Appearance {
    settings: Arc<Settings>,
    registry: Arc<RealmRegistry>,
    audit: Arc<sts_audit::AuditLog>,
    branding: Arc<Branding>,
    assets: Assets,
    pub malware: Arc<MalwareScan>,
}

/// `describeLogo()`.
fn described(row: &Json) -> Json {
    let at = row["updatedAt"].as_i64().unwrap_or(0);
    let at = chrono::DateTime::from_timestamp_millis(at).unwrap_or_default();
    json!({
        "type": row["type"], "width": row["width"], "height": row["height"],
        "bytes": row["bytes"], "sha256": row["sha256"],
        "url": logo_url(text(row, "sha256")),
        "updatedAt": sts_core::time::iso(at),
        "updatedBy": text(row, "updatedBy"),
    })
}

/// A palette's colours, its derived tones, and how they read.
fn drawn(palette: &Palette) -> Json {
    let one = |name: &str| colour(palette, name).to_string();
    let ratio = |a: &str, b: &str| {
        let exact = contrast(colour(palette, a), colour(palette, b));
        (exact * 100.0).round() / 100.0
    };
    json!({
        "colours": { "accent": one("accent"), "page": one("page"),
                     "card": one("card"), "text": one("text") },
        "derived": { "onAccent": one("on-accent"), "muted": one("muted"),
                     "faint": one("faint"), "dim": one("dim"),
                     "border": one("border"), "rule": one("rule") },
        "contrast": { "text": ratio("text", "card"),
                      "accent": ratio("accent", "card"),
                      "buttonText": ratio("on-accent", "accent"),
                      "required": AA_CONTRAST },
    })
}

fn refused(status: u16, code: ErrorCode, why: String) -> Answered {
    Answered {
        status,
        ..Answered::refused(code, vec![why])
    }
}

impl Appearance {
    /// Declares the store, before it opens, and gives the sign-in pages
    /// their logos.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn declare(parts: &AdminParts) -> Arc<Appearance> {
        let assets = Assets(RealmMap::new(
            &parts.lifecycle,
            &parts.handles,
            StoreSpec::persisted("branding.assets"),
        ));
        parts.branding.set_logo_store(Arc::new(assets.clone()));
        parts
            .settings
            .add_write_rule(Arc::new(AltRule(assets.clone())));
        Arc::new(Appearance {
            settings: parts.settings.clone(),
            registry: parts.registry.clone(),
            audit: parts.audit.clone(),
            branding: parts.branding.clone(),
            assets,
            malware: Arc::new(MalwareScan::new(
                parts.settings.clone(),
                parts.mode.clone(),
                parts.trust.outbound.clone(),
            )),
        })
    }

    fn setting(&self, key: &str) -> String {
        self.settings.value_of(key).as_str().to_string()
    }

    /// `view()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn view(&self, asked: &Asked<'_>) -> Json {
        let theme = self.branding.theme();
        let prefix = self.registry.current_prefix();
        let mut out = drawn(&theme.colours);
        out["dark"] = drawn(&theme.dark_colours);
        out["layout"] = json!(theme.layout);
        out["layouts"] = json!(LAYOUTS);
        out["displayName"] = json!(theme.display_name);
        out["logoAlt"] = json!(self.setting("branding.logoAlt"));
        out["logoLinkUrl"] = json!(self.setting("branding.logoLinkUrl"));
        let most = self.settings.value_of("branding.logoMaxBytes").as_int();
        out["logoMaxBytes"] = json!(most);
        out["logo"] = Json::Null;
        if let Some(row) = self.assets.0.get(LOGO) {
            let mut logo = described(&row);
            logo["src"] = json!(format!("{prefix}{}", text(&logo, "url")));
            out["logo"] = logo;
        }
        out["customised"] = json!(theme.active);
        out["preview"] = json!(PREVIEW_PATH);
        out["previewUrl"] = json!(format!("{prefix}{PREVIEW_PATH}"));
        out["realm"] = json!(realm::current_id());
        out["settings"] = match asked.setup {
            Some(setup) => setup.page_settings(PAGE),
            None => json!([]),
        };
        out
    }

    /// `saveSettings()`: the appearance's settings, judged together.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn save(&self, asked: &Asked<'_>) -> Answered {
        let Some(setup) = asked.setup else {
            return refused(500, codes::STS_API_0038, "Not here.".to_string());
        };
        let of_page = |key: &str| {
            let name = key.strip_prefix("branding.").unwrap_or("");
            !name.is_empty()
                && name != "logoMaxBytes"
                && name.bytes().all(|b| b.is_ascii_alphabetic())
        };
        let mut batch = Map::new();
        let mut unknown = Vec::new();
        for (key, value) in asked.body.as_object().into_iter().flatten() {
            if key == "action" {
                continue;
            }
            if !of_page(key) {
                unknown.push(key.as_str());
                continue;
            }
            let value = match value {
                Json::Null => String::new(),
                Json::String(text) => text.clone(),
                other => other.to_string(),
            };
            batch.insert(key.clone(), json!(value));
        }
        if !unknown.is_empty() {
            return Answered::refused(
                codes::STS_CORE_0004,
                vec![format!(
                    "Only the sign-in appearance settings are set here, not: \
                     {}.",
                    unknown.join(", ")
                )],
            );
        }
        if let Err(refused) = setup.save_batch(&batch) {
            return refused;
        }
        let saved: Vec<&String> = batch.keys().collect();
        Answered::ok(json!({
            "ok": true, "errors": [], "saved": saved,
            "message": "The sign-in appearance was saved.",
        }))
    }

    /// `removeLogo()`.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn remove_logo(&self, actor: &str) -> Answered {
        let removed = self.assets.0.delete(LOGO);
        if removed {
            self.audited("the logo was removed", actor);
        }
        Answered::ok(json!({
            "ok": true, "errors": [], "removed": removed,
            "message": if removed {
                "The logo was removed."
            } else {
                "This realm has no logo to remove."
            },
        }))
    }

    /// The upload: scanned with nothing held around it, then kept.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn upload(&self, asked: &Later) -> Answered {
        if self.malware.enabled() {
            let mut found = None;
            let scan = sts_core::unit::outside(async {
                let scanned = Box::pin(async {
                    found = self.malware.refusal(&asked.bytes).await;
                });
                match &asked.turn {
                    Some(InTurn(turn)) => turn.aside(scanned).await,
                    None => scanned.await,
                }
            });
            if let Err(why) = scan.await {
                return refused(503, why.code, why.to_string());
            }
            if let Some(why) = found {
                return why.into();
            }
        }
        let alt = asked.query.get("alt").and_then(Json::as_str);
        self.set_logo(&asked.bytes, alt.map(str::trim), &asked.actor)
    }

    /// What an image is, where it is one this service would keep.
    fn fitting(
        &self,
        bytes: &[u8],
    ) -> Result<sts_http::image_metadata::Seen, Answered> {
        if bytes.is_empty() {
            let none = "No image was sent.".to_string();
            return Err(refused(400, codes::STS_AUTHN_0546, none));
        }
        let most = self.settings.value_of("branding.logoMaxBytes").as_int();
        if usize::try_from(most).is_ok_and(|most| bytes.len() > most) {
            return Err(refused(
                413,
                codes::STS_AUTHN_0546,
                format!(
                    "The logo is {} bytes; this service takes at most {most} \
                     (branding.logoMaxBytes).",
                    bytes.len()
                ),
            ));
        }
        let Some(seen) = sniff(bytes) else {
            return Err(refused(
                415,
                codes::STS_AUTHN_0545,
                "The file is not a PNG, a JPEG or a WebP image. Only those \
                 three are accepted, and the bytes decide, not the type the \
                 upload declared."
                    .to_string(),
            ));
        };
        let (width, height) = (seen.width, seen.height);
        if !SIDES.contains(&width) || !SIDES.contains(&height) {
            let are = if width == 0 {
                "could not be read".to_string()
            } else {
                format!("are {width}x{height} pixels")
            };
            return Err(refused(
                400,
                codes::STS_AUTHN_0547,
                format!(
                    "The image's width and height {are}; each must be {} to \
                     {} pixels.",
                    SIDES.start(),
                    SIDES.end()
                ),
            ));
        }
        Ok(seen)
    }

    /// `setLogo()`.
    fn set_logo(
        &self,
        bytes: &[u8],
        alt: Option<&str>,
        actor: &str,
    ) -> Answered {
        let seen = match self.fitting(bytes) {
            Ok(seen) => seen,
            Err(why) => return why,
        };
        let held = self.setting("branding.logoAlt").trim().to_string();
        let alt = alt.filter(|one| !one.is_empty());
        if alt.is_none() && held.is_empty() {
            return refused(
                400,
                codes::STS_AUTHN_0548,
                "A logo needs alternative text (branding.logoAlt), which a \
                 screen reader reads in its place. Send it with the image, \
                 or set it first."
                    .to_string(),
            );
        }
        let cleaned = stripped(bytes, seen.content_type)
            .filter(|cleaned| sniff(cleaned) == Some(seen));
        let Some(cleaned) = cleaned else {
            return refused(
                400,
                codes::STS_AUTHN_0624,
                format!(
                    "The {} image could not be read to its end, so its \
                     metadata could not be removed. A logo is served to \
                     everybody, so it is kept only without it. Save the \
                     image again from an image editor and upload that.",
                    seen.content_type
                ),
            );
        };
        if let Some(alt) = alt.filter(|one| *one != held) {
            let written =
                self.settings.set_override("branding.logoAlt", json!(alt));
            if let Err(why) = written {
                return Answered::refused(why.code, vec![why.problem]);
            }
        }
        let digest = sts_crypto::jws_alg::Hash::Sha256.digest(&cleaned);
        let sha256: String =
            digest.iter().map(|b| format!("{b:02x}")).collect();
        let row = json!({
            "type": seen.content_type,
            "data": STANDARD.encode(&cleaned),
            "sha256": sha256,
            "width": seen.width,
            "height": seen.height,
            "bytes": cleaned.len(),
            "updatedAt": sts_core::time::now_ms_f64() as i64,
            "updatedBy": actor,
        });
        let shown = described(&row);
        self.assets.0.set(LOGO, row);
        self.audited(
            &format!(
                "a {} logo of {}x{} pixels and {} bytes ({} uploaded, its \
                 metadata removed) was uploaded (sha256 {})",
                seen.content_type,
                seen.width,
                seen.height,
                cleaned.len(),
                bytes.len(),
                &sha256[..16]
            ),
            actor,
        );
        Answered::ok(json!({
            "ok": true, "errors": [], "logo": shown,
            "message": "The logo was stored.",
        }))
    }

    fn audited(&self, what: &str, actor: &str) {
        self.audit.audit(&json!({
            "action": "branding.logo", "actor": actor,
            "target": realm::current_id(), "protocol": "console",
            "channel": "http",
            "summary": format!("Sign-in appearance: {what}"),
        }));
    }
}
