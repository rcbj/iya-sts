// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A realm's sign-in appearance (#717) — a port of `common/branding.ts`:
//! its four colours (`branding.accentColor`, `pageColor`, `cardColor`,
//! `textColor`), the ten quieter tones derived from them and never set,
//! the closed set of layouts, the brand name and the logo, reaching a page
//! as `/web/theme.css` (the custom properties that differ from a realm
//! that set nothing) and as `<html>` attributes the runtime draws from.
//!
//! **CONTRAST BELOW WCAG 2.2 AA IS REFUSED** (D3): [`ContrastRule`] is a
//! settings write rule, so every door that writes a colour — the console,
//! the API, a restored value — refuses a text or accent colour below
//! 4.5:1 against the card (`STS-AUTHN-0544`), and a logo link that is not
//! an absolute https URL (`STS-AUTHN-0551`).
//!
//! **TWO PALETTES (#1324)**: the dark one is what a page takes where the
//! browser asks for a dark colour scheme. Each is judged against its own
//! card, and neither's colours against the other's.
//!
//! The logo is in the realm's persisted store (`branding.assets`), which the
//! composition root holds and gives through [`LogoStore`]; an empty slot
//! holds no logo. `/web/branding/preview` draws pending values, and never a
//! sign-in.

use std::sync::{Arc, RwLock};

use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use serde_json::Value as Json;
use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings, WriteRule};

/// The layouts a realm may choose.
pub const LAYOUTS: &[&str] = &["centered", "split", "banner"];

/// The names a palette's four set colours have, in the settings' order.
const NAMES: [&str; 4] = ["accent", "page", "card", "text"];

/// A palette: its four settings, and the fourteen custom properties as a
/// realm that set nothing has them, in their order.
#[derive(Debug)]
pub struct Scheme {
    /// What a pending value's name starts with (`darkAccent`).
    prefix: &'static str,
    settings: [&'static str; 4],
    frozen: [(&'static str, &'static str); 14],
}

pub static LIGHT: Scheme = Scheme {
    prefix: "",
    settings: [
        "branding.accentColor",
        "branding.pageColor",
        "branding.cardColor",
        "branding.textColor",
    ],
    frozen: [
        ("accent", "#12107c"),
        ("on-accent", "#ffffff"),
        ("page", "#f4f4f7"),
        ("card", "#ffffff"),
        ("text", "#222222"),
        ("muted", "#666666"),
        ("faint", "#777777"),
        ("dim", "#555555"),
        ("border", "#d5d5dd"),
        ("rule", "#eeeeee"),
        ("tint", "#fafafd"),
        ("tint-2", "#f0f0f5"),
        ("bad", "#b00020"),
        ("good", "#0b6b4f"),
    ],
};

pub static DARK: Scheme = Scheme {
    prefix: "dark",
    settings: [
        "branding.darkAccentColor",
        "branding.darkPageColor",
        "branding.darkCardColor",
        "branding.darkTextColor",
    ],
    frozen: [
        ("accent", "#8b93e6"),
        ("on-accent", "#000000"),
        ("page", "#121218"),
        ("card", "#1e1e2a"),
        ("text", "#e8e8f2"),
        ("muted", "#a9a9b4"),
        ("faint", "#9b9ba6"),
        ("dim", "#b8b8c2"),
        ("border", "#444450"),
        ("rule", "#2c2c38"),
        ("tint", "#242430"),
        ("tint-2", "#2c2c38"),
        ("bad", "#ff8a80"),
        ("good", "#69f0ae"),
    ],
};

/// Fourteen colours by custom property name, in order.
pub type Palette = Vec<(&'static str, String)>;

/// One of a palette's colours.
#[tracing::instrument(level = "trace", skip(palette))]
pub fn colour<'a>(palette: &'a Palette, name: &str) -> &'a str {
    let found = palette.iter().find(|(one, _)| *one == name);
    found.map_or("", |(_, value)| value)
}

impl Scheme {
    fn default_of(&self, name: &str) -> &'static str {
        let found = self.frozen.iter().find(|(one, _)| *one == name);
        found.map_or("", |(_, value)| value)
    }

    /// Each of the four: its name, its setting, and what a pending value of
    /// it is called.
    fn each(
        &self,
    ) -> impl Iterator<Item = (&'static str, &'static str, String)> + use<'_>
    {
        NAMES.into_iter().zip(self.settings).map(|(name, setting)| {
            let asked = match name.split_at(1) {
                _ if self.prefix.is_empty() => name.to_string(),
                (first, rest) => format!(
                    "{}{}{rest}",
                    self.prefix,
                    first.to_ascii_uppercase()
                ),
            };
            (name, setting, asked)
        })
    }

    /// `palette()`: the fourteen that four colours make. The tones are the
    /// frozen ones where the text and the card are this palette's own.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn palette(&self, set: &[String; 4]) -> Palette {
        let [accent, page, card, text] = set;
        let white = contrast("#ffffff", accent) >= contrast("#000000", accent);
        let before =
            text == self.default_of("text") && card == self.default_of("card");
        self.frozen
            .iter()
            .map(|(name, frozen)| {
                let made = match *name {
                    "accent" => accent.clone(),
                    "on-accent" if white => "#ffffff".to_string(),
                    "on-accent" => "#000000".to_string(),
                    "page" => page.clone(),
                    "card" => card.clone(),
                    "text" => text.clone(),
                    _ if before => frozen.to_string(),
                    "muted" => quieter(text, card, 0.31),
                    "faint" => quieter(text, card, 0.38),
                    "dim" => quieter(text, card, 0.24),
                    "border" => mix(text, card, 0.81),
                    "rule" => mix(text, card, 0.93),
                    "tint" => mix(card, text, 0.03),
                    "tint-2" => mix(card, text, 0.07),
                    "bad" => readable(&["#b00020", "#ff8a80"], card),
                    _ => readable(&["#0b6b4f", "#69f0ae"], card),
                };
                (*name, made)
            })
            .collect()
    }

    /// `contrastProblems()`: what is wrong with a set of colours under AA,
    /// each a sentence.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn contrast_problems(&self, set: &[String; 4]) -> Vec<String> {
        let [accent, _, card, text] = set;
        let [accent_key, _, card_key, text_key] = self.settings;
        let mut out = Vec::new();
        for (colour, key, what) in [
            (text, text_key, "the text"),
            (accent, accent_key, "the links and the accent"),
        ] {
            let ratio = contrast(colour, card);
            if ratio < AA_CONTRAST {
                out.push(format!(
                    "{what} ({key} {colour}) has a contrast of {ratio:.2}:1 \
                     against the card ({card_key} {card}); WCAG 2.2 AA asks \
                     at least {AA_CONTRAST}:1"
                ));
            }
        }
        out
    }
}

/// `declarations()`.
fn declarations<'a>(
    chosen: impl Iterator<Item = &'a (&'static str, String)>,
) -> String {
    let each: Vec<String> =
        chosen.map(|(k, v)| format!("--sts-{k}:{v}")).collect();
    each.join(";")
}

/// `stylesheet()`: what differs from a realm that set nothing, and for a
/// preview of one scheme the whole of it. A property the light palette
/// changed is said again for the dark one, which it would otherwise reach.
fn stylesheet(light: &Palette, dark: &Palette, scheme: &str) -> String {
    let whole = match scheme {
        "dark" => Some(dark),
        "light" => Some(light),
        _ => None,
    };
    if let Some(palette) = whole {
        let all = declarations(palette.iter());
        return format!(":root{{color-scheme:{scheme};{all}}}");
    }
    let changed = |scheme: &Scheme, one: &(&'static str, String)| {
        scheme.default_of(one.0) != one.1
    };
    let of_light = declarations(light.iter().filter(|p| changed(&LIGHT, p)));
    let mut out = format!(":root{{{of_light}}}");
    let of_dark = declarations(
        light
            .iter()
            .zip(dark)
            .filter(|(l, d)| changed(&DARK, d) || changed(&LIGHT, l))
            .map(|(_, d)| d),
    );
    if !of_dark.is_empty() {
        out.push_str(&format!(
            "@media (prefers-color-scheme: dark){{:root{{color-scheme:dark;\
             {of_dark}}}}}"
        ));
    }
    out
}

/// Pending values, checked, by the names a preview's query gives them.
pub type Pending = Vec<(String, String)>;

fn pending_of<'a>(pending: &'a Pending, name: &str) -> Option<&'a str> {
    let found = pending.iter().find(|(one, _)| one == name);
    found.map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
}

/// WCAG 2.2 AA's contrast for normal text (1.4.3).
pub const AA_CONTRAST: f64 = 4.5;

/// The paths this module answers.
pub const THEME_PATH: &str = "/web/theme.css";
pub const LOGO_PATH: &str = "/web/branding/logo";
pub const PREVIEW_PATH: &str = "/web/branding/preview";

/// A realm's stored logo: what `branding.assets`' `logo` row holds.
#[derive(Clone, Debug)]
pub struct Logo {
    pub content_type: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
}

/// The ambient realm's logo, from its persisted store.
pub trait LogoStore: Send + Sync {
    fn logo(&self) -> Option<Logo>;
    /// Its SHA-256, which every page a realm draws names, without the
    /// image.
    fn digest(&self) -> Option<String>;
}

/// `#rrggbb`'s channels.
fn channels(hex: &str) -> Option<[f64; 3]> {
    let h = hex.strip_prefix('#')?;
    if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let c = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok().map(f64::from);
    Some([c(0)?, c(2)?, c(4)?])
}

/// A colour's relative luminance (WCAG 2.2).
#[tracing::instrument(level = "trace")]
pub fn luminance(hex: &str) -> f64 {
    let c = channels(hex).unwrap_or([0.0; 3]);
    let lin = |v: f64| {
        let s = v / 255.0;
        if s <= 0.04045 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2])
}

/// The contrast ratio of two colours, 1 to 21.
#[tracing::instrument(level = "trace")]
pub fn contrast(a: &str, b: &str) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// `t` of the way from `a` to `b`.
#[tracing::instrument(level = "trace")]
pub fn mix(a: &str, b: &str, t: f64) -> String {
    let x = channels(a).unwrap_or([0.0; 3]);
    let y = channels(b).unwrap_or([0.0; 3]);
    let mut out = String::from("#");
    for i in 0..3 {
        // `Math.round()`: half up.
        let v = (x[i] + (y[i] - x[i]) * t + 0.5).floor() as i64;
        out.push_str(&format!("{:02x}", v));
    }
    out
}

/// The text mixed toward the card as far as `t` while it keeps AA.
fn quieter(text: &str, card: &str, t: f64) -> String {
    let mut at = t;
    let mut out = mix(text, card, at);
    while at > 0.0 && contrast(&out, card) < AA_CONTRAST {
        at = (at - 0.02).max(0.0);
        out = mix(text, card, at);
    }
    out
}

/// Of several colours, the first with AA, or the one with the most.
fn readable(choices: &[&str], background: &str) -> String {
    let mut best = choices[0];
    for one in choices {
        if contrast(one, background) >= AA_CONTRAST {
            return (*one).to_string();
        }
        if contrast(one, background) > contrast(best, background) {
            best = one;
        }
    }
    best.to_string()
}

/// Whether a text is an absolute https URL.
fn https_url(text: &str) -> bool {
    url::Url::parse(text.trim()).is_ok_and(|u| {
        u.scheme() == "https" && u.host_str().is_some_and(|h| !h.is_empty())
    })
}

/// The ambient realm's appearance (`Theme`).
#[derive(Clone, Debug)]
pub struct Theme {
    pub active: bool,
    pub layout: String,
    pub display_name: String,
    /// The logo's address, its alternative text and its link.
    pub logo: Option<(String, String, String)>,
    /// The fourteen of each palette.
    pub colours: Palette,
    pub dark_colours: Palette,
    pub css: String,
    pub digest: String,
}

/// The appearance module, over the settings and the logo store.
pub struct Branding {
    settings: Option<Arc<Settings>>,
    logos: RwLock<Option<Arc<dyn LogoStore>>>,
}

impl Branding {
    /// Over the settings; no logo store until one is filled.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(settings: Option<Arc<Settings>>) -> Arc<Branding> {
        Arc::new(Branding {
            settings,
            logos: RwLock::new(None),
        })
    }

    /// Fills the logo store's slot.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn set_logo_store(&self, store: Arc<dyn LogoStore>) {
        if let Ok(mut slot) = self.logos.write() {
            *slot = Some(store);
        }
    }

    fn setting(&self, key: &str, fallback: &str) -> String {
        let value = self
            .settings
            .as_ref()
            .map(|s| s.value_of(key).as_str().to_string())
            .unwrap_or_default();
        if value.is_empty() {
            fallback.to_string()
        } else {
            value
        }
    }

    fn logo_digest(&self) -> Option<String> {
        let store = self.logos.read().ok()?;
        store.as_ref()?.digest().filter(|one| !one.is_empty())
    }

    fn logo(&self) -> Option<Logo> {
        self.logos
            .read()
            .ok()
            .and_then(|s| s.as_ref().and_then(|l| l.logo()))
            .filter(|l| !l.bytes.is_empty())
    }

    /// `coloursOf()`: a pending value over the ambient setting.
    fn colours_of(&self, scheme: &Scheme, pending: &Pending) -> [String; 4] {
        let mut set =
            scheme.each().map(|(name, key, asked)| {
                match pending_of(pending, &asked) {
                    Some(value) => value.to_string(),
                    None => self.setting(key, scheme.default_of(name)),
                }
            });
        std::array::from_fn(|_| set.next().unwrap_or_default())
    }

    /// `theme()`: the ambient realm's appearance.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn theme(&self) -> Theme {
        self.drawn(None)
    }

    /// `theme(pending)`: the same, with values nobody saved.
    fn drawn(&self, asked: Option<&Pending>) -> Theme {
        let none = Pending::new();
        let pending = asked.unwrap_or(&none);
        let light = self.colours_of(&LIGHT, pending);
        let dark = self.colours_of(&DARK, pending);
        let layout = match pending_of(pending, "layout") {
            Some(layout) => layout.to_string(),
            None => self.setting("branding.layout", "centered"),
        };
        let layout = if LAYOUTS.contains(&layout.as_str()) {
            layout
        } else {
            "centered".to_string()
        };
        let display_name =
            self.setting("branding.displayName", "").trim().to_string();
        let logo = self.logo_digest().map(|digest| {
            let alt = self.setting("branding.logoAlt", "").trim().to_string();
            let link =
                self.setting("branding.logoLinkUrl", "").trim().to_string();
            let link = if https_url(&link) {
                link
            } else {
                String::new()
            };
            (logo_url(&digest), alt, link)
        });
        let colours = LIGHT.palette(&light);
        let dark_colours = DARK.palette(&dark);
        let scheme = pending_of(pending, "scheme").unwrap_or("");
        let css = stylesheet(&colours, &dark_colours, scheme);
        let changed = |scheme: &Scheme, set: &[String; 4]| {
            let each = NAMES.iter().zip(set);
            each.into_iter().any(|(n, v)| scheme.default_of(n) != v)
        };
        let active = layout != "centered"
            || !display_name.is_empty()
            || logo.is_some()
            || asked.is_some()
            || changed(&LIGHT, &light)
            || changed(&DARK, &dark);
        let digest =
            hex(&sts_crypto::jws_alg::Hash::Sha256.digest(css.as_bytes()));
        Theme {
            active,
            layout,
            display_name,
            logo,
            colours,
            dark_colours,
            css,
            digest: digest[..16].to_string(),
        }
    }

    /// `previewValues()`: a preview's colours, layout and scheme, checked
    /// as the settings are.
    fn preview_values(&self, query: &str) -> Result<Pending, Vec<String>> {
        let mut pending = Pending::new();
        let mut errors = Vec::new();
        let asked = |name: &str| {
            crate::assets::query_value(query, name).filter(|v| !v.is_empty())
        };
        let mut colours = |scheme: &Scheme, pending: &mut Pending| {
            for (_, key, name) in scheme.each() {
                let Some(value) = asked(&name) else { continue };
                let Some(row) = sts_core::settings::row(key) else {
                    continue;
                };
                let raw = Json::String(value);
                match row.check(&raw) {
                    Some(problem) => errors.push(problem),
                    None => pending.push((
                        name,
                        row.parse(Some(&raw)).as_str().to_string(),
                    )),
                }
            }
        };
        colours(&LIGHT, &mut pending);
        let layout = asked("layout");
        if let Some(one) = layout.filter(|l| LAYOUTS.contains(&l.as_str())) {
            pending.push(("layout".to_string(), one));
        }
        colours(&DARK, &mut pending);
        for (name, choices) in
            [("layout", LAYOUTS), ("scheme", &["light", "dark"][..])]
        {
            let Some(value) = asked(name) else { continue };
            if !choices.contains(&value.as_str()) {
                errors.push(format!(
                    "{name} must be one of {}",
                    choices.join(", ")
                ));
            } else if name == "scheme" {
                pending.push((name.to_string(), value));
            }
        }
        if errors.is_empty() {
            for scheme in [&LIGHT, &DARK] {
                let set = self.colours_of(scheme, &pending);
                errors.extend(scheme.contrast_problems(&set));
            }
        }
        if errors.is_empty() {
            Ok(pending)
        } else {
            Err(errors)
        }
    }

    /// `GET /web/branding/preview`: a sample of the sign-in card. Its form
    /// has no action, its fields are disabled and it has no script.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn preview(&self, query: &str) -> Response {
        let pending = match self.preview_values(query) {
            Ok(pending) => pending,
            Err(errors) => {
                return unpreviewed(&format!(
                    "This preview cannot be drawn: {}.",
                    errors.join("; ")
                ))
            }
        };
        let policy = crate::csp::content_security_policy(&[(
            "style-src",
            Some("'self'"),
        )]);
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&policy) {
            headers.insert(header::CONTENT_SECURITY_POLICY, v);
        }
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        let page = self.preview_document(&pending);
        crate::express::send(StatusCode::OK, headers, page.into_bytes(), false)
    }

    fn preview_document(&self, pending: &Pending) -> String {
        let theme = self.drawn(Some(pending));
        let query: String = pending
            .iter()
            .map(|(k, v)| format!("&{}={}", encoded(k), encoded(v)))
            .collect();
        let name = &theme.display_name;
        let title = if name.is_empty() { "Sign in" } else { name };
        let (logo, alt, _) = theme.logo.clone().unwrap_or_default();
        let mut brand = String::new();
        if !logo.is_empty() {
            brand = format!(
                "<img class=\"sts-brand-logo\" src=\"{}\" alt=\"{}\">",
                esc(&logo),
                esc(&alt)
            );
        }
        if !name.is_empty() {
            brand.push_str(&format!(
                "<span class=\"sts-brand-name\">{}</span>",
                esc(name)
            ));
        }
        if !brand.is_empty() {
            brand = format!(
                "<header class=\"sts-brand\" id=\"sts-brand\">{brand}</header>"
            );
        }
        format!(
            "<!DOCTYPE html>\n<html lang=\"en\" data-sts-layout=\"{}\">\
             <head><meta charset=\"utf-8\"><meta name=\"viewport\" \
             content=\"width=device-width, initial-scale=1\">\
             <title>Preview — {}</title>\
             <link rel=\"stylesheet\" href=\"/web/card.css\">\
             <link rel=\"stylesheet\" href=\"{}\"></head><body>{brand}{}",
            esc(&theme.layout),
            esc(title),
            esc(&format!("{THEME_PATH}?preview=1{query}")),
            PREVIEW_CARD
        )
    }

    /// `shellParts()`: the `<html>` attributes and the stylesheet a shell
    /// carries, or nothing for a realm that set nothing.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn shell_parts(&self) -> (Vec<(String, String)>, String) {
        let theme = self.theme();
        if !theme.active {
            return (Vec::new(), String::new());
        }
        let (url, alt, link) = theme.logo.clone().unwrap_or_default();
        (
            vec![
                ("data-sts-layout".into(), theme.layout.clone()),
                ("data-sts-brand-name".into(), theme.display_name.clone()),
                ("data-sts-brand-logo".into(), url),
                ("data-sts-brand-alt".into(), alt),
                ("data-sts-brand-link".into(), link),
            ],
            format!("{}?v={}", THEME_PATH, theme.digest),
        )
    }

    /// `GET /web/theme.css`, and with `preview` that of pending values.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn theme_css(&self, request: &HeaderMap, query: &str) -> Response {
        let previewed = crate::assets::query_value(query, "preview").is_some();
        let theme = if previewed {
            match self.preview_values(query) {
                Ok(pending) => self.drawn(Some(&pending)),
                Err(errors) => return unpreviewed(&errors.join("\n")),
            }
        } else {
            self.theme()
        };
        let asked = crate::assets::query_value(query, "v");
        let for_good =
            !previewed && asked.as_deref() == Some(theme.digest.as_str());
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/css; charset=utf-8"),
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(if previewed {
                "no-store"
            } else if for_good {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            }),
        );
        crate::files::send_compressed(
            request,
            headers,
            theme.css.into(),
            true,
            None,
            None,
        )
    }

    /// `GET /web/branding/logo`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn logo_response(&self, request: &HeaderMap, query: &str) -> Response {
        let Some(record) = self.logo() else {
            let mut r = crate::text("This realm has no sign-in logo.");
            *r.status_mut() = StatusCode::NOT_FOUND;
            r.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            return crate::mark(r, codes::STS_AUTHN_0549);
        };
        let etag =
            format!("\"{}\"", &record.sha256[..32.min(record.sha256.len())]);
        let asked = crate::assets::query_value(query, "v").unwrap_or_default();
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&etag) {
            headers.insert(header::ETAG, v);
        }
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        // A mail client and a relying party's own page show the logo, and
        // every other response is `same-site` (#2181).
        headers.insert(
            HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("cross-origin"),
        );
        let policy = crate::csp::content_security_policy(&[
            ("style-src", None),
            ("img-src", None),
            ("sandbox", Some("")),
        ]);
        if let Ok(v) = HeaderValue::from_str(&policy) {
            headers.insert(header::CONTENT_SECURITY_POLICY, v);
        }
        let for_good = !asked.is_empty()
            && record.sha256.starts_with(&asked)
            && asked.len() == 16;
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(if for_good {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            }),
        );
        let matched = request
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == etag);
        if matched {
            let mut r = Response::new(axum::body::Body::empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            *r.headers_mut() = headers;
            return r;
        }
        if let Ok(v) = HeaderValue::from_str(&record.content_type) {
            headers.insert(header::CONTENT_TYPE, v);
        }
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("inline; filename=\"logo\""),
        );
        crate::express::send(StatusCode::OK, headers, record.bytes, false)
    }
}

/// The write rule: a colour below AA against the card, a logo link that is
/// not https.
pub struct ContrastRule {
    settings: Arc<Settings>,
}

impl ContrastRule {
    /// The rule, reading the companion colours from `settings`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn new(settings: Arc<Settings>) -> Arc<ContrastRule> {
        Arc::new(ContrastRule { settings })
    }
}

impl WriteRule for ContrastRule {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let judged = |scheme: &&&Scheme| {
            let [accent, _, card, text] = scheme.settings;
            [accent, card, text].contains(&key)
        };
        if let Some(scheme) = [&LIGHT, &DARK].iter().find(judged) {
            // The other colours as this write leaves them.
            let set = scheme.settings.map(|one| {
                let value = if one == key {
                    parsed.clone()
                } else {
                    self.settings.beside(one)
                };
                value.as_str().to_string()
            });
            let problems = scheme.contrast_problems(&set);
            if problems.is_empty() {
                return None;
            }
            return Some((
                format!(
                    "The sign-in appearance was not changed: {}.",
                    problems.join("; ")
                ),
                codes::STS_AUTHN_0544,
            ));
        }
        if key == "branding.logoLinkUrl"
            && !parsed.as_str().trim().is_empty()
            && !https_url(parsed.as_str())
        {
            return Some((
                "\"branding.logoLinkUrl\" must be an absolute https URL, or \
                 empty for a logo that is not a link."
                    .to_string(),
                codes::STS_AUTHN_0551,
            ));
        }
        None
    }
}

/// A logo's address, which names its bytes.
#[tracing::instrument(level = "trace")]
pub fn logo_url(sha256: &str) -> String {
    let digest = sha256.get(..16).unwrap_or(sha256);
    format!("{LOGO_PATH}?v={digest}")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

fn esc(text: &str) -> String {
    crate::express::escape_html(text)
}

/// `STS-AUTHN-0550`: values a preview cannot be drawn with.
fn unpreviewed(why: &str) -> Response {
    let mut r = crate::text(why);
    *r.status_mut() = StatusCode::BAD_REQUEST;
    let headers = r.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    crate::mark(r, codes::STS_AUTHN_0550)
}

/// The preview's card. A PICTURE OF A FORM, NOT ONE: `method="post"` and
/// `autocomplete="off"` so that a scanner reading the markup sees no
/// password that could travel in a query string or be remembered.
const PREVIEW_CARD: &str = "<div class=\"card\"><h1>Sign in</h1>\
<p class=\"sub\">A preview of this realm's sign-in appearance. Nothing here \
signs anybody in.</p><form action=\"#\" method=\"post\" autocomplete=\"off\">\
<label for=\"pv-user\">Username</label><input type=\"text\" id=\"pv-user\" \
autocomplete=\"off\" disabled><label for=\"pv-pass\">Password</label>\
<input type=\"password\" id=\"pv-pass\" autocomplete=\"off\" disabled>\
<div class=\"row\"><button type=\"button\" class=\"secondary\" disabled>Cancel\
</button><button type=\"button\" disabled>Sign in</button></div></form>\
<p class=\"note\"><a href=\"#\">A link</a> in the accent colour.</p>\
<div class=\"meta\"><div>Quieter text, mixed from the text and the card.</div>\
</div></div></body></html>\n";

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use serde_json::json;

    use super::*;

    fn set(accent: &str, page: &str, card: &str, text: &str) -> [String; 4] {
        [accent, page, card, text].map(str::to_string)
    }

    #[test]
    fn the_defaults_are_the_old_literals() {
        for scheme in [&LIGHT, &DARK] {
            let own = NAMES.map(|name| scheme.default_of(name).to_string());
            let made = scheme.palette(&own);
            for ((k, v), (dk, dv)) in made.iter().zip(scheme.frozen) {
                assert_eq!((*k, v.as_str()), (dk, dv));
            }
            assert!(scheme.contrast_problems(&own).is_empty());
        }
    }

    #[test]
    fn contrast_is_wcag_s() {
        assert!((contrast("#000000", "#ffffff") - 21.0).abs() < 1e-9);
        assert!((contrast("#777777", "#ffffff") - 4.478).abs() < 0.01);
        let pale = set("#cccccc", "#ffffff", "#ffffff", "#dddddd");
        assert_eq!(LIGHT.contrast_problems(&pale).len(), 2);
        assert!(DARK.contrast_problems(&pale)[0].contains("darkTextColor"));
    }

    fn settings(branding: Json) -> Arc<Settings> {
        let given = json!({ "branding": branding });
        Arc::new(Settings::new(given, Default::default()))
    }

    #[test]
    fn a_property_changed_for_light_is_said_again_for_dark() {
        let nothing = Branding::new(Some(settings(json!({})))).theme();
        assert!(!nothing.active);
        assert_eq!(nothing.css, ":root{}");
        let one = json!({ "accentColor": "#0b5394" });
        let changed = Branding::new(Some(settings(one))).theme();
        assert!(changed.active);
        assert_eq!(
            changed.css,
            ":root{--sts-accent:#0b5394}@media (prefers-color-scheme: dark)\
             {:root{color-scheme:dark;--sts-accent:#8b93e6}}"
        );
        let dark = json!({ "darkAccentColor": "#ffffff" });
        let dark = Branding::new(Some(settings(dark))).theme();
        assert!(dark.active);
        assert!(dark.css.starts_with(":root{}@media"), "{}", dark.css);
    }

    /// Two colours saved at once are judged together, and not each beside
    /// the other's old value.
    #[test]
    fn the_colours_of_one_write_are_judged_together() {
        let settings = settings(json!({}));
        let rule = ContrastRule::new(settings.clone());
        let batch = json!({ "branding.cardColor": "#111111",
                            "branding.textColor": "#eeeeee",
                            "branding.accentColor": "#99aaff" });
        let batch = batch.as_object().unwrap();
        let judge = |key: &str| {
            let row = sts_core::settings::row(key).unwrap();
            rule.problem(key, &row.parse(batch.get(key)), false)
        };
        assert!(judge("branding.cardColor").is_some(), "alone it is dark");
        settings.with_write_batch(batch, || {
            for key in batch.keys() {
                assert!(judge(key).is_none(), "{key}");
            }
        });
    }

    #[test]
    fn a_preview_draws_what_nobody_saved_and_refuses_what_nobody_could() {
        let name = json!({ "displayName": "<b>Acme" });
        let one = Branding::new(Some(settings(name)));
        let pending = one
            .preview_values("accent=%230b5394&layout=split&x=1")
            .unwrap();
        let page = one.preview_document(&pending);
        assert!(page.contains("data-sts-layout=\"split\""), "{page}");
        assert!(page.contains("&lt;b&gt;Acme") && !page.contains("<b>"));
        assert!(page.contains("preview=1&amp;accent=%230b5394"), "{page}");
        for query in [
            "accent=%23ffffff",
            "layout=tall",
            "scheme=dim",
            "text=red",
            "darkText=%23000000",
        ] {
            assert!(one.preview_values(query).is_err(), "{query}");
            assert_eq!(one.preview(query).status(), 400, "{query}");
        }
    }
}
