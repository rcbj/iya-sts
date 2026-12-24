// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The catalogs (#539) as the HTTP layer needs them — a port of the parts
//! of `common/i18n.ts` and `common/web_locale.ts` a shell and `/web` read:
//! the catalogs loaded from `common/locales/` (the index `catalogs.json`
//! and one directory per namespace), a namespace's messages in one catalog
//! as `/web/locales/<ns>/<tag>.json` serves them, the console's merged
//! `console-all`, the order of a page's language preferences, the
//! negotiation of those against the catalogs, and a translator for the
//! words the server draws itself (the page footer).
//!
//! **THE BROWSER TRANSLATES** (rcbj's decision 3 on #570): every static
//! surface negotiates and formats in the browser from these same files,
//! so what the server needs is the files served as they were loaded and
//! the few words a shell carries.
//!
//! **TAGS ARE ICU'S, AS NODE'S ARE.** `Intl.getCanonicalLocales()` and
//! `Intl.Locale.maximize()` are V8's ICU; here they are ICU4X's
//! `LocaleCanonicalizer` and `LocaleExpander`, over the CLDR data each
//! carries — so `tl` is `fil`, `iw` is `he`, and `zh-TW` reaches the
//! `zh-Hant` catalog. A tag either refuses is skipped, as Node skips it.
//!
//! **A MESSAGE** is ICU MessageFormat's common subset, as
//! `web_messages.ts` reads it: `{name}`, `{n, plural, =0 {…} one {…} other
//! {…}}` with `#` for the number, and `{kind, select, …}`. The cardinal
//! rules and the figures are those of the catalogs' languages (`cardinal()`,
//! `figures()`), compared with `Intl`'s.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use icu_locale::{Locale, LocaleCanonicalizer, LocaleExpander};
use serde_json::{Map, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;

/// The catalog every chain ends in.
pub const SOURCE: &str = "en";

/// A catalog's tag taken apart (`TagParts`).
#[derive(Clone, Debug, PartialEq)]
pub struct TagParts {
    pub tag: String,
    pub language: String,
    pub script: String,
    pub region: String,
    pub explicit_region: String,
    pub rtl: bool,
}

/// A negotiation's answer (`Negotiated`).
#[derive(Clone, Debug, PartialEq)]
pub struct Negotiated {
    pub locale: String,
    pub chain: Vec<String>,
    pub catalog: String,
    pub rtl: bool,
    pub matched: bool,
}

/// `WebLocale.canonical()`: a canonical tag, or '' for one that is not
/// well-formed (`Intl.getCanonicalLocales()`).
#[tracing::instrument(level = "trace")]
pub fn canonical(tag: &str) -> String {
    let text = tag.trim();
    if text.is_empty() || text.chars().count() > 64 || text == "*" {
        return String::new();
    }
    // Node refuses the grandfathered and private-use forms; ICU4X refuses
    // them too, and an underscore, which `Intl` refuses as well.
    if text.contains('_') {
        return String::new();
    }
    let Ok(mut locale) = Locale::try_from_str(text) else {
        return String::new();
    };
    LocaleCanonicalizer::new_extended().canonicalize(&mut locale);
    locale.to_string()
}

/// Scripts written right to left, for a tag's direction.
const RTL_SCRIPTS: &[&str] = &[
    "Arab", "Hebr", "Thaa", "Syrc", "Nkoo", "Adlm", "Rohg", "Mand", "Samr",
    "Mend", "Yezi",
];

/// `WebLocale.partsOf()`: a canonical tag taken apart, maximized.
#[tracing::instrument(level = "trace")]
pub fn parts_of(tag: &str) -> Option<TagParts> {
    let given = Locale::try_from_str(tag).ok()?;
    let mut full = given.id.clone();
    LocaleExpander::new_extended().maximize(&mut full);
    let script = full.script.map(|s| s.to_string()).unwrap_or_default();
    Some(TagParts {
        tag: tag.to_string(),
        language: full.language.to_string(),
        rtl: RTL_SCRIPTS.contains(&script.as_str()),
        script,
        region: full.region.map(|r| r.to_string()).unwrap_or_default(),
        explicit_region: given
            .id
            .region
            .map(|r| r.to_string())
            .unwrap_or_default(),
    })
}

/// `WebLocale.acceptLanguage()`: an `Accept-Language` value's tags, best
/// first; `q=0` and the wildcard left out, a malformed tag skipped.
#[tracing::instrument(level = "trace")]
pub fn accept_language(value: &str) -> Vec<String> {
    let mut rows: Vec<(String, f64, usize)> = Vec::new();
    for (at, part) in value.split(',').take(32).enumerate() {
        let mut bits = part.trim().split(';');
        let tag = canonical(bits.next().unwrap_or(""));
        if tag.is_empty() {
            continue;
        }
        let mut q = 1.0_f64;
        for param in bits {
            let param = param.trim();
            let Some((name, v)) = param.split_once('=') else {
                continue;
            };
            let v = v.trim();
            if name.trim().eq_ignore_ascii_case("q")
                && !v.is_empty()
                && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            {
                q = js_number(v);
            }
        }
        if q.is_nan() || q <= 0.0 {
            continue;
        }
        rows.push((tag, q.min(1.0), at));
    }
    rows.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.2.cmp(&b.2))
    });
    let mut out: Vec<String> = Vec::new();
    for (tag, _, _) in rows {
        if !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

/// `Number()` of a digits-and-dots string: NaN for `1.2.3`.
fn js_number(text: &str) -> f64 {
    text.parse::<f64>().unwrap_or(f64::NAN)
}

/// `WebLocale.uiLocales()`.
#[tracing::instrument(level = "trace")]
pub fn ui_locales(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in value.split_whitespace().take(32) {
        let tag = canonical(part);
        if !tag.is_empty() && !out.contains(&tag) {
            out.push(tag);
        }
    }
    out
}

/// What a page's language is chosen from (`PreferenceInputs`).
#[derive(Clone, Debug, Default)]
pub struct Preferences {
    pub ui_locales: String,
    /// The person's own `preferredLanguage`, and whether the locale policy
    /// populated it.
    pub own: Option<(String, bool)>,
    /// The chooser's cookie, `sts_lang`.
    pub chooser: String,
    pub accept_language: String,
}

/// `WebLocale.preferences()`: canonical tags, best first, each once.
#[tracing::instrument(level = "trace", skip_all)]
pub fn preferences(input: &Preferences) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |tags: Vec<String>| {
        for tag in tags {
            if !tag.is_empty() && !out.contains(&tag) {
                out.push(tag);
            }
        }
    };
    add(ui_locales(&input.ui_locales));
    if let Some((value, false)) = &input.own {
        if !value.is_empty() {
            add(accept_language(value));
        }
    }
    add(vec![canonical(&input.chooser)]);
    add(accept_language(&input.accept_language));
    if let Some((value, true)) = &input.own {
        if !value.is_empty() {
            add(accept_language(value));
        }
    }
    out
}

/// One catalog's index row, kept as JSON so it is served as it was read.
#[derive(Clone, Debug)]
struct CatalogRow {
    tag: String,
    raw: Map<String, Json>,
}

/// The catalogs, loaded once from `common/locales/`.
pub struct Catalogs {
    rows: Vec<CatalogRow>,
    offered: Vec<Json>,
    parts: Vec<TagParts>,
    /// namespace → catalog → the file's string members, in a JavaScript
    /// object's key order.
    messages: BTreeMap<String, BTreeMap<String, Map<String, Json>>>,
    problems: Vec<String>,
}

/// A JSON object's members in a JavaScript object's order: array indices
/// (canonical non-negative integers below 2^32 - 1) first, ascending, then
/// the rest as written. `JSON.parse` then `JSON.stringify` reorder them
/// so, and the files are served through that pair.
// A hot path: per request or per response; no span.
pub fn js_order(map: Map<String, Json>) -> Map<String, Json> {
    let index = |k: &str| -> Option<u64> {
        let ok = !k.is_empty()
            && k.bytes().all(|b| b.is_ascii_digit())
            && (k == "0" || !k.starts_with('0'));
        ok.then(|| k.parse::<u64>().ok())
            .flatten()
            .filter(|n| *n < u64::from(u32::MAX))
    };
    let mut numbered: Vec<(u64, String, Json)> = Vec::new();
    let mut named: Vec<(String, Json)> = Vec::new();
    for (k, v) in map {
        match index(&k) {
            Some(n) => numbered.push((n, k, v)),
            None => named.push((k, v)),
        }
    }
    numbered.sort_by_key(|(n, _, _)| *n);
    let mut out = Map::new();
    for (_, k, v) in numbered {
        out.insert(k, v);
    }
    for (k, v) in named {
        out.insert(k, v);
    }
    out
}

/// The catalogs of each directory this process reads them from, while
/// somebody has them.
// realm: none; the files are the process's.
static SHARED: Mutex<BTreeMap<PathBuf, Weak<Catalogs>>> =
    Mutex::new(BTreeMap::new());

impl Catalogs {
    /// [`Catalogs::load`], once for everybody who asks for this directory:
    /// every message in every language is some 80 MB.
    #[tracing::instrument(level = "debug")]
    pub fn shared(dir: &Path) -> Arc<Catalogs> {
        let mut all = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = all.get(dir).and_then(Weak::upgrade) {
            return held;
        }
        let read = Arc::new(Catalogs::load(dir));
        all.insert(dir.to_path_buf(), Arc::downgrade(&read));
        read
    }

    /// Reads `<dir>/catalogs.json` and every namespace directory beside it.
    /// A file that cannot be read costs its messages, never the start.
    #[tracing::instrument(level = "debug")]
    pub fn load(dir: &Path) -> Catalogs {
        let mut problems = Vec::new();
        let index: Json = match std::fs::read_to_string(
            dir.join("catalogs.json"),
        )
        .map_err(|e| e.to_string())
        .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
        {
            Ok(j) => j,
            Err(e) => {
                tracing::error!(
                    "{}i18n: common/locales/catalogs.json could not be read \
                     ({}), so every page is drawn in English.",
                    tag(codes::STS_I18N_0001),
                    e
                );
                problems
                    .push(format!("catalogs.json could not be read: {}", e));
                serde_json::json!({
                    "source": SOURCE, "offered": [],
                    "catalogs": [{ "tag": SOURCE, "name": "English",
                                   "english": "English", "status": "source" }]
                })
            }
        };
        let rows: Vec<CatalogRow> = index
            .get("catalogs")
            .and_then(Json::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(|r| r.as_object().cloned())
                    .map(|raw| CatalogRow {
                        tag: raw
                            .get("tag")
                            .and_then(Json::as_str)
                            .unwrap_or("")
                            .to_string(),
                        raw,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let offered = index
            .get("offered")
            .and_then(Json::as_array)
            .cloned()
            .unwrap_or_default();
        let parts = rows.iter().filter_map(|r| parts_of(&r.tag)).collect();
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        let mut messages = BTreeMap::new();
        for ns in names {
            let mut by_tag = BTreeMap::new();
            for row in &rows {
                let file = dir.join(&ns).join(format!("{}.json", row.tag));
                if !file.exists() {
                    continue;
                }
                let parsed = std::fs::read_to_string(&file)
                    .map_err(|e| e.to_string())
                    .and_then(|t| {
                        serde_json::from_str::<Json>(&t)
                            .map_err(|e| e.to_string())
                    });
                match parsed {
                    Ok(Json::Object(body)) => {
                        let flat: Map<String, Json> = body
                            .into_iter()
                            .filter(|(_, v)| v.is_string())
                            .collect();
                        by_tag.insert(row.tag.clone(), js_order(flat));
                    }
                    Ok(_) => {
                        by_tag.insert(row.tag.clone(), Map::new());
                    }
                    Err(e) => {
                        tracing::error!(
                            "{}i18n: {}/{}.json could not be read ({}); its \
                             messages fall back along the chain to English.",
                            tag(codes::STS_I18N_0001),
                            ns,
                            row.tag,
                            e
                        );
                        problems.push(format!(
                            "{}/{}.json could not be read: {}",
                            ns, row.tag, e
                        ));
                    }
                }
            }
            messages.insert(ns, by_tag);
        }
        Catalogs {
            rows,
            offered,
            parts,
            messages,
            problems,
        }
    }

    /// The directory a tree's catalogs are in: `common/locales`.
    #[tracing::instrument(level = "debug")]
    pub fn dir_in(root: &Path) -> PathBuf {
        root.join("common").join("locales")
    }

    /// `catalogs()`: every catalog's index row, in order.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn catalogs(&self) -> Vec<Json> {
        self.rows
            .iter()
            .map(|r| Json::Object(r.raw.clone()))
            .collect()
    }

    /// `offered()`: the locales the chooser offers.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn offered(&self) -> Vec<Json> {
        self.offered.clone()
    }

    /// `namespaces()`, sorted.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn namespaces(&self) -> Vec<String> {
        self.messages.keys().cloned().collect()
    }

    /// Whether a catalog of this tag exists.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn has_catalog(&self, tag: &str) -> bool {
        self.rows.iter().any(|r| r.tag == tag)
    }

    /// `messagesOf()`: one namespace's messages in one catalog; empty when
    /// there are none.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn messages_of(&self, ns: &str, tag: &str) -> Map<String, Json> {
        self.messages
            .get(ns)
            .and_then(|m| m.get(tag))
            .cloned()
            .unwrap_or_default()
    }

    /// `catalogData()`'s one catalog: every namespace starting with
    /// `prefix` (and the footer's and the browser check's), keyed `namespace.key`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn merged(&self, tag: &str, prefix: &str) -> Map<String, Json> {
        let mut flat = Map::new();
        for (ns, by_tag) in &self.messages {
            let shared = ns == "footer" || ns == "browser";
            if !(ns.starts_with(prefix) || shared) {
                continue;
            }
            if let Some(own) = by_tag.get(tag) {
                for (k, v) in own {
                    flat.insert(format!("{}.{}", ns, k), v.clone());
                }
            }
        }
        js_order(flat)
    }

    /// What went wrong while the catalogs were read.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn problems(&self) -> Vec<String> {
        self.problems.clone()
    }

    /// `WebLocale.chainFor()`: the catalogs that answer one tag, most
    /// specific first and English last.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn chain_for(&self, tag: &str) -> (Vec<String>, bool, bool) {
        let Some(want) = parts_of(tag) else {
            return (vec![SOURCE.to_string()], false, false);
        };
        let same: Vec<&TagParts> = self
            .parts
            .iter()
            .filter(|h| h.language == want.language && h.script == want.script)
            .collect();
        let regional = same.iter().filter(|h| {
            !h.explicit_region.is_empty() && h.explicit_region == want.region
        });
        let bases = same.iter().filter(|h| h.explicit_region.is_empty());
        let mut chain: Vec<String> = Vec::new();
        for has in regional.chain(bases) {
            if !chain.contains(&has.tag) {
                chain.push(has.tag.clone());
            }
        }
        let matched = !chain.is_empty();
        if !chain.iter().any(|c| c == SOURCE) {
            chain.push(SOURCE.to_string());
        }
        (chain, matched, want.rtl)
    }

    /// `WebLocale.negotiate()`: the first preference a catalog answers,
    /// else the last resort, else English.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn negotiate(
        &self,
        preferences: &[String],
        last_resort: &str,
    ) -> Negotiated {
        let mut tried: Vec<String> = preferences.to_vec();
        if !last_resort.is_empty() {
            tried.push(last_resort.to_string());
        }
        for raw in tried {
            let tag = canonical(&raw);
            if tag.is_empty() {
                continue;
            }
            let (chain, matched, rtl) = self.chain_for(&tag);
            if matched {
                return Negotiated {
                    locale: tag,
                    catalog: chain[0].clone(),
                    chain,
                    rtl,
                    matched: true,
                };
            }
        }
        Negotiated {
            locale: SOURCE.to_string(),
            chain: vec![SOURCE.to_string()],
            catalog: SOURCE.to_string(),
            rtl: false,
            matched: false,
        }
    }

    /// `i18n.translator()`: a translator over a negotiation.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn translator(
        &self,
        preferences: &[String],
        last_resort: &str,
    ) -> Translator<'_> {
        Translator {
            catalogs: self,
            negotiated: self.negotiate(preferences, last_resort),
        }
    }
}

/// A page's words in its negotiated language.
pub struct Translator<'a> {
    catalogs: &'a Catalogs,
    pub negotiated: Negotiated,
}

impl Translator<'_> {
    fn find(&self, key: &str) -> Option<String> {
        let (ns, name) = key.split_once('.')?;
        self.negotiated.chain.iter().find_map(|tag| {
            self.catalogs
                .messages
                .get(ns)
                .and_then(|m| m.get(tag))
                .and_then(|m| m.get(name))
                .and_then(Json::as_str)
                .map(str::to_string)
        })
    }

    /// Whether some catalog along the chain has the message.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn has(&self, key: &str) -> bool {
        self.find(key).is_some()
    }

    /// The message as text, its `{name}` arguments filled; the key where no
    /// catalog has it.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn text(&self, key: &str, params: &[(&str, &str)]) -> String {
        let Some(message) = self.find(key) else {
            tracing::warn!(
                "{}i18n: no catalog has the message {}, so its key is drawn.",
                tag(codes::STS_I18N_0002),
                key
            );
            return key.to_string();
        };
        self.format(&message, params, &|_, v| v.to_string())
    }

    /// The message in this page's language, each value it names put in as
    /// `put(its place in params, value)` makes it; the key where no catalog
    /// has it.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn put(
        &self,
        key: &str,
        params: &[(&str, &str)],
        put: Put<'_>,
    ) -> String {
        match self.find(key) {
            Some(message) => self.format(&message, params, put),
            None => self.text(key, params),
        }
    }

    fn format(
        &self,
        message: &str,
        params: &[(&str, &str)],
        put: Put<'_>,
    ) -> String {
        fill(message, params, &self.negotiated.locale, put)
    }

    /// The message with the branches its arguments choose, for a catalog
    /// whose messages have them ([`crate::formats::message`]).
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn chosen(&self, key: &str, params: &Map<String, Json>) -> String {
        match self.find(key) {
            Some(message) => crate::formats::message(&message, params),
            None => self.text(key, &[]),
        }
    }
}

/// How a value goes into a message: its place in the list, and itself.
pub type Put<'a> = &'a dyn Fn(usize, &str) -> String;

/// `WebMessages.render()`: the arguments given are filled, one nobody gave
/// is left as written.
fn fill(
    message: &str,
    params: &[(&str, &str)],
    locale: &str,
    put: Put<'_>,
) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        rest = &rest[open..];
        let Some(close) = closing(rest) else {
            break;
        };
        let mut parts = rest[1..close].splitn(3, ',').map(str::trim);
        let name = parts.next().unwrap_or("");
        let held = params.iter().position(|(n, _)| *n == name);
        match (held, parts.next(), parts.next()) {
            (Some(at), None, _) => out.push_str(&put(at, params[at].1)),
            (Some(at), Some("select"), Some(options)) => {
                let one = option(options, params[at].1)
                    .or_else(|| option(options, "other"));
                let one = one.unwrap_or("");
                out.push_str(&fill(one, params, locale, put));
            }
            (Some(at), Some("plural"), Some(options)) => {
                let count = params[at].1;
                let one = option(options, &format!("={count}"))
                    .or_else(|| option(options, cardinal(locale, count)))
                    .or_else(|| option(options, "other"));
                let one =
                    one.unwrap_or("").replace('#', &figures(locale, count));
                out.push_str(&fill(&one, params, locale, put));
            }
            _ => out.push_str(&rest[..=close]),
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

// Hot paths, the four below (each argument of a message): no span.

/// Where the brace that opens `text` is closed.
fn closing(text: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (at, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// The body of `name {…}` among a plural's or a select's options.
fn option<'a>(options: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = options;
    while let Some(open) = rest.find('{') {
        let close = open + closing(&rest[open..])?;
        if rest[..open].trim() == name {
            return Some(&rest[open + 1..close]);
        }
        rest = &rest[close + 1..];
    }
    None
}

fn language(locale: &str) -> &str {
    locale.split('-').next().unwrap_or(locale)
}

/// `new Intl.PluralRules(locale).select(n)`, for a whole number in a
/// language there is a catalog of. Anything else is `other`.
fn cardinal(locale: &str, count: &str) -> &'static str {
    let Ok(n) = count.parse::<u64>() else {
        return "other";
    };
    let million = n != 0 && n % 1_000_000 == 0;
    match (language(locale), n) {
        ("en" | "de" | "sv" | "es", 1) | ("fr" | "hi", 0 | 1) => "one",
        ("es" | "fr", _) if million => "many",
        ("fil", _) if n <= 3 || !matches!(n % 10, 4 | 6 | 9) => "one",
        ("ar", 0) => "zero",
        ("ar", 1) => "one",
        ("ar", 2) => "two",
        ("ar", _) => match n % 100 {
            3..=10 => "few",
            11..=99 => "many",
            _ => "other",
        },
        _ => "other",
    }
}

/// `new Intl.NumberFormat(locale).format(n)`, of a whole number.
fn figures(locale: &str, count: &str) -> String {
    if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
        return count.to_string();
    }
    let arabic = matches!(locale, "ar-EG" | "ar-SA");
    let between = match (language(locale), locale) {
        (_, "es-MX" | "es-PA") => ",",
        _ if arabic => "\u{66c}",
        (_, "de-CH") => "'",
        (_, "de-AT") | ("sv", _) => "\u{a0}",
        ("fr", "fr-CA") => "\u{a0}",
        ("fr", _) => "\u{202f}",
        // Spain groups from five figures on.
        ("es", _) if count.len() == 4 => "",
        ("de" | "es", _) => ".",
        _ => ",",
    };
    // Hindi groups by two after the first three.
    let group = if language(locale) == "hi" { 2 } else { 3 };
    let mut out = String::with_capacity(count.len() + 4);
    for (at, c) in count.chars().enumerate() {
        let left = count.len() - at;
        if at > 0 && (left == 3 || (left > 3 && (left - 3) % group == 0)) {
            out.push_str(between);
        }
        let figure = c.to_digit(10).filter(|_| arabic);
        out.push(figure.and_then(|d| char::from_u32(0x660 + d)).unwrap_or(c));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_canonical_as_intl_makes_them() {
        assert_eq!(canonical("EN-us"), "en-US");
        assert_eq!(canonical("fr-ca"), "fr-CA");
        assert_eq!(canonical("zh-hk"), "zh-HK");
        assert_eq!(canonical("tl"), "fil");
        assert_eq!(canonical("iw"), "he");
        assert_eq!(canonical("*"), "");
        assert_eq!(canonical("en_US"), "");
    }

    #[test]
    fn a_tag_is_maximized_as_intl_maximizes_it() {
        let p = parts_of("zh-TW").unwrap();
        assert_eq!((p.language.as_str(), p.script.as_str()), ("zh", "Hant"));
        let p = parts_of("zh").unwrap();
        assert_eq!((p.script.as_str(), p.region.as_str()), ("Hans", "CN"));
        assert!(parts_of("he").unwrap().rtl);
        assert_eq!(parts_of("fr-CA").unwrap().explicit_region, "CA");
    }

    #[test]
    fn accept_language_orders_by_weight_then_position() {
        assert_eq!(
            accept_language("fr;q=0.5, en-GB, de;q=0, *, zh-tw;q=0.9"),
            vec!["en-GB", "zh-TW", "fr"]
        );
    }

    fn said(message: &str, params: &[(&str, &str)], locale: &str) -> String {
        fill(message, params, locale, &|_, v| v.to_string())
    }

    #[test]
    fn arguments_are_filled_and_the_rest_kept() {
        assert_eq!(
            said("© {years} Iya", &[("years", "2026")], "en"),
            "© 2026 Iya"
        );
        assert_eq!(said("{a} {b}", &[("a", "1")], "en"), "1 {b}");
        assert_eq!(said("{a} {b", &[("a", "1")], "en"), "1 {b");
    }

    #[test]
    fn a_plural_and_a_select_are_chosen_by_value() {
        let sent = "Sent to {n, plural, =0 {nobody} one {# party of {who}} \
                    other {# parties of {who}}}.";
        let of = |n: &str| said(sent, &[("n", n), ("who", "{n}#")], "en");
        assert_eq!(of("0"), "Sent to nobody.");
        assert_eq!(of("1"), "Sent to 1 party of {n}#.");
        assert_eq!(of("1200"), "Sent to 1,200 parties of {n}#.");
        assert_eq!(of("x"), "Sent to x parties of {n}#.");
        assert_eq!(said(sent, &[], "en"), sent);
        let kind = "{kind, select, passkey {a {kind}} other {none}}";
        assert_eq!(said(kind, &[("kind", "passkey")], "en"), "a passkey");
        assert_eq!(said(kind, &[("kind", "?")], "en"), "none");
    }

    /// `Intl.PluralRules` and `Intl.NumberFormat` of Node 24.
    #[test]
    fn numbers_are_said_as_intl_says_them() {
        for (locale, rules) in [
            ("en", "other one other other other other other"),
            ("fr", "one one other other other other many"),
            ("es-MX", "other one other other other other many"),
            ("zh-Hans", "other other other other other other other"),
            ("fil-PH", "one one one other other one one"),
            ("sv", "other one other other other other other"),
            ("de-CH", "other one other other other other other"),
            ("ar-EG", "zero one two few few many other"),
            ("hi", "one one other other other other other"),
        ] {
            let of = ["0", "1", "2", "4", "9", "11", "1000000"]
                .map(|n| cardinal(locale, n));
            assert_eq!(of.join(" "), rules, "{locale}");
        }
        for (locale, small, large) in [
            ("en", "1,234", "1,234,567"),
            ("fr", "1\u{202f}234", "1\u{202f}234\u{202f}567"),
            ("fr-CA", "1\u{a0}234", "1\u{a0}234\u{a0}567"),
            ("es", "1234", "1.234.567"),
            ("es-MX", "1,234", "1,234,567"),
            ("zh-HK", "1,234", "1,234,567"),
            ("sv", "1\u{a0}234", "1\u{a0}234\u{a0}567"),
            ("de", "1.234", "1.234.567"),
            ("de-AT", "1\u{a0}234", "1\u{a0}234\u{a0}567"),
            ("de-CH", "1'234", "1'234'567"),
            ("ar", "1,234", "1,234,567"),
            ("ar-SA", "١٬٢٣٤", "١٬٢٣٤٬٥٦٧"),
            ("hi", "1,234", "12,34,567"),
        ] {
            assert_eq!(figures(locale, "1234"), small, "{locale}");
            assert_eq!(figures(locale, "1234567"), large, "{locale}");
        }
    }
}
