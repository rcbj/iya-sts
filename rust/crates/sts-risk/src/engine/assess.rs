// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A sign-in, scored and recorded (`assess()`, `amend()`).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_core::log::tag;
use sts_core::{realm, unit};
use sts_credentials::js;
use sts_store::risk::{
    AssessmentRow, FailureFilter, FeatureValue, Move, StandingRow,
};

use super::held::Ask;
use super::signals::{
    alert_kind, signal, Factors, Raised, COMPROMISING, LOWERING_ONLY, MODEL,
    OF_AN_ADDRESS, OF_A_DEVICE, RAISING_LISTS,
};
use super::{
    fingerprint, lock, network_or_none, not_password_doors, rank, Assessment,
    Awaited, Change, Context, DeviceFact, Engine, Risk, SignIn, CREDENTIAL,
    DEVICE_ID, FEDERATED_SIGNUP_DOOR, POPULATION, TLS_STACK, TOTP_REPLAY_DOOR,
};
use crate::lookup::Known;
use crate::model::{Attempt, History, Scored, FEATURES, FIRST};
use crate::properties::POPULATION_KEPT_FROM;
use crate::refusal::Refusal;
use crate::useragent::Device;

/// A score, and why it was held under HIGH.
struct Weighed {
    score: f64,
    capped: String,
    level: &'static str,
}

/// `toPrecision()`: this many significant digits, as JavaScript writes them.
// A hot path (every assessment): no span.
pub(crate) fn to_precision(value: f64, digits: usize) -> String {
    if !value.is_finite() || value == 0.0 || digits == 0 {
        return js::number_text(value);
    }
    // Every digit the number has, so that a half is rounded up and not to
    // the even one.
    let exact = format!("{:.800e}", value.abs());
    let Some((mantissa, exponent)) = exact.split_once('e') else {
        return js::number_text(value);
    };
    let mut power: i32 = exponent.parse().unwrap_or(0);
    let mut all: Vec<u8> =
        mantissa.bytes().filter(u8::is_ascii_digit).collect();
    let up = all.get(digits).is_some_and(|d| *d >= b'5');
    all.truncate(digits);
    if up {
        let mut at = all.len();
        loop {
            if at == 0 {
                all.insert(0, b'1');
                all.truncate(digits);
                power += 1;
                break;
            }
            at -= 1;
            if all[at] == b'9' {
                all[at] = b'0';
            } else {
                all[at] += 1;
                break;
            }
        }
    }
    let text: String = all.into_iter().map(char::from).collect();
    let sign = if value < 0.0 { "-" } else { "" };
    let whole = usize::try_from(power).ok();
    match whole {
        Some(p) if p + 1 == digits => format!("{sign}{text}"),
        Some(p) if p < digits => {
            format!("{sign}{}.{}", &text[..=p], &text[p + 1..])
        }
        None if power >= -6 => {
            let noughts = "0".repeat(power.unsigned_abs() as usize - 1);
            format!("{sign}0.{noughts}{text}")
        }
        _ => {
            let (first, rest) = text.split_at(1);
            let dot = if rest.is_empty() { "" } else { "." };
            let plus = if power < 0 { "" } else { "+" };
            format!("{sign}{first}{dot}{rest}e{plus}{power}")
        }
    }
}

fn feature(feature: &str, value: &str) -> FeatureValue {
    FeatureValue {
        feature: feature.to_string(),
        value: value.to_string(),
    }
}

/// `deviceOnAssessment()`.
fn device_on(fact: Option<&DeviceFact>) -> Json {
    let or = |text: &str, other: &str| {
        if text.is_empty() { other } else { text }.to_string()
    };
    fact.map_or(Json::Null, |d| {
        json!({ "id": d.id, "via": d.via, "own": d.own,
                "compliance": or(&d.compliance, "unknown"),
                "attestation": d.attestation,
                "status": or(&d.status, "active") })
    })
}

/// `alertKindsOf()`: what an e-mail about it would name.
// A hot path (every assessment): no span.
pub(super) fn alert_kinds(
    signals: &[Raised],
    level: &str,
    new_country: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for kind in signals.iter().filter_map(|s| alert_kind(&s.signal)) {
        if !out.iter().any(|held| held == kind) {
            out.push(kind.to_string());
        }
    }
    if new_country {
        out.push("new-country".into());
    }
    if out.is_empty() && rank(level) >= rank("MEDIUM") {
        out.push("unusual".into());
    }
    out
}

/// `anyLevelKindsOf()`: what is said however low the score.
// A hot path (every assessment): no span.
pub(super) fn any_level_kinds(
    signals: &[Raised],
    new_country: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    if new_country {
        out.push("new-country".to_string());
    }
    if signals.iter().any(|s| s.signal == "tor-exit") {
        out.push("anonymiser".to_string());
    }
    out
}

/// The signals by name, as a standing's reason.
// A hot path (every assessment): no span.
pub(super) fn names(signals: &[Raised]) -> String {
    let all: Vec<&str> = signals.iter().map(|s| s.signal.as_str()).collect();
    all.join(", ")
}

impl Engine {
    /// The address, as the history counts it: never itself.
    fn address_key(&self, address: &str, sealing: bool) -> String {
        if address.is_empty() {
            return String::new();
        }
        let keyed = sealing
            .then(|| self.ports.keyed_digest("risk-feature-address", address))
            .flatten()
            .filter(|key| !key.is_empty());
        keyed.unwrap_or_else(|| {
            fingerprint(&format!("risk-feature-address:{address}"))
        })
    }

    /// How many times a person was seen with each value.
    async fn counts(
        &self,
        subject: &str,
        asked: &[FeatureValue],
    ) -> Result<HashMap<FeatureValue, i64>, Refusal> {
        let realm = realm::current_id();
        let rows = self.history().feature_counts(&realm, subject, asked);
        Ok(rows.await.map_err(Refusal::store)?.into_iter().collect())
    }

    async fn seen(
        &self,
        subject: &str,
        name: &str,
        value: &str,
    ) -> Result<bool, Refusal> {
        let asked = [feature(name, value)];
        Ok(!self.counts(subject, &asked).await?.is_empty())
    }

    /// `historyOf()`: a person's, or the realm's.
    async fn history_of(
        self: &Arc<Self>,
        subject: &str,
        attempt: &Attempt,
    ) -> Result<History, Refusal> {
        let mut asked = vec![feature("_total", "")];
        asked.extend(attempt.known().map(|(l, v)| feature(l, v)));
        let counts = self.counts(subject, &asked).await?;
        let of = |level: &str, value: &str| {
            counts.get(&feature(level, value)).copied().unwrap_or(0)
        };
        let mut out = History {
            n: of("_total", ""),
            counts: attempt.known().map(|(l, v)| (l, of(l, v))).collect(),
            ..History::default()
        };
        if subject != POPULATION {
            return Ok(out);
        }
        let mut levels = Vec::new();
        let mut asked = Vec::new();
        for one in &FEATURES {
            let (first, _) = one.levels[0];
            for (level, _) in &one.levels[1..] {
                levels.push(*level);
                asked.push(feature(level, ""));
                asked.push(feature(
                    &format!("{first}>{level}"),
                    &format!("{}|", attempt.at(first)),
                ));
            }
        }
        let realm = realm::current_id();
        let distinct = self.history().distinct_values(&realm, subject, &asked);
        let distinct = async { distinct.await.map_err(Refusal::store) };
        let (distinct, users) = tokio::try_join!(distinct, self.population())?;
        for (level, pair) in levels.into_iter().zip(distinct.chunks(2)) {
            out.distinct
                .insert(level, pair.first().copied().unwrap_or(0));
            out.within.insert(level, pair.get(1).copied().unwrap_or(0));
        }
        out.users = users;
        Ok(out)
    }

    async fn count_population(&self) -> Result<i64, Refusal> {
        let realm = realm::current_id();
        let asked = [feature("user", "")];
        let all = self.history().distinct_values(&realm, POPULATION, &asked);
        let all = all.await.map_err(Refusal::store)?;
        Ok(all.first().copied().unwrap_or(0))
    }

    /// `populationUserCount()`: how many people have signed in to the realm.
    /// A large realm's is answered again until it is old, and then counted
    /// by somebody who is not waited for.
    async fn population(self: &Arc<Self>) -> Result<i64, Refusal> {
        let sealing = self.ports.sealed();
        let held = self.populations.of(&realm::current_id(), sealing);
        match self.populations.ask(&held, self.ports.now_ms()) {
            Ask::Held(n) => Ok(n),
            Ask::Old(n) => {
                let engine = self.clone();
                let ambient = realm::current();
                unit::background(
                    "a realm's people are counted again for whoever asks next",
                    realm::run(ambient, async move {
                        let Some(_turn) = held.free() else {
                            return;
                        };
                        let at = engine.ports.now_ms();
                        match engine.count_population().await {
                            Ok(n) => {
                                held.counted(n, at, n >= POPULATION_KEPT_FROM);
                            }
                            Err(e) => tracing::debug!(
                                "risk: people not counted: {}",
                                e.why
                            ),
                        }
                    }),
                );
                Ok(n)
            }
            Ask::Count(turn) => {
                let _turn = held.turn().await;
                if let Some(n) = held.since(turn) {
                    return Ok(n);
                }
                let at = self.ports.now_ms();
                let n = self.count_population().await?;
                held.counted(n, at, n >= POPULATION_KEPT_FROM);
                Ok(n)
            }
        }
    }

    /// `countedLists()`: a list that raises a score says nothing of an
    /// address that is nobody's on the internet, unless the setting says it
    /// may; the reputation list never does.
    // A hot path (every assessment): no span.
    pub(super) fn counted_lists<'a>(
        &self,
        known: &'a Known,
        address: &str,
    ) -> Vec<(&'static str, &'a str)> {
        let all = known.lists.iter().filter_map(|l| {
            signal(&l.category).map(|category| (category, l.dataset))
        });
        let matches = self.on("risk.listsMatchSpecialPurpose");
        let set_aside = |category: &str| {
            RAISING_LISTS.contains(&category)
                && (!matches || category == "reputation")
        };
        let mut all: Vec<_> = all.collect();
        if all.iter().any(|(category, _)| set_aside(category))
            && self.ports.is_internal(address)
        {
            all.retain(|(category, _)| !set_aside(category));
        }
        all
    }

    // A hot path (every assessment): no span.
    pub(super) fn level_of(&self, score: f64) -> &'static str {
        if score >= self.high() {
            "HIGH"
        } else if score >= self.medium() {
            "MEDIUM"
        } else {
            "LOW"
        }
    }

    /// `capped()`: a person at an address and a browser of theirs is not
    /// HIGH for what the address alone is known for.
    // A hot path (every assessment): no span.
    pub(super) fn capped<'a>(
        &self,
        score: f64,
        signals: impl Iterator<Item = (&'a str, f64)>,
    ) -> Option<(f64, String)> {
        let high = self.high();
        let of_address: Vec<(&str, f64)> = signals
            .filter(|(id, factor)| OF_AN_ADDRESS.contains(id) && *factor > 1.0)
            .collect();
        let address = of_address.iter().fold(1.0, |all, (_, f)| all * f);
        if score < high || of_address.is_empty() || score / address >= high {
            return None;
        }
        let named: Vec<&str> = of_address.iter().map(|(id, _)| *id).collect();
        let why = format!(
            "a known address and browser: {} capped at MEDIUM ({}, held just \
             under the HIGH line at {})",
            named.join(", "),
            to_precision(score, 3),
            js::number_text(high)
        );
        Some((high * (1.0 - 1e-9), why))
    }

    /// `floored()`.
    // A hot path (every assessment): no span.
    pub(super) fn floored<'a>(
        &self,
        score: f64,
        mut signals: impl Iterator<Item = &'a str>,
    ) -> f64 {
        if signals.any(|id| COMPROMISING.contains(&id)) {
            score.max(self.high())
        } else {
            score
        }
    }

    /// The model's score and the evidence, as one score and its level.
    fn weigh(
        &self,
        modelled: Option<f64>,
        signals: &[Raised],
        known_context: bool,
    ) -> Weighed {
        let mut score = modelled.unwrap_or(1.0);
        for one in signals {
            score *= one.factor;
        }
        let each = signals.iter().map(|s| (s.signal.as_str(), s.factor));
        let capped = known_context.then(|| self.capped(score, each)).flatten();
        let mut why = String::new();
        if let Some((held, because)) = capped {
            score = held;
            why = because;
        }
        let before = score;
        let ids = signals.iter().map(|s| s.signal.as_str());
        score = self.floored(score, ids);
        if score != before {
            why.clear();
        }
        let evidence = signals
            .iter()
            .any(|s| !LOWERING_ONLY.contains(&s.signal.as_str()));
        Weighed {
            level: if modelled.is_none() && !evidence {
                "UNSCORED"
            } else {
                self.level_of(score)
            },
            score,
            capped: why,
        }
    }

    /// `tlsOnlyElevation()`: without the new TLS client it would be LOW.
    // A hot path (every assessment): no span.
    pub(super) fn tls_only(&self, score: f64, signals: &[Raised]) -> bool {
        let tls = signals.iter().find(|s| s.signal == "new-tls-stack");
        let Some(factor) = tls.map(|s| s.factor).filter(|f| *f > 0.0) else {
            return false;
        };
        let other = signals.iter().any(|s| {
            s.signal != "new-tls-stack"
                && !LOWERING_ONLY.contains(&s.signal.as_str())
                && s.factor > 1.0
        });
        !other && score / factor < self.medium()
    }

    /// `deviceSignals()`: what the registered device says, or that there
    /// was none.
    fn device_signals(
        &self,
        fact: Option<&DeviceFact>,
        username: &str,
        enough: bool,
        factors: &Factors,
    ) -> Vec<Raised> {
        let mut out = Vec::new();
        let own = fact.is_some_and(|d| d.own);
        let mut add = |id: &str, evidence: String| {
            out.push(Raised::of(id, factors, evidence));
        };
        if let Some(d) = fact {
            if d.replayed {
                add("browser-token-replayed", d.id.clone());
            } else if d.status == "compromised" {
                add("compromised-device", d.id.clone());
            } else if d.compliance == "not-compliant" {
                add("non-compliant-device", d.id.clone());
            }
            if d.foreign {
                add("browser-token-foreign", d.id.clone());
            }
            if d.context_changed && !d.replayed {
                add("browser-context-changed", d.id.clone());
            }
        }
        if !own && enough && self.expects_device(username) {
            add(
                "unregistered-device",
                fact.map_or("none recognised".to_string(), |d| {
                    format!("another owner's device {}", d.id)
                }),
            );
        }
        if let Some(d) = fact.filter(|d| {
            d.own && d.status != "compromised" && d.compliance == "compliant"
        }) {
            let id = if d.attestation == "attested" {
                "compliant-attested-device"
            } else {
                "compliant-device"
            };
            add(id, d.id.clone());
        }
        out
    }

    fn expects_device(&self, username: &str) -> bool {
        self.on("devices.expectRegistered")
            || (!username.is_empty() && self.ports.holds_device(username))
    }

    /// `setDeviceLevel()`: the device is as risky as the sign-in it proved.
    fn set_device_level(&self, device: &DeviceFact, assessment: &Assessment) {
        let level = assessment.row.level.as_str();
        if device.id.is_empty() || rank(level) == 0 {
            return;
        }
        let signals = names(&assessment.raised());
        let reason = if signals.is_empty() {
            format!("the sign-in it proved scored {level}")
        } else {
            signals
        };
        if let Err(why) =
            self.ports.set_device_level(&device.id, level, &reason)
        {
            tracing::warn!(
                "{}risk: device {}'s risk level was not set to {level}: \
                 {why}.",
                tag(codes::STS_DEVICE_0036),
                device.id
            );
        }
    }

    /// `assess(input)` in the ambient realm: none where sign-ins are not
    /// assessed, or this one could not be, and the sign-in stands.
    #[tracing::instrument(level = "debug", skip_all)]
    pub async fn assess(self: &Arc<Self>, input: SignIn) -> Option<Assessment> {
        if !self.assesses() || input.subject.is_empty() {
            return None;
        }
        let began = Instant::now();
        match self.assess_now(&input).await {
            Ok(assessment) => {
                let took = began.elapsed().as_millis();
                self.assessed_in(i64::try_from(took).unwrap_or(i64::MAX));
                Some(assessment)
            }
            Err(e) => {
                lock(&self.tally).failed += 1;
                tracing::warn!(
                    "{}risk: a sign-in for {} at {} could not be assessed: \
                     {}. The sign-in stands.",
                    tag(codes::STS_RISK_0013),
                    input.subject,
                    input.door,
                    e.why
                );
                None
            }
        }
    }

    /// Refusals of the last hour that a filter counts.
    // A hot path (every assessment): no span.
    pub(super) async fn failures(
        &self,
        filter: FailureFilter,
    ) -> Result<i64, Refusal> {
        let filter = FailureFilter {
            since: self.an_hour_ago(),
            limit: 1,
            ..filter
        };
        let realm = realm::current_id();
        let found = self.history().list_failures(&realm, &filter).await;
        Ok(found.map_err(Refusal::store)?.total)
    }

    async fn evidence(
        self: &Arc<Self>,
        input: &SignIn,
        known: &Known,
        lists: &[(&'static str, &str)],
        browser: &Device,
        enough: bool,
    ) -> Result<(Vec<Raised>, Option<crate::authenticators::Model>), Refusal>
    {
        let factors = self.factors();
        let subject = input.subject.as_str();
        let context = &input.context;
        let credential = &context.credential;
        let mut out: Vec<Raised> = lists
            .iter()
            .map(|(category, of)| Raised::of(category, &factors, *of))
            .collect();
        if browser.bot {
            let named = if browser.browser.is_empty() {
                "unnamed"
            } else {
                &browser.browser
            };
            out.push(Raised::of("automated-client", &factors, named));
        }
        let model = match credential.aaguid.as_str() {
            "" => None,
            id => self.datasets.authenticator("aaguid", id).await?,
        };
        if let Some(listed) = model.as_ref().filter(|m| m.row.compromised) {
            let named = match listed.row.description.as_str() {
                "" => credential.aaguid.as_str(),
                named => named,
            };
            let said = format!("{named} ({})", listed.row.latest_status);
            out.push(Raised::of("authenticator-compromised", &factors, said));
        }
        let device = input.device.as_ref();
        out.extend(self.device_signals(
            device,
            &input.username,
            enough,
            &factors,
        ));
        let own = device.is_some_and(|d| d.own);
        if !own
            && enough
            && !context.device.is_empty()
            && !self.seen(subject, DEVICE_ID, &context.device).await?
        {
            let short: String = context.device.chars().take(12).collect();
            out.push(Raised::of("new-device", &factors, short));
        }
        let stack = context.stack();
        if enough
            && !stack.is_empty()
            && !self.seen(subject, TLS_STACK, stack).await?
        {
            out.push(Raised::of("new-tls-stack", &factors, stack));
        }
        if credential.kind == "federation" && !credential.fingerprint.is_empty()
        {
            let relationship = match credential.relationship.as_str() {
                "" => credential.fingerprint.as_str(),
                named => named,
            };
            let provider = format!("federation:{}", credential.fingerprint);
            if enough && !self.seen(subject, CREDENTIAL, &provider).await? {
                out.push(Raised::of(
                    "new-federated-provider",
                    &factors,
                    relationship,
                ));
            }
            if let Some(weight) = factors.relationships.get(relationship) {
                let id = "federated-provider-weight";
                out.push(Raised {
                    factor: *weight,
                    ..Raised::of(id, &factors, relationship)
                });
            }
        }
        let mine = FailureFilter {
            subject: subject.to_string(),
            exclude_doors: not_password_doors(),
            ..FailureFilter::default()
        };
        let refused = self.failures(mine).await?;
        if refused >= self.number("risk.accountFailureThreshold") {
            let said = refused.to_string();
            out.push(Raised::of("account-failures", &factors, said));
        }
        let replayed = self.replays(subject).await?;
        if replayed > 0 {
            let said = replayed.to_string();
            out.push(Raised::of("totp-replay", &factors, said));
        }
        let allowed = lists.iter().any(|(c, _)| *c == "operator-allow");
        if !known.prefix.is_empty() && !allowed {
            let refused = self.network_failures(&known.prefix).await?;
            if refused >= self.number("risk.networkFailureThreshold") {
                let said = refused.to_string();
                out.push(Raised::of("network-failures", &factors, said));
            }
            let made = FailureFilter {
                prefix: known.prefix.clone(),
                door: FEDERATED_SIGNUP_DOOR.into(),
                ..FailureFilter::default()
            };
            let made = self.failures(made).await?;
            if made >= self.number("risk.networkSignupThreshold") {
                let said = made.to_string();
                out.push(Raised::of("network-signups", &factors, said));
            }
        }
        Ok((out, model))
    }

    // A hot path (every assessment): no span.
    pub(super) async fn replays(&self, subject: &str) -> Result<i64, Refusal> {
        self.failures(FailureFilter {
            subject: subject.to_string(),
            door: TOTP_REPLAY_DOOR.into(),
            ..FailureFilter::default()
        })
        .await
    }

    // A hot path (every assessment): no span.
    pub(super) async fn network_failures(
        &self,
        prefix: &str,
    ) -> Result<i64, Refusal> {
        self.failures(FailureFilter {
            prefix: prefix.to_string(),
            exclude_doors: not_password_doors(),
            ..FailureFilter::default()
        })
        .await
    }

    /// The datasets a row was made with, as it records them.
    // A hot path (every assessment): no span.
    pub(super) fn read_from(known: &Known, more: Option<(&str, &str)>) -> Json {
        let mut out = known.datasets.clone();
        if let Some((dataset, version)) = more {
            out.insert(dataset.to_string(), json!(version));
        }
        out.insert("stale".into(), json!(known.stale));
        out.insert("attributions".into(), json!(known.credits));
        Json::Object(out)
    }

    /// The network, sealed address and lists of a row (`addressSealed` and
    /// those beside it).
    // A hot path (every assessment): no span.
    pub(super) fn place(
        &self,
        known: &Known,
        address: &str,
        sealing: bool,
    ) -> AssessmentRow {
        let asn = known.asn.as_ref();
        let geo = known.geo.as_ref().map(|(_, row)| row);
        AssessmentRow {
            realm: realm::current_id(),
            address_sealed: if sealing && !address.is_empty() {
                self.ports.seal_address(address)
            } else {
                String::new()
            },
            address_prefix: network_or_none(&known.prefix),
            asn: asn.map_or(0, |a| a.asn),
            as_org: asn.map(|a| a.as_org.clone()).unwrap_or_default(),
            country: geo.map(|g| g.country.clone()).unwrap_or_default(),
            subdivision: geo.map(|g| g.subdivision.clone()).unwrap_or_default(),
            city: geo.map(|g| g.city.clone()).unwrap_or_default(),
            latitude: geo.and_then(|g| g.latitude),
            longitude: geo.and_then(|g| g.longitude),
            accuracy_km: geo.map_or(0, |g| g.accuracy_km),
            ip_lists: known.lists.iter().map(|l| l.category.clone()).collect(),
            ..AssessmentRow::default()
        }
    }

    async fn assess_now(
        self: &Arc<Self>,
        input: &SignIn,
    ) -> Result<Assessment, Refusal> {
        let realm = realm::current_id();
        let subject = input.subject.as_str();
        let context = &input.context;
        let credential = &context.credential;
        let sealing = self.ports.sealed();
        let at = self.ports.now_ms();
        let known = self.datasets.lookup(&context.address, &realm).await?;
        let browser = Device::of(&input.user_agent);
        let asn = known.asn.as_ref().map_or(0, |a| a.asn);
        let geo = known.geo.as_ref().map(|(_, row)| row);
        let attempt = Attempt {
            ip: self.address_key(&context.address, sealing),
            asn: if asn == 0 {
                String::new()
            } else {
                asn.to_string()
            },
            country: geo.map(|g| g.country.clone()).unwrap_or_default(),
            ua: context.ua_fingerprint.clone(),
            browser: browser.browser.clone(),
            os: browser.os.clone(),
            device: browser.device.clone(),
        };
        let user = self.history_of(subject, &attempt).await?;
        let all = self.history_of(POPULATION, &attempt).await?;
        let minimum = self.minimum_history();
        let enough = user.n >= minimum;
        let scored = if enough {
            Scored::of(&attempt, &user, &all)
        } else {
            Scored::default()
        };
        let unscored_why = if enough {
            scored.why.to_string()
        } else if user.n > 0 {
            format!(
                "only {} earlier sign-in(s): fewer than risk.minimumHistory \
                 ({minimum}) is too little history to score",
                user.n
            )
        } else {
            FIRST.to_string()
        };
        let lists = self.counted_lists(&known, &context.address);
        let (signals, model) = self
            .evidence(input, &known, &lists, &browser, enough)
            .await?;
        let count = |level: &str| user.counts.get(level).copied().unwrap_or(0);
        let known_context = enough
            && !attempt.ua.is_empty()
            && count("ip") >= minimum
            && count("ua") >= minimum;
        let weighed = self.weigh(scored.score, &signals, known_context);
        let device = input.device.as_ref();
        let own = device.filter(|d| d.own);
        let set_aside: Vec<&str> = known
            .lists
            .iter()
            .filter(|l| signal(&l.category).is_some())
            .filter(|l| !lists.contains(&(l.category.as_str(), l.dataset)))
            .map(|l| l.category.as_str())
            .collect();
        let has = scored.score.is_some();
        let mut rows = vec![json!({
            "signal": MODEL,
            "score": scored.score.map(js::num),
            "factors": has.then(|| json!({ "ip": js::num(scored.ip),
                "ua": js::num(scored.ua), "user": js::num(scored.user) })),
            "terms": has.then(|| json!({ "users": scored.users,
                "signIns": scored.sign_ins,
                "userSignIns": scored.user_sign_ins })),
            "why": unscored_why, "knownContext": known_context,
            "unknown": attempt.unknown(), "capped": weighed.capped,
            "listsSetAside": set_aside, "device": device_on(device)
        })];
        rows.extend(signals.iter().map(Raised::to_json));
        let awaiting = input.device_awaited && !input.of_a_session;
        let new_country =
            enough && !attempt.country.is_empty() && count("country") == 0;
        let stack = context.stack();
        // Known as this person's once the sign-in has succeeded: what a
        // refused one used is not.
        let hold_stack = !stack.is_empty()
            && !input.of_a_session
            && input.session_id.is_empty();
        let version = model.as_ref().map(|m| ("fido.mds3", &*m.version));
        let row = AssessmentRow {
            id: sts_crypto::random::random_uuid()
                .map_err(|e| crate::import::unread(&e.to_string()))?,
            at,
            phase: phase(input).into(),
            door: input.door.clone(),
            subject: subject.to_string(),
            session_id: input.session_id.clone(),
            client_id: input.client_id.clone(),
            ua_hash: attempt.ua.clone(),
            ua_family: browser.browser.clone(),
            ua_os: browser.os.clone(),
            ua_platform: browser.device.clone(),
            bot: browser.bot,
            ja4: context.ja4.clone(),
            credential_kind: credential.kind.clone(),
            credential_hash: credential.fingerprint.clone(),
            aaguid: credential.aaguid.clone(),
            authenticator_cert: model
                .as_ref()
                .map(|m| m.row.certification_level.clone())
                .unwrap_or_default(),
            backup_eligible: credential.backup_eligible,
            backup_state: credential.backup_state,
            datasets: Engine::read_from(&known, version),
            signals: Json::Array(rows),
            score: weighed.score,
            level: weighed.level.to_string(),
            decision: "observe".into(),
            ..self.place(&known, &context.address, sealing)
        };
        let assessment = Assessment {
            row,
            tls_only: self.tls_only(weighed.score, &signals),
            alerts: alert_kinds(&signals, weighed.level, new_country),
            alerts_any_level: any_level_kinds(&signals, new_country),
            device_awaited: awaiting.then(|| Awaited {
                fingerprint: context.device.clone(),
                enough,
            }),
            tls_pending: if hold_stack {
                stack.to_string()
            } else {
                String::new()
            },
        };
        let history = self.history();
        history
            .record_assessment(&assessment.row)
            .await
            .map_err(Refusal::store)?;
        if !input.of_a_session {
            let moves =
                counted(subject, &attempt, context, own, awaiting, hold_stack);
            let moved = history.increment_counts(&realm, &moves, at).await;
            moved.map_err(Refusal::store)?;
        }
        let reason = match (names(&signals), scored.score) {
            (named, _) if !named.is_empty() => named,
            (_, Some(_)) => "the model".to_string(),
            (_, None) => unscored_why.clone(),
        };
        let standing = StandingRow {
            subject: subject.to_string(),
            score: weighed.score,
            level: weighed.level.to_string(),
            reason,
            last_assessment: assessment.row.id.clone(),
            updated_at: at,
            ..StandingRow::default()
        };
        if !input.session_id.is_empty() {
            let row = assessment.context_of(&input.session_id);
            let put = history.put_session_context(&row).await;
            put.map_err(Refusal::store)?;
        }
        let risk = Risk::of(&assessment);
        let change = self.change_of(&assessment, &risk, &input.username, None);
        self.stand(&input.username, standing, risk, change).await?;
        if let Some(d) = own.filter(|_| !input.of_a_session && !awaiting) {
            self.set_device_level(d, &assessment);
        }
        if hold_stack {
            self.hold_stack(&assessment);
        }
        if !input.session_id.is_empty() && !input.of_a_session {
            self.signed_in(&assessment, &input.username);
        }
        tracing::info!(
            "risk: {subject} at {} scored {} — {}{}.",
            input.door,
            if has {
                to_precision(weighed.score, 3)
            } else {
                format!("nothing ({unscored_why})")
            },
            weighed.level,
            if signals.is_empty() {
                String::new()
            } else {
                format!(" ({} signal(s))", signals.len())
            }
        );
        Ok(assessment)
    }

    /// What a change of level to an assessment's is.
    // A hot path (every assessment): no span.
    pub(super) fn change_of(
        &self,
        assessment: &Assessment,
        risk: &Risk,
        username: &str,
        claim: Option<String>,
    ) -> Change {
        let row = &assessment.row;
        Change {
            score: risk.score,
            signals: risk.signals.clone(),
            // A sign-in's own session is not there yet, and is not ended for
            // the risk of the one that will be.
            held_before: (row.phase == "user" && !username.is_empty())
                .then(|| self.ports.held_by(username))
                .flatten(),
            assessment: row.id.clone(),
            claim: claim.unwrap_or_else(|| row.id.clone()),
            ..Change::default()
        }
    }

    /// `amend()`: the assessment of a sign-in whose ceremony has since
    /// proved a device, or none. What is recorded of it follows in the
    /// background; one that awaited nothing is answered as it is.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn amend(
        self: &Arc<Self>,
        assessment: Assessment,
        device: Option<DeviceFact>,
        username: &str,
    ) -> Assessment {
        let Some(awaited) = assessment.device_awaited.clone() else {
            return assessment;
        };
        let own = device.as_ref().is_some_and(|d| d.own);
        let was = assessment.raised();
        let mut model = match assessment.model() {
            Json::Null => json!({ "signal": MODEL, "score": null }),
            held => held.clone(),
        };
        let modelled = model.get("score").and_then(Json::as_f64);
        let mut signals: Vec<Raised> = was
            .iter()
            .filter(|s| !OF_A_DEVICE.contains(&s.signal.as_str()))
            .filter(|s| !(own && s.signal == "new-device"))
            .cloned()
            .collect();
        signals.extend(self.device_signals(
            device.as_ref(),
            username,
            awaited.enough,
            &self.factors(),
        ));
        let known_context = js::truthy_opt(model.get("knownContext"));
        let weighed = self.weigh(modelled, &signals, known_context);
        model["capped"] = json!(weighed.capped);
        model["device"] = device_on(device.as_ref());
        let mut rows = vec![model];
        rows.extend(signals.iter().map(Raised::to_json));
        let rows = Json::Array(rows);
        let new_country =
            assessment.alerts.iter().any(|kind| kind == "new-country");
        let before = assessment.row.level.clone();
        let changed = before != weighed.level || rows != assessment.row.signals;
        let amended = Assessment {
            tls_only: self.tls_only(weighed.score, &signals),
            alerts: alert_kinds(&signals, weighed.level, new_country),
            alerts_any_level: any_level_kinds(&signals, new_country),
            device_awaited: None,
            row: AssessmentRow {
                signals: rows,
                score: weighed.score,
                level: weighed.level.to_string(),
                ..assessment.row
            },
            ..assessment
        };
        let of = device.as_ref().map_or("none".to_string(), |d| d.id.clone());
        tracing::info!(
            "risk: {}'s sign-in at {} {} ({of}).",
            amended.row.subject,
            amended.row.door,
            if changed {
                format!(
                    "was amended with its device: {before} to {}",
                    weighed.level
                )
            } else {
                "kept its score once its device was known".into()
            }
        );
        let (engine, name) = (self.clone(), username.to_string());
        let (kept, ambient) = (amended.clone(), realm::current());
        unit::background(
            "the record of a sign-in's risk is no part of the sign-in",
            realm::run(ambient, async move {
                let id = kept.row.id.clone();
                let done = engine
                    .record_amendment(kept, device, awaited, changed, &name)
                    .await;
                if let Err(e) = done {
                    tracing::warn!(
                        "{}risk: the amendment of assessment {id} with its \
                         device was not recorded: {}. The sign-in stands on \
                         it.",
                        tag(codes::STS_RISK_0047),
                        e.why
                    );
                }
            }),
        );
        amended
    }

    async fn record_amendment(
        self: &Arc<Self>,
        amended: Assessment,
        device: Option<DeviceFact>,
        awaited: Awaited,
        changed: bool,
        username: &str,
    ) -> Result<(), Refusal> {
        let row = &amended.row;
        let at = self.ports.now_ms();
        let history = self.history();
        let own = device.as_ref().filter(|d| d.own);
        let value =
            own.map_or(awaited.fingerprint, |d| format!("registered:{}", d.id));
        if !value.is_empty() {
            let moves = [one(&row.subject, DEVICE_ID, &value)];
            let moved = history.increment_counts(&row.realm, &moves, at).await;
            moved.map_err(Refusal::store)?;
        }
        if changed {
            let kept = history.amend_assessment(row).await;
            kept.map_err(Refusal::store)?;
            let named = names(&amended.raised());
            let standing = StandingRow {
                subject: row.subject.clone(),
                score: row.score,
                level: row.level.clone(),
                reason: if named.is_empty() {
                    "the model".into()
                } else {
                    named
                },
                last_assessment: row.id.clone(),
                updated_at: at,
                ..StandingRow::default()
            };
            let risk = Risk::of(&amended);
            let claim = Some(format!("{}:device", row.id));
            let change = self.change_of(&amended, &risk, username, claim);
            self.stand(username, standing, risk, change).await?;
        }
        if let Some(d) = own {
            self.set_device_level(d, &amended);
        }
        Ok(())
    }
}

fn phase(input: &SignIn) -> &'static str {
    if input.of_a_session {
        "session"
    } else {
        "user"
    }
}

fn one(subject: &str, feature: &str, value: &str) -> Move {
    Move {
        subject: subject.to_string(),
        feature: feature.to_string(),
        value: value.to_string(),
    }
}

/// What a sign-in adds to the person's history and to the realm's, each
/// once.
fn counted(
    subject: &str,
    attempt: &Attempt,
    context: &Context,
    own: Option<&DeviceFact>,
    awaiting: bool,
    hold_stack: bool,
) -> Vec<Move> {
    let mut out = BTreeSet::new();
    for who in [subject, POPULATION] {
        out.insert(one(who, "_total", ""));
        for (level, value) in attempt.known() {
            out.insert(one(who, level, value));
        }
    }
    for of in &FEATURES {
        let (first, _) = of.levels[0];
        for (level, _) in &of.levels[1..] {
            let value = attempt.at(level);
            if !value.is_empty() {
                let pair = format!("{}|{value}", attempt.at(first));
                let name = format!("{first}>{level}");
                out.insert(one(POPULATION, &name, &pair));
            }
        }
    }
    out.insert(one(POPULATION, "user", subject));
    let stack = context.stack();
    if !stack.is_empty() && !hold_stack {
        out.insert(one(subject, TLS_STACK, stack));
    }
    let device =
        own.map_or(context.device.clone(), |d| format!("registered:{}", d.id));
    if !device.is_empty() && !awaiting {
        out.insert(one(subject, DEVICE_ID, &device));
    }
    let credential = &context.credential;
    if !credential.fingerprint.is_empty() || !credential.kind.is_empty() {
        let value = format!("{}:{}", credential.kind, credential.fingerprint);
        out.insert(one(subject, CREDENTIAL, &value));
    }
    out.into_iter().collect()
}
