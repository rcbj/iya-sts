// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-FileCopyrightText: 2022 Stephan Wiefling
// SPDX-License-Identifier: BUSL-1.1

//! THE RISK SCORE OF ONE SIGN-IN (`risk/risk_model.ts`): Freeman, Jain,
//! Dürmuth, Biggio and Giacinto, "Who Are You? A Statistical Approach to
//! Measuring User Authenticity", NDSS 2016, equation 7, without per-member
//! attack data.
//!
//! ```text
//! risk = Π over features f of  p_global(f) / p_user(f)
//!        × (1 / number of users) / (user's sign-ins / all sign-ins)
//! ```
//!
//! A feature is a hierarchy, each level weighted: the address, its network
//! and its country; the User-Agent, its browser, its system and its kind of
//! device. **The score is no probability, and 1 is not its natural line**:
//! a threshold is chosen from what a deployment's own sign-ins score.
//!
//! **Every sum and product is in Node's order**, so that a score is the same
//! number to its last bit and a sign-in on a threshold is decided alike.
//!
//! It follows the code of `das-group/rba-algorithm`, whose notice travels
//! with it:
//!
//! > MIT License
//! >
//! > Copyright (c) 2022 Stephan Wiefling / Data and Application Security
//! > Group
//! >
//! > Permission is hereby granted, free of charge, to any person obtaining a
//! > copy of this software and associated documentation files (the
//! > "Software"), to deal in the Software without restriction, including
//! > without limitation the rights to use, copy, modify, merge, publish,
//! > distribute, sublicense, and/or sell copies of the Software, and to
//! > permit persons to whom the Software is furnished to do so, subject to
//! > the following conditions:
//! >
//! > The above copyright notice and this permission notice shall be included
//! > in all copies or substantial portions of the Software.
//! >
//! > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
//! > OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! > MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
//! > IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
//! > CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
//! > TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
//! > SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

use std::collections::HashMap;

/// A feature: its name, and its levels with their weights, the finest first.
/// A level's name is the feature its counts are kept under.
#[derive(Debug)]
pub struct Feature {
    pub name: &'static str,
    pub levels: &'static [(&'static str, f64)],
}

/// `FEATURES`.
pub const FEATURES: [Feature; 2] = [
    Feature {
        name: "ip",
        levels: &[("ip", 0.6), ("asn", 0.3), ("country", 0.1)],
    },
    Feature {
        name: "ua",
        levels: &[
            ("ua", 0.538_665_384_055_135_9),
            ("browser", 0.268_045_149_862_566_6),
            ("os", 0.188_182_951_001_095_36),
            ("device", 0.005_106_515_081_202_152_5),
        ],
    },
];

/// What a sign-in had at each level.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attempt {
    pub ip: String,
    pub asn: String,
    pub country: String,
    pub ua: String,
    pub browser: String,
    pub os: String,
    pub device: String,
}

impl Attempt {
    /// The value at a level. An empty one above the first is a lookup that
    /// found nothing, which is unseen and not a value everybody shares
    /// (`missing()`); at the first it is what the client did.
    // Hot path (every level of every score): no span.
    pub fn at(&self, level: &str) -> &str {
        match level {
            "ip" => &self.ip,
            "asn" => &self.asn,
            "country" => &self.country,
            "ua" => &self.ua,
            "browser" => &self.browser,
            "os" => &self.os,
            "device" => &self.device,
            _ => "",
        }
    }

    /// The levels that count: each first one, and each other that is known.
    // Hot path: no span.
    pub fn known(&self) -> impl Iterator<Item = (&'static str, &str)> {
        FEATURES.iter().flat_map(move |f| {
            f.levels
                .iter()
                .enumerate()
                .map(|(i, (level, _))| (i, *level, self.at(level)))
                .filter(|(i, _, value)| *i == 0 || !value.is_empty())
                .map(|(_, level, value)| (level, value))
        })
    }

    /// `unknownLevels()`: the lookups that found nothing.
    #[tracing::instrument(level = "trace", skip_all)]
    pub fn unknown(&self) -> Vec<&'static str> {
        FEATURES
            .iter()
            .flat_map(|f| f.levels.iter().skip(1))
            .map(|(level, _)| *level)
            .filter(|level| self.at(level).is_empty())
            .collect()
    }
}

/// A history, as counts: a person's or the realm's. The distinct counts are
/// asked of the realm's alone.
#[derive(Clone, Debug, Default)]
pub struct History {
    /// How many sign-ins it holds.
    pub n: i64,
    /// How many people have signed in.
    pub users: i64,
    /// Of this attempt's value at each level.
    pub counts: HashMap<&'static str, i64>,
    /// How many values a level has.
    pub distinct: HashMap<&'static str, i64>,
    /// How many a level has among the sign-ins that share the attempt's
    /// value at the first level of its feature.
    pub within: HashMap<&'static str, i64>,
}

fn of(counts: &HashMap<&'static str, i64>, level: &str) -> i64 {
    counts.get(level).copied().unwrap_or(0)
}

/// What a sign-in scored.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Scored {
    /// None where there is nothing to score against, and `why`.
    pub score: Option<f64>,
    pub why: &'static str,
    /// The two features' ratios and the user's term: they multiply to the
    /// score.
    pub ip: f64,
    pub ua: f64,
    pub user: f64,
    pub users: i64,
    pub sign_ins: i64,
    pub user_sign_ins: i64,
}

pub const FIRST: &str =
    "the first sign-in: there is no history to compare it with";
const NO_POPULATION: &str = "no population history yet";

/// `likelihood()`.
fn likelihood(seen: i64, n: i64, unseen: i64, smoothing: bool) -> f64 {
    let (count, all) = (seen as f64, n as f64);
    let u = if smoothing || seen == 0 {
        unseen as f64
    } else {
        0.0
    };
    if seen > 0 {
        (count / all) * (1.0 - u / (all + u))
    } else if smoothing {
        1.0 / (all + u)
    } else {
        0.0
    }
}

/// The distinct values of every level below the first, plus one
/// (`unseen()`). Only the first level of a feature is ever smoothed.
fn unseen(feature: &Feature, counts: &HashMap<&'static str, i64>) -> i64 {
    let below = feature.levels.iter().skip(1);
    1 + below.map(|(level, _)| of(counts, level)).sum::<i64>()
}

/// `featureLikelihood()`: the population's first level is smoothed, and
/// nothing of a person's.
fn feature_likelihood(
    history: &History,
    feature: &Feature,
    attempt: &Attempt,
    smooth: bool,
) -> f64 {
    let mut total = 0.0;
    for (i, (level, weight)) in feature.levels.iter().enumerate() {
        if i > 0 && attempt.at(level).is_empty() {
            continue;
        }
        let smoothing = smooth && i == 0;
        let seen = of(&history.counts, level);
        let (inside, whole) = if !smoothing {
            (0, 0)
        } else {
            let whole = unseen(feature, &history.distinct);
            // No row has the value: nothing is distinct among none.
            let inside = match seen {
                0 => 1,
                _ => unseen(feature, &history.within),
            };
            (inside, whole)
        };
        total += weight
            * (likelihood(seen, seen, inside, smoothing)
                * likelihood(seen, history.n, whole, smoothing));
    }
    total
}

impl Scored {
    /// `RiskModel.score(attempt, user, population)`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn of(attempt: &Attempt, user: &History, all: &History) -> Scored {
        let none = |why| Scored {
            why,
            ..Scored::default()
        };
        if user.n <= 0 {
            return none(FIRST);
        }
        if all.n <= 0 || all.users <= 0 {
            return none(NO_POPULATION);
        }
        let mut risk = 1.0;
        let mut ratios = [0.0; 2];
        for (ratio, feature) in ratios.iter_mut().zip(&FEATURES) {
            let mut local = feature_likelihood(user, feature, attempt, false);
            let global = feature_likelihood(all, feature, attempt, true);
            // Never seen of this person at any level.
            if local == 0.0 {
                local = global / 4.0;
            }
            *ratio = if local > 0.0 { global / local } else { 0.0 };
            risk *= *ratio;
        }
        let of_the_person = user.n as f64 / all.n as f64;
        let term = (1.0 / all.users as f64) / of_the_person;
        Scored {
            score: Some(risk * term),
            why: "",
            ip: ratios[0],
            ua: ratios[1],
            user: term,
            users: all.users,
            sign_ins: all.n,
            user_sign_ins: user.n,
        }
    }
}
