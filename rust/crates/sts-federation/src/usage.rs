// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What a relationship says has happened through it: how many signed in, who
//! last, for which application, and the last refusal. Each is a change of
//! the record alone; whoever calls it writes the entry, beside the sign-in
//! and never as part of it, so that two people signing in at once do not
//! refuse each other over a count.

use sts_registers::js;

use crate::record::{js_parse_int, Record};

const SEPARATOR: char = '|';

/// One application's part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplicationUse {
    pub application: String,
    pub authentications: i64,
    pub users: i64,
    pub last_user: String,
    pub last_seen: String,
}

fn packed(text: &str) -> String {
    text.replace(SEPARATOR, "~")
}

fn parsed(value: &str) -> Option<ApplicationUse> {
    let parts: Vec<&str> = value.split(SEPARATOR).collect();
    let at = |n: usize| js::trim(parts.get(n).copied().unwrap_or(""));
    if parts.len() < 2 || at(0).is_empty() {
        return None;
    }
    Some(ApplicationUse {
        application: at(0).to_string(),
        authentications: js_parse_int(at(1)) as i64,
        users: js_parse_int(at(2)) as i64,
        last_user: at(3).to_string(),
        last_seen: at(4).to_string(),
    })
}

/// `applicationUse(record)`: the most used first.
#[tracing::instrument(level = "debug", skip_all)]
pub fn by_application(record: &Record) -> Vec<ApplicationUse> {
    let mut all: Vec<ApplicationUse> = record
        .list("fedApplicationUse")
        .iter()
        .filter_map(|value| parsed(value))
        .collect();
    all.sort_by(|a, b| {
        b.authentications
            .cmp(&a.authentications)
            .then_with(|| js_order(&a.application, &b.application))
    });
    all
}

/// JavaScript's `<` on two strings. A hot path; no span.
pub(crate) fn js_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Somebody signed in (`recordUse()`). `application` is one this
/// relationship is configured for, or ''; `most` is
/// `federation.maxApplicationUse`.
#[tracing::instrument(level = "debug", skip_all)]
pub fn signed_in(
    record: &mut Record,
    user: &str,
    application: &str,
    most: usize,
    now: &str,
) {
    if record.text("fedFirstSeen").is_empty() {
        record.set("fedFirstSeen", now);
    }
    record.set("fedLastSeen", now);
    let more = |record: &Record, name: &str| {
        format!("{}", js_parse_int(record.text(name)) + 1.0)
    };
    record.set("fedAuthentications", more(record, "fedAuthentications"));
    let user = js::trim(user);
    if !user.is_empty() && user != record.text("fedLastUser") {
        record.set("fedUsers", more(record, "fedUsers"));
        record.set("fedLastUser", user);
    }
    let application = js::trim(application);
    if !application.is_empty() && record.is_relying() {
        count(record, application, user, most, now);
    }
    record.set("fedLastError", "");
    record.set("fedLastErrorAt", "");
}

fn count(
    record: &mut Record,
    application: &str,
    user: &str,
    most: usize,
    now: &str,
) {
    let key = packed(application);
    let mut all = by_application(record);
    let at = match all.iter().position(|one| one.application == key) {
        Some(at) => at,
        None if all.len() >= most => {
            tracing::warn!(
                "federation: {} already carries {} per-application counts, \
                 which is the cap (federation.maxApplicationUse, {most}), so \
                 \"{application}\" is not being counted separately. The \
                 relationship's own totals still include it.",
                record.id(),
                all.len()
            );
            return;
        }
        None => {
            all.push(ApplicationUse {
                application: key,
                ..ApplicationUse::default()
            });
            all.len() - 1
        }
    };
    let row = &mut all[at];
    row.authentications += 1;
    let user = packed(user);
    if !user.is_empty() && user != row.last_user {
        row.users += 1;
        row.last_user = user;
    }
    row.last_seen = now.to_string();
    let values = all
        .iter()
        .map(|one| {
            format!(
                "{}|{}|{}|{}|{}",
                packed(&one.application),
                one.authentications,
                one.users,
                packed(&one.last_user),
                packed(&one.last_seen)
            )
        })
        .collect();
    record.set_list("fedApplicationUse", values);
}

/// A sign-in was refused (`recordFailure()`).
#[tracing::instrument(level = "debug", skip_all)]
pub fn refused(record: &mut Record, why: &str, now: &str) {
    let why = if why.is_empty() {
        "refused, with no reason recorded"
    } else {
        why
    };
    record.set("fedLastError", why);
    record.set("fedLastErrorAt", now);
}
