// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Values as the service's other half reads them: a row of a store may have
//! been written by either. Each is one look at one value on every request,
//! so none carries a span (the logging rule's exemption).

use serde_json::Value as Json;

/// `String(value || '')`: a member as text, `""` where it is none.
pub fn text(value: Option<&Json>) -> String {
    match value {
        Some(Json::String(text)) => text.clone(),
        Some(Json::Number(n)) if n.as_f64() != Some(0.0) => n.to_string(),
        Some(Json::Bool(true)) => "true".to_string(),
        _ => String::new(),
    }
}

/// A member as text.
pub fn member(row: &Json, name: &str) -> String {
    text(row.get(name))
}

/// A member of a form's body as text.
pub fn member_of(body: &serde_json::Map<String, Json>, name: &str) -> String {
    text(body.get(name))
}

/// `Number(value) || 0`, whole.
pub fn number(value: Option<&Json>) -> i64 {
    match value {
        Some(Json::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|n| n as i64))
            .unwrap_or(0),
        Some(Json::String(text)) => {
            text.trim().parse::<f64>().map_or(0, |n| n as i64)
        }
        _ => 0,
    }
}

/// The strings of a list; a value that is no list is one.
pub fn list(value: Option<&Json>) -> Vec<String> {
    match value {
        Some(Json::Array(all)) => all
            .iter()
            .map(|one| text(Some(one)))
            .filter(|one| !one.is_empty())
            .collect(),
        one => Some(text(one))
            .into_iter()
            .filter(|t| !t.is_empty())
            .collect(),
    }
}

/// A string's length there: UTF-16 units.
pub fn length(text: &str) -> usize {
    text.encode_utf16().count()
}

/// `/^[^\x00-\x1f\x7f]+$/`.
pub fn is_printable(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(|c| c.is_ascii_control())
}
