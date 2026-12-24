// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The operations whose answer is a file or a drawing: a reading that gives
//! none is a failure with a code and never an empty 200, and none that the
//! model answers with something other than JSON is routed as JSON.

#![allow(clippy::unwrap_used)] // tests

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Value as Json};
use sts_core::errors::codes;
use sts_mgmt_api::document;
use sts_mgmt_api::operations::OPERATIONS;
use sts_mgmt_api::router::{drawing, file, FILES};
use sts_mgmt_api::routing::{handler_of, Handler};

fn failed(what: &str, answer: &Response) {
    let status = answer.status();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
    let code = sts_http::code_of(answer);
    assert_eq!(code, Some(codes::STS_API_0139), "{what}");
    assert!(answer.headers().get("content-disposition").is_none());
}

#[test]
fn a_reading_that_gives_no_file_is_a_failure() {
    for operation in FILES {
        let row = operation.row();
        let whole = json!({
            "filename": "a.json", "contentType": "application/json",
            "content": "{}",
        });
        let sent = file(row, &whole);
        assert_eq!(sent.status(), StatusCode::OK, "{}", row.id);
        assert_eq!(
            sent.headers()["content-disposition"],
            "attachment; filename=\"a.json\"",
        );
        for name in ["filename", "contentType", "content"] {
            for value in [json!(""), json!(null), json!(7)] {
                let mut lacking = whole.clone();
                lacking[name] = value;
                let what = format!("{} without {name}", row.id);
                failed(&what, &file(row, &lacking));
            }
        }
        // What the other reading of the evidence answered.
        let other = json!({ "username": "p0", "evidence": {} });
        failed(row.id, &file(row, &other));
        let mut unknown = whole.clone();
        unknown["contentType"] = json!("application/x-nothing");
        failed(row.id, &file(row, &unknown));
    }
    failed("a drawing", &drawing(&json!({ "svg": "" })));
}

/// An operation that answers with a file or a drawing is drawn as one from
/// the day it is routed.
#[test]
fn what_the_model_answers_with_a_file_is_drawn_as_one() {
    let mut seen = 0;
    for row in OPERATIONS {
        let Some(handler) = handler_of(row.operation) else {
            continue;
        };
        let said = document::operation(row.kind, row.method, row.path);
        let content = said.map(|op| op["responses"]["200"]["content"].clone());
        let kinds: Vec<String> = match &content {
            Some(Json::Object(kinds)) => kinds.keys().cloned().collect(),
            _ => Vec::new(),
        };
        let other = kinds.iter().find(|kind| {
            !kind.contains("json") && kind.as_str() != "image/svg+xml"
        });
        if let Some(kind) = other {
            seen += 1;
            let is_drawn = FILES.contains(&row.operation);
            assert!(is_drawn, "{} answers {kind} and is no file", row.id);
        }
        if FILES.contains(&row.operation) {
            // The one handler the router draws a file for.
            assert!(matches!(handler, Handler::Family), "{}", row.id);
        }
    }
    assert!(seen > 0, "the model names no file any more");
}
