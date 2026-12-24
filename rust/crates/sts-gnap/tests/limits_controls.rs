// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A right's limits as controls: every value goes through the page's
//! escaper, and each control has the name its answer is read back by.

use serde_json::json;
use sts_gnap::limits_form::controls;

#[test]
fn every_limit_is_a_control_and_every_value_is_escaped() {
    let limits = json!({
        "amount": "100<", "currency": "EUR<",
        "receiver": ["a<", "b"], "count": 3,
        "interval": "R<", "window": { "notBefore": "x<" },
    });
    let esc = |text: &str| text.replace('<', "&lt;");
    let drawn = controls(&limits, 1, 2, &esc);
    for control in [
        "name=\"lim_t1r2_amount\" value=\"100&lt;\"",
        " EUR&lt;</div>",
        "name=\"lim_t1r2_count\" value=\"3\"",
        "name=\"lim_t1r2_receiverShown\" value=\"1\"",
        "name=\"lim_t1r2_receiver\" value=\"a&lt;\" checked> a&lt;</label>",
        "name=\"lim_t1r2_receiver\" value=\"b\" checked> b</label>",
        "name=\"lim_t1r2_interval\" value=\"R&lt;\"",
        "name=\"lim_t1r2_notBefore\" value=\"x&lt;\"",
        "name=\"lim_t1r2_notAfter\" value=\"\"",
    ] {
        assert!(drawn.contains(control), "{control}: {drawn}");
    }
    assert_eq!(drawn.matches("EUR").count(), 1, "{drawn}");
    for raw in ["a<", "100<", "R<", "x<"] {
        assert!(!drawn.contains(raw), "{drawn}");
    }
    assert_eq!(controls(&json!(null), 0, 0, &esc), "");
}
