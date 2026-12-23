// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

#![allow(clippy::unwrap_used)]

use super::*;

fn drawn(text: &str) -> String {
    let uri = svg_data_uri(text).unwrap();
    let body = uri.strip_prefix("data:image/svg+xml;base64,").unwrap();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn the_strokes_are_the_modules_of_the_code() {
    let text = "otpauth://totp/IYA:ann?secret=GEZDGNBVGY3TQOJQ&issuer=IYA";
    let svg = drawn(text);
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).unwrap();
    let path = svg.split("stroke=\"#000000\" d=\"").nth(1).unwrap();
    let path = path.split('"').next().unwrap();
    let mut dark = std::collections::HashSet::new();
    for run in path.split('M').skip(1) {
        let (at, long) = run.split_once('h').unwrap();
        let (x, y) = at.split_once(' ').unwrap();
        let x: i32 = x.parse().unwrap();
        let y: i32 = y.strip_suffix(".5").unwrap().parse().unwrap();
        for i in 0..long.parse::<i32>().unwrap() {
            dark.insert((x + i - MARGIN, y - MARGIN));
        }
    }
    for y in 0..code.size() {
        for x in 0..code.size() {
            assert_eq!(dark.contains(&(x, y)), code.get_module(x, y));
        }
    }
}

#[test]
fn what_is_too_long_is_an_error() {
    assert!(svg_data_uri(&"x".repeat(4000)).is_err());
}
