// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A QR CODE AS A PAGE SHOWS ONE (`Totp.qrSvgDataUri()`): an SVG in a
//! `data:` URI, error correction M, a margin of two modules, 240 pixels
//! wide. Drawn here and never by an image service: what it says is a secret.

use base64::Engine;
use qrcodegen::{QrCode, QrCodeEcc};

const MARGIN: i32 = 2;
const WIDTH: i32 = 240;

/// The picture of `text`; an error for one too long for any QR code.
#[tracing::instrument(level = "debug", skip_all)]
pub fn svg_data_uri(text: &str) -> Result<String, String> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium)
        .map_err(|e| e.to_string())?;
    let side = code.size() + 2 * MARGIN;
    let mut path = String::new();
    // One stroke for each run of dark modules in a row.
    for y in 0..code.size() {
        let mut x = 0;
        while x < code.size() {
            let from = x;
            // A module outside the code is light, which ends the last run.
            while code.get_module(x, y) {
                x += 1;
            }
            if x > from {
                path.push_str(&format!(
                    "M{} {}.5h{}",
                    from + MARGIN,
                    y + MARGIN,
                    x - from
                ));
            }
            x += 1;
        }
    }
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{WIDTH}\" \
         height=\"{WIDTH}\" viewBox=\"0 0 {side} {side}\" \
         shape-rendering=\"crispEdges\"><path fill=\"#ffffff\" \
         d=\"M0 0h{side}v{side}H0z\"/><path stroke=\"#000000\" \
         d=\"{path}\"/></svg>\n"
    );
    let text = base64::engine::general_purpose::STANDARD.encode(svg);
    Ok(format!("data:image/svg+xml;base64,{text}"))
}

#[cfg(test)]
#[path = "qr_tests.rs"]
mod tests;
