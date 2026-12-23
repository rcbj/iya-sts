// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! OpenID Connect Front-Channel Logout's fan-out against Node as it is now:
//! `frontchannel-node.json`, which `tests/tools/frontchannel-vectors.js`
//! writes. The directory is `STS_CRYPTO_VECTORS`, never committed; without
//! the recording this test says so and passes, unless
//! `STS_TEST_REQUIRE_VECTORS` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)] // a test file

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};
use sts_logout::frontchannel::FrontchannelLogout;
use sts_logout::ports::FrontChannelPort;
use sts_oauth::clients::Clients;
use sts_oauth::logout_endpoint::LogoutChannels;

struct Table(Value);

impl Clients for Table {
    fn client_config_of(&self, client_id: &str) -> Value {
        self.0[client_id].clone()
    }

    fn declared_flows_of(&self, _client_id: &str) -> Option<Value> {
        None
    }
}

#[test]
fn the_fan_out_is_nodes() {
    let is_required = std::env::var_os("STS_TEST_REQUIRE_VECTORS").is_some();
    let dir = std::env::var("STS_CRYPTO_VECTORS").unwrap_or_default();
    let file = Path::new(&dir).join("frontchannel-node.json");
    let node: Value = match std::fs::read(&file) {
        Ok(held) => serde_json::from_slice(&held).unwrap(),
        Err(e) => {
            assert!(!is_required, "{}: {e}", file.display());
            eprintln!("{} is not there: not checked", file.display());
            return;
        }
    };
    let settings =
        sts_core::settings::Settings::new(json!({}), Default::default());
    let made = FrontchannelLogout {
        settings: Arc::new(settings),
        clients: Arc::new(Table(node["clients"].clone())),
    };
    let issuer = node["issuer"].as_str().unwrap();
    let sessions = node["sessions"].as_array().unwrap();
    assert!(sessions.len() > 10);
    for one in sessions {
        let session = &one["session"];
        let rows = FrontChannelPort::notifications_for(&made, session, issuer);
        assert_eq!(json!(made.clients_of(session)), one["clients"]);
        assert_eq!(json!(rows), one["rows"], "{session}");
        assert_eq!(json!(made.render(&rows)), one["html"], "{session}");
        assert_eq!(json!(made.frame_origins_of(&rows)), one["origins"]);
        assert_eq!(
            json!(made.content_security_policy_for(&rows)),
            one["policy"],
            "{session}"
        );
    }
}
