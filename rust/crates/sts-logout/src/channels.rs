// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! Both channels as `/oauth2/logout` reads them.

use std::sync::Arc;

use serde_json::Value;
use sts_oauth::logout_endpoint::LogoutChannels;

use crate::backchannel::BackChannel;
use crate::frontchannel::FrontChannel;
use crate::ports::{BackchannelPort as _, FrontChannelPort as _};

/// The front and the back channel.
pub struct Channels {
    pub front: Arc<FrontChannel>,
    pub back: Arc<BackChannel>,
}

impl LogoutChannels for Channels {
    fn mark(&self) -> Value {
        self.back.mark()
    }

    fn deliveries_for(&self, ids: &[String], mark: &Value) -> Vec<Value> {
        self.back.deliveries_for(ids, mark)
    }

    fn render_deliveries(&self, rows: &[Value]) -> String {
        self.back.render(rows)
    }

    fn front_enabled(&self) -> bool {
        self.front.enabled()
    }

    fn notifications_for(&self, session: &Value, issuer: &str) -> Vec<Value> {
        self.front.notifications_for(session, issuer)
    }

    fn render_notifications(&self, rows: &[Value]) -> String {
        self.front.render(rows)
    }

    /// The service's policy, with `frame-src` for the frames drawn.
    fn content_security_policy_for(&self, rows: &[Value]) -> String {
        let origins = self.front.frame_origins_of(rows).join(" ");
        let framed = [("frame-src", Some(origins.as_str()))];
        let relaxed = if origins.is_empty() { &[][..] } else { &framed };
        sts_http::csp::content_security_policy(relaxed)
    }
}
