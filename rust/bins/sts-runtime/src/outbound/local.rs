// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A GET over a Unix socket of this host (`requestLocalSocket()`): a
//! container engine's API. The socket is the administrator's to name, so
//! there is no host to vet and no peer to verify; the family's switch, its
//! times and its cap hold as for any request.

use hyper::header::{HeaderValue, ACCEPT, USER_AGENT};
use hyper::{HeaderMap, Method};
use url::Url;

use super::{
    Answer, Destination, Effect, Exchange, How, OutboundDoor, Unanswered,
    FEDERATION,
};

/// The host such a request names: there is none, and an engine asks for one.
const HOST: &str = "docker";

impl OutboundDoor {
    /// `path` as the API at `socket` answers it.
    #[tracing::instrument(level = "debug", skip(self))]
    pub async fn get_local(
        &self,
        socket: &str,
        path: &str,
    ) -> Result<Answer, Unanswered> {
        self.policy()
            .sends(&FEDERATION)
            .map_err(|why| Unanswered::new(How::Off, why))?;
        let unbuilt = |why: String| Unanswered::new(How::Build, why);
        let url = Url::parse(&format!("http://{HOST}{path}"))
            .map_err(|e| unbuilt(e.to_string()))?;
        let agent = HeaderValue::try_from(self.agent("federation"))
            .map_err(|e| unbuilt(e.to_string()))?;
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, agent);
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let cap = self.whole("federation.maxResponseBytes", 0);
        self.exchange(Exchange {
            to: Destination {
                host: HOST.to_string(),
                port: 80,
                address: None,
                path: Some(path.to_string()),
                tls: None,
            },
            local: Some(socket.to_string()),
            effect: Effect::Asks,
            url,
            method: Method::GET,
            headers,
            body: Vec::new(),
            timeout: self.millis("federation.outboundTimeoutMs", 1),
            cap: usize::try_from(cap).unwrap_or(0),
        })
        .await
    }
}
