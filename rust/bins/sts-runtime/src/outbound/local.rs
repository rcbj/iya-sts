// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A GET over a Unix socket of this host (`requestLocalSocket()`): a
//! container engine's API. The socket is the administrator's to name, so
//! there is no host to vet and no peer to verify; the family's switch, its
//! times and its cap hold as for any request.

use super::{
    timeout, Answer, Body, How, Keep, OutboundDoor, Request, Unanswered,
    FEDERATION,
};
use hyper::header;
use sts_core::unit;
use tokio::net::UnixStream;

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
        let wait = self.millis("federation.outboundTimeoutMs", 1);
        let cap = self.whole("federation.maxResponseBytes", 0);
        let cap = usize::try_from(cap).unwrap_or(0);
        let request = Request::builder()
            .uri(path)
            .header(header::HOST, "docker")
            .header(header::ACCEPT, "application/json")
            .header(header::USER_AGENT, self.agent("federation"))
            .header(header::CONNECTION, "close")
            .body(Body::empty())
            .map_err(|e| Unanswered::new(How::Build, e.to_string()))?;
        let asked = async {
            let stream =
                UnixStream::connect(socket).await.map_err(super::network)?;
            Self::converse(stream, request, wait, cap, Keep::Memory).await
        };
        let deadline = self.millis("federation.outboundDeadlineMs", 0);
        let deadline = deadline.max(wait);
        match unit::waiting(timeout(deadline, asked)).await {
            Ok(answered) => answered,
            Err(_) => Err(Unanswered::new(
                How::TimedOut,
                format!("it did not answer within {} ms", deadline.as_millis()),
            )),
        }
    }
}
