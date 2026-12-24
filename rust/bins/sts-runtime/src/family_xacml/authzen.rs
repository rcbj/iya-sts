// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE TWO AUTHZEN DOCUMENTS A REMOTE PEP PULLS, behind the points' own
//! gate and with a token each, as its policies are. What is in them is
//! [`Authzen`]'s.

use sts_core::errors::codes;
use tokio::runtime::Handle;

use super::pep::Pulled;
use super::{fail, Arrived, Told, Xacml};
use crate::family_authzen::{Authzen, Edge};

impl From<Edge> for Pulled {
    fn from(edge: Edge) -> Pulled {
        Pulled {
            token: edge.token,
            body: edge.body,
            revision: None,
        }
    }
}

impl Xacml {
    /// `GET /xacml/pep/authzen-catalogue`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pull_authzen_catalogue(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Told {
        let asking = "a remote PEP AuthZEN catalogue pull";
        self.point(rt, sent, "read", asking)?;
        let authzen = Authzen::over(self.shared.clone());
        let Some(edge) = authzen.edge_catalogue() else {
            return Err(Box::new(fail(
                500,
                codes::STS_FGA_0108,
                "server_error",
                "Which applications enforce fine-grained authorization could \
                 not be read, so the AuthZEN catalogue is not sent; keep the \
                 one held.",
            )));
        };
        Ok(Pulled::from(edge).answer(sent))
    }

    /// `GET /xacml/pep/authzen-callers`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(super) fn pull_authzen_callers(
        &self,
        rt: &Handle,
        sent: &Arrived,
    ) -> Told {
        let asking = "a remote PEP AuthZEN caller pull";
        self.point(rt, sent, "read", asking)?;
        let authzen = Authzen::over(self.shared.clone());
        Ok(Pulled::from(authzen.edge_callers()).answer(sent))
    }
}
