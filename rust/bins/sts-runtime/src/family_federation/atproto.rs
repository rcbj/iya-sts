// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A SIGN-IN THROUGH THE AT PROTOCOL (Bluesky): the request that is pushed
//! (`atprotoRedirect()`), its answer (`consumeAtprotoAnswer()`), and the
//! document that says who this service is as a client.

use axum::http::StatusCode;
use axum::response::Response;
use serde_json::{json, Map};
use sts_core::errors::{codes, ErrorCode};
use sts_core::log::tag;
use sts_federation::record::Record;
use sts_federation::relying::asks::{self, Parameters};
use sts_federation::relying::atproto::{self, Server};
use sts_federation::relying::flow::{Flow, Started};
use sts_federation::relying::oauth::{self, Sent};
use sts_federation::relying::sign_in::Signer;
use sts_federation::relying::Refused;
use sts_federation::{providers, rules, surface};
use sts_registers::people::encode_uri_component;

use super::dial::Fetched;
use super::fapi::with_nonce;
use super::ports::{relationship, Rules};
use super::{Step, Turn};

fn not_started() -> Box<Refused> {
    Refused::new(
        502,
        codes::STS_FED_0230,
        "Bluesky would not start the sign-in",
        "Its server metadata could not be read, or it refused the pushed \
         authorization request. Its client metadata has to be reachable at \
         this service's public https address.",
    )
}

fn not_taken(code: ErrorCode, why: &str) -> Box<Refused> {
    Refused::new(
        401,
        code,
        "The sign-in was refused",
        format!("Bluesky's answer was refused: {why}."),
    )
}

impl Turn<'_> {
    fn atproto_client(&self, record: &Record) -> String {
        format!(
            "{}{}/{}",
            self.arrived.base,
            surface::path("atprotoClient"),
            encode_uri_component(record.id())
        )
    }

    fn atproto_server(&self, issuer: &str) -> Option<Server> {
        let url = atproto::server_url(issuer);
        let said = self.dial().published("the server metadata", &url, None);
        atproto::server(said.document()?, issuer)
    }

    // `postWithDpop()`.
    fn atproto_post(
        &self,
        flow: &Flow,
        name: &str,
        url: &str,
        form: &Parameters,
    ) -> Fetched {
        let send = |nonce: &str| match self.proof(flow, "POST", url, nonce, "")
        {
            Ok(proof) => self.dial().bound(name, url, form, proof),
            Err(why) => Fetched::failed(url, codes::STS_FED_0247, why),
        };
        with_nonce("", send).0
    }

    /// `atprotoRedirect()`: where the browser is sent.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn atproto_request(
        &self,
        record: &Record,
        started: &Started,
    ) -> Step<String> {
        let server = self
            .atproto_server(record.text("fedPeer"))
            .ok_or_else(not_started)?;
        if let Some(problem) = atproto::proofs_problem(&server, record) {
            tracing::warn!(
                "{}federation: {}: {problem}.",
                tag(codes::STS_FED_0270),
                record.id()
            );
            return Err(Refused::new(
                502,
                codes::STS_FED_0270,
                "Bluesky would not start the sign-in",
                format!(
                    "Its server does not take DPoP proofs signed with the \
                     algorithm this relationship names (fedDpopAlg): \
                     {problem}."
                ),
            ));
        }
        let client = self.atproto_client(record);
        let mut form = Parameters::default();
        for (name, value) in [
            ("client_id", client.as_str()),
            ("response_type", "code"),
            ("redirect_uri", &asks::acs_url(&self.arrived.base, record)),
            ("scope", atproto::SCOPE),
            ("state", &started.handle),
            ("code_challenge", &started.flow.pkce_challenge),
            ("code_challenge_method", "S256"),
        ] {
            form.set(name, value);
        }
        let name = "the pushed authorization request endpoint";
        let said =
            self.atproto_post(&started.flow, name, &server.pushed, &form);
        let uri = said.document().and_then(|d| d["request_uri"].as_str());
        let uri = uri.filter(|uri| !uri.is_empty()).ok_or_else(|| {
            tracing::warn!(
                "federation: {}: the pushed request was not taken ({}).",
                record.id(),
                said.why
            );
            not_started()
        })?;
        let mut to = Parameters::default();
        to.set("client_id", client);
        to.set("request_uri", uri);
        Ok(to.after(&server.authorize))
    }

    /// `atprotoSubjectProblem()`: why a DID is not to be believed.
    #[tracing::instrument(level = "debug", skip(self, record))]
    pub fn did_problem(
        &self,
        record: &Record,
        did: &str,
    ) -> Option<&'static str> {
        if !atproto::is_plc(did) {
            return Some("its subject is not a did:plc");
        }
        let settings = &self.deps().settings;
        let directory = settings.value_of("federation.atprotoPlcDirectory");
        let directory = directory.as_str();
        let directory = directory.strip_suffix('/').unwrap_or(directory);
        let url = format!("{directory}/{did}");
        let said = self.dial().published("the DID directory", &url, None);
        let at = said.document().and_then(|d| atproto::data_server(d, did));
        let Some(at) = at else {
            return Some("the directory names no data server for it");
        };
        let url = format!("{at}/.well-known/oauth-protected-resource");
        let said = self.dial().published("the data server", &url, None);
        let issuer = record.text("fedPeer");
        let names = said
            .document()
            .is_some_and(|d| atproto::names_issuer(d, issuer));
        (!names).then_some("its data server does not name this issuer")
    }

    /// `consumeAtprotoAnswer()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn atproto_answer(
        &mut self,
        record: &Record,
        flow: &Flow,
        params: &Sent,
    ) -> Step<Response> {
        let issuer = record.text("fedPeer");
        let code = oauth::sent(params, "code");
        let ours = oauth::sent(params, "iss") == issuer && !code.is_empty();
        let server = ours.then(|| self.atproto_server(issuer)).flatten();
        let server = server.ok_or_else(|| {
            let why = "it names another issuer, or no code";
            not_taken(codes::STS_FED_0231, why)
        })?;
        let mut form = Parameters::default();
        for (name, value) in [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &asks::acs_url(&self.arrived.base, record)),
            ("client_id", &self.atproto_client(record)),
            ("code_verifier", &flow.pkce_verifier),
        ] {
            form.set(name, value);
        }
        let name = "the token endpoint";
        let said = self.atproto_post(flow, name, &server.token, &form);
        let tokens = said.document().and_then(|d| d.as_object());
        let did = tokens.and_then(atproto::subject).ok_or_else(|| {
            let why = "the code could not be redeemed";
            not_taken(codes::STS_FED_0231, why)
        })?;
        if let Some(why) = self.did_problem(record, &did) {
            return Err(not_taken(codes::STS_FED_0232, why));
        }
        let mut sources = Map::new();
        sources.insert("token".into(), json!({ "sub": did }));
        let address = record.trimmed("fedUserinfoUrl");
        if !address.is_empty() {
            let mut asked = Parameters::default();
            asked.set("actor", did.as_str());
            let url = asked.after(address);
            let said = self.dial().published("fedUserinfoUrl", &url, None);
            if let Some(profile) = said.document() {
                sources.insert("userinfo".into(), profile.clone());
            }
        }
        let by = Signer::Did { did: did.clone() };
        self.read_and_complete(record, flow, sources, did, by)
    }

    /// `atprotoClientEndpoint()`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn atproto_document(&mut self) -> Step<Response> {
        let id = self.arrived.last_segment();
        let found = relationship(&self.fed.shared, &id)
            .filter(|one| providers::adapts(one, "atproto-oauth"))
            .filter(|one| rules::usable(&Rules(self.deps()), one));
        let Some(record) = found else {
            let mut out = sts_http::typed_text(
                "text/plain; charset=utf-8",
                "There is no such client.".to_string(),
            );
            *out.status_mut() = StatusCode::NOT_FOUND;
            return Ok(sts_http::mark(out, codes::STS_FED_0233));
        };
        let name = match record.text("fedName") {
            "" => record.id(),
            name => name,
        };
        let said = atproto::client_metadata(
            &self.atproto_client(&record),
            &asks::acs_url(&self.arrived.base, &record),
            name,
        );
        Ok(sts_http::typed_text(
            "application/json; charset=utf-8",
            said.to_string(),
        ))
    }
}
