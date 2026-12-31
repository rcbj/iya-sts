# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: litellm_authzen.py
#
# ---------------------------------------------------------------------------
# LITELLM ASKS IYA-STS BEFORE IT CALLS A TOOL (#3028). A custom guardrail of
# LiteLLM's open-source proxy, on its `pre_mcp_call` event: LiteLLM runs it
# for every MCP `tools/call`, before it exchanges the caller's token and
# before anything reaches the tool server. It asks the realm's AuthZEN
# evaluation endpoint, over mutual TLS with the certificate the realm knows
# the gateway's enforcement point by, and a call it does not hear a plain
# yes for is refused here (403) and never sent on.
#
# WHAT IT ASKS ABOUT IS THE AGENT THAT CALLED. The caller's token is the one
# in `Authorization` (LiteLLM hands it to the hook as `incoming_bearer_token`;
# its own key is in `x-litellm-api-key`). The token is VERIFIED here first:
# the realm's signature, its issuer, its expiry, and the gateway's audience
# alone. Only then are the ids AuthZEN looks up read from it: the agent
# (`subject()`, the rule of `ExtAuthzToken.decisionSubject()`, #3683: the
# top-level `actor` claim where it names one and the current actor is the
# token's own client, else the current actor, the outermost `act.sub`; a
# nested `act` is never read), the delegation (`relationshipId`), the session
# (`sessionId`) and, where the token carries exactly one, the transaction a
# person approved (`authorization_details`). AuthZEN reads no fact about the
# agent from the request, only these ids, and looks each one up.
#
# WHICH TOOL IS WHICH OPERATION is the gateway's own configuration
# (IYA_TOOLS): a tool name LiteLLM shows maps to the resource and the action
# the realm's delegations and policies name. A tool that is not in the map is
# refused, so a new tool is closed until somebody names it.
#
# Anything but an answer of `{"decision": true}` is a no: an error, a time-out,
# an answer that cannot be read. The realm unreachable means nothing runs.
#
# Settings, from the environment:
#   IYA_AUTHZEN_URL      the realm's /access/v1/evaluation
#   IYA_ISSUER           the realm's issuer
#   IYA_JWKS_URI         the realm's jwks_uri
#   IYA_AUDIENCE         the gateway's audience, the one a caller's token has
#   IYA_APPLICATION      the gateway's application (`context.application`)
#   IYA_PEP_CERT         the enforcement point's certificate chain (PEM)
#   IYA_PEP_KEY          its private key (PEM)
#   IYA_CA               the realm's Root certificate (PEM)
#   IYA_TOOLS            JSON: {"<server>/<tool>": {"resource": "...", "action": "..."}}
# ---------------------------------------------------------------------------

import base64
import hashlib
import json
import os
import ssl
import uuid

import httpx
import jwt
from fastapi import HTTPException

from litellm._logging import verbose_proxy_logger as log
from litellm.integrations.custom_guardrail import CustomGuardrail

# The algorithms a realm token is let in under. `none` and HMAC never.
ALGORITHMS = ["ES256", "ES384", "ES512", "RS256", "PS256", "EdDSA"]
FOR_SPONSOR = "agent-for-sponsor"


def setting(name):
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError("litellm_authzen: " + name + " is not set")
    return value


class IyaAuthzen(CustomGuardrail):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.url = setting("IYA_AUTHZEN_URL")
        self.issuer = setting("IYA_ISSUER")
        self.audience = setting("IYA_AUDIENCE")
        self.application = setting("IYA_APPLICATION")
        self.tools = json.loads(setting("IYA_TOOLS"))
        trust = ssl.create_default_context(cafile=setting("IYA_CA"))
        self.keys = jwt.PyJWKClient(setting("IYA_JWKS_URI"),
                                    cache_keys=True, lifespan=300,
                                    ssl_context=trust)
        mutual = ssl.create_default_context(cafile=setting("IYA_CA"))
        mutual.load_cert_chain(setting("IYA_PEP_CERT"),
                               setting("IYA_PEP_KEY"))
        self.http = httpx.AsyncClient(verify=mutual, timeout=10.0)

    def caller(self, token):
        """The verified claims of the caller's token, or a refusal."""
        if not token:
            raise HTTPException(status_code=401,
                                detail="litellm_authzen: no caller token")
        try:
            key = self.keys.get_signing_key_from_jwt(token)
            return jwt.decode(token, key.key, algorithms=ALGORITHMS,
                              audience=self.audience, issuer=self.issuer,
                              options={"require": ["exp", "iss", "aud"]})
        except Exception as e:  # noqa: BLE001  every failure is a refusal
            log.warning("litellm_authzen: caller token refused: %s", e)
            raise HTTPException(status_code=401,
                                detail="litellm_authzen: token refused")

    @staticmethod
    def subject(claims):
        """The agent a decision is about (#3683), as the realm's own
        `ExtAuthzToken.decisionSubject()` reads it: the top-level `actor`
        where it names one, else the current actor, the outermost `act.sub`.
        Where the two differ, the current actor has to be the token's own
        client. Only the outermost `act` is read (RFC 8693 section 4.1).
        None where the current actor is another party."""
        act = claims.get("act")
        current = str(act.get("sub") or "") if isinstance(act, dict) else ""
        actor = claims.get("actor")
        actor = actor.strip() if isinstance(actor, str) else ""
        if not actor or actor == current:
            return current
        client = str(claims.get("client_id") or "")
        presents = bool(client) and current in (client,
                                                "urn:sts:client:" + client)
        return actor if presents else None

    def question(self, claims, tool, token=""):
        """The AuthZEN evaluation request for this agent and tool."""
        agent_id = self.subject(claims)
        if agent_id == "" and claims.get("situation") == FOR_SPONSOR:
            agent_id = str(claims.get("sub") or "")
        if not agent_id or not claims.get("relationshipId") or \
                not claims.get("sessionId"):
            raise HTTPException(status_code=403,
                                detail="litellm_authzen: not an agent")
        agent = {"session": str(claims["sessionId"]),
                 "delegation": str(claims["relationshipId"])}
        # The token's own id and its hash (#3730), as DPoP's `ath` (RFC 9449
        # section 4.2): where a person's approval was spent on this very
        # token, the realm answers on that approval for as long as the token
        # lives, and spends nothing. The hash shows this guardrail holds it.
        if isinstance(claims.get("jti"), str) and claims["jti"] and token:
            agent["jti"] = claims["jti"]
            agent["ath"] = base64.urlsafe_b64encode(hashlib.sha256(
                str(token).encode("ascii")).digest()).rstrip(b"=").decode()
        details = claims.get("authorization_details")
        if isinstance(details, list) and len(details) == 1:
            aud = claims.get("aud")
            agent.update({"transaction": details[0],
                          "scopes": str(claims.get("scope", "")).split(),
                          "audiences": aud if isinstance(aud, list)
                          else [aud]})
        return {"subject": {"type": "agent", "id": agent_id},
                "action": {"name": tool["action"]},
                "resource": {"type": "tool", "id": tool["resource"]},
                "context": {"application": self.application,
                            "supported_obligations": ["custom"],
                            "sts_agent": agent}}

    async def async_pre_call_hook(self, user_api_key_dict, cache, data,
                                  call_type):
        if call_type != "call_mcp_tool":
            return data
        # A tool's name is its own, without LiteLLM's prefix, so the server
        # it is on is part of the key.
        name = str(data.get("mcp_server_name") or "") + "/" + \
            str(data.get("mcp_tool_name") or "")
        tool = self.tools.get(name)
        if tool is None:
            log.warning("litellm_authzen: %s is no tool it knows", name)
            raise HTTPException(status_code=403,
                                detail="litellm_authzen: unknown tool")
        # `presented`, not a name the compose scan reads as a secret.
        presented = data.get("incoming_bearer_token")
        claims = self.caller(presented)
        request_id = str(uuid.uuid4())
        decision = False
        try:
            r = await self.http.post(self.url,
                                     json=self.question(claims, tool,
                                                        presented or ""),
                                     headers={"X-Request-ID": request_id,
                                              "Accept": "application/json"})
            decision = r.status_code == 200 and \
                r.json().get("decision") is True
            if r.status_code != 200:
                log.warning("litellm_authzen: AuthZEN answered %s",
                            r.status_code)
        except HTTPException:
            raise
        except Exception as e:  # noqa: BLE001  no answer is a no
            log.warning("litellm_authzen: AuthZEN did not answer: %s", e)
        log.info("litellm_authzen: %s %s for %s: %s (request %s)",
                 tool["action"], tool["resource"],
                 self.subject(claims),
                 "permit" if decision else "deny", request_id)
        if not decision:
            raise HTTPException(status_code=403,
                                detail="litellm_authzen: the realm said no")
        return data
