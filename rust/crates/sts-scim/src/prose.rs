// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! What `scim/scim_auth.ts` says about each scheme, and the access control
//! policy: the ServiceProviderConfig, the console and `GET /scim` show it.

pub(crate) const BEARER: &str =
    "An access token issued by this service's own authorization server, \
     presented as \"Authorization: Bearer <token>\". Any grant will do — \
     authorization code, client credentials, password, refresh, device, \
     token exchange — but the SCIM scopes are issued only to a client whose \
     oauthAllowedScope declares them, in every mode. The token must carry \
     the read scope to read and the write scope to write, its client must \
     still declare that scope, it must be one THIS service signed, must not \
     have been revoked, and must not have been narrowed by RFC 8707 to a \
     different resource.";

pub(crate) const DPOP: &str =
    "The proof-of-possession token RFC 7644 section 2 names, in the shape \
     this service already issues: an access token bound to a key (cnf.jkt), \
     presented as \"Authorization: DPoP <token>\" with a fresh DPoP proof \
     over the method and URL. An RFC 8705 certificate-bound token is the \
     other proof-of-possession form and is honoured on the same path. \
     Handled by the same check as the Bearer row — they are one credential \
     with two ways of being held — and listed separately because a client \
     reading this document is entitled to know the bound form is \
     understood.";

pub(crate) const BASIC: &str =
    "In product mode the password is verified against the person's hashed \
     userPassword, and a person who holds or must hold a second factor is \
     refused their own password and uses an app password. In development \
     mode any username and any password pass, exactly as every LDAP bind \
     there succeeds — with the single exception of the password \
     \"invalid\", which is refused so that a 401 stays reachable — so what \
     this authenticates there is a NAME, and that name is what the audit \
     log records. RFC 7644 section 2 DISCOURAGES this scheme, in those \
     words, because it rests on a relatively static symmetric secret; it is \
     implemented anyway because it is what a provisioning client most often \
     meets and its 401 handling is worth being able to run.";

pub(crate) const DIGEST: &str =
    "In product mode this scheme is NOT offered, and is refused: a password \
     is stored as a salted scrypt hash, which cannot answer an RFC 7616 \
     exchange. In development mode it is the one scheme where the password \
     really is checked, and it cannot not be: the response is a hash over \
     the password, so a server that accepted anything would not be \
     performing the exchange at all. So it does what Kerberos does for the \
     same reason — ANY username authenticates and every one of them shares \
     one password (scim.digestPassword). SHA-256 and SHA-512-256 are \
     offered, in that order, with the -sess variants, and MD5 last only \
     where scim.digestMd5 turns it on; qop is auth. A wrong password is a \
     401, a stale nonce is a 401 with stale=true, and a replayed nonce \
     count is a 401 — three negatives that are otherwise hard to provoke.";

pub(crate) const HOBA: &str =
    "The signature-based scheme RFC 7644 section 2 names, and the only one \
     of the six with no password anywhere in it. A client registers a \
     public key at /.well-known/hoba/register — in development mode anybody \
     may, for any name; in product mode only the signed-in owner of an \
     existing account may, and a registration never creates an account — \
     and then signs the server's challenge together with the origin, the \
     realm and its own key id and nonce. THE SIGNATURE IS REALLY VERIFIED, \
     in both modes: a signature check that passes anything is not the \
     scheme. RSA with SHA-256 (algorithm 0) only.";

pub(crate) const COOKIE: &str =
    "The browser sign-on session this service already has — the one \
     /authn/login establishes and WS-Federation shares — offered here \
     because section 2 names it: \"clients may assert HTTP cookies over TLS \
     that contain an authentication state understood by the SCIM service \
     provider\". It is what makes a SCIM call from a page on this service \
     work with no second credential. There is no challenge for it: a server \
     cannot ask for a cookie in WWW-Authenticate, so it is used when it is \
     there and never demanded.";

pub(crate) const CLIENTCERT: &str =
    "Mutual TLS, the first scheme RFC 7644 section 2 names. Available only \
     where this request arrived over TLS with a certificate that VERIFIED \
     against an anchor in the client truststore (/admin/tls/trust) — so on \
     the main port only when it is bound as HTTPS (global.https, which \
     oauth2.rfc9700 turns on). A certificate from an outside certificate \
     authority (an anchor somebody added) is the person or application \
     whose entry stores it, byte for byte, in userCertificate, and nothing \
     else: stored on no entry or on several, it is not this credential. A \
     person's certificate this realm issued is filed under its subject in \
     RFC 4514 form. It is not recorded again here: tls_server.js records a \
     certificate once per CONNECTION on purpose, and counting it per \
     request would undo that from the other end. A certificate this realm \
     issued to an APPLICATION is that application, and may do only what its \
     oauthAllowedScope declares: the read scope to read and the write scope \
     to write, asked on every request, so one that declares neither is \
     refused. A person's certificate, issued here or stored on their entry, \
     may do both.";

pub(crate) const REFUSED_BY_MODE: &str =
    "HTTP Digest needs the server to hold each password or its RFC 7616 \
     hash, and product mode holds only a scrypt hash; the shared \
     scim.digestPassword is not a credential a deployment can offer.";

pub(crate) const POLICY_OAUTH: &str =
    "An OAuth credential — a Bearer or DPoP access token — may do what its \
     scopes say: \"{{read}}\" to read and \"{{write}}\" to write. Neither \
     implies the other, so that a client's handling of a read-only \
     credential is something this service can actually produce.";

pub(crate) const POLICY_OTHERS: &str =
    "EVERY OTHER SCHEME MAY DO BOTH. Basic, Digest, HOBA, a session cookie \
     and a person's client certificate carry no scopes, so the policy for \
     them is the whole surface. That is worth reading twice: a caller who \
     cannot get a scope can use Basic instead, which is why each scheme has \
     a switch of its own — a deployment exercising scope handling turns the \
     other five off.";

pub(crate) const POLICY_CERTIFICATE: &str =
    "AN APPLICATION'S CERTIFICATE IS HELD TO ITS DECLARED SCOPES (#1048). A \
     TLS client certificate this realm issued to an application carries no \
     scopes, so it may do what that application's oauthAllowedScope \
     declares of the two above, asked on every request: one that declares \
     neither is refused, one that declares only the read scope may only \
     read, and removing a declaration cuts the certificate off at once.";

pub(crate) const POLICY_RFC: &str =
    "RFC 7644 section 2 requires a provider to be ABLE to map an \
     authenticated client to an access control policy. This is that policy. \
     It is two lines because in development mode this service authenticates \
     nobody in the sense that matters — it is a turnstile, not a lock — and \
     in product mode, where every credential is verified, what a verified \
     caller may do is still these two lines.";

pub(crate) const POLICY_TIED: &str =
    "A SCOPE IS TIED TO A CLIENT (#110). The SCIM scopes are issued only to \
     a client whose oauthAllowedScope declares them, in both modes, and a \
     token is honoured only while its client still declares the scope it \
     uses — so removing the declaration cuts off tokens already issued.";
