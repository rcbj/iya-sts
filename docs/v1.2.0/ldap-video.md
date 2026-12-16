---
title: "The embedded LDAP directory over LDAPS, with the protocol debugger, in one video"
---

# The embedded LDAP directory over LDAPS

A narrated video. iya-sts's [embedded LDAP directory](ldap.md) answers over **LDAPS on port 636**, and the client is the [protocol debugger](https://github.com/rcbj/id-proto-debugger)'s LDAP page, run locally: a browser cannot open a TCP socket, so [idptools.com](https://idptools.com) cannot be an LDAP client, and the debugger's own api server speaks LDAP for the page. iya-sts runs in **product mode**.

What the video shows:

* a **directory administrator** binding with a simple bind and an LDAP app password, then, on that one connection, adding a person and an application, reading each back, changing one attribute of each, and **unbinding**;
* an **ordinary person** binding with her username and an LDAP app password;
* the same person binding with **SASL EXTERNAL** and a **TLS client certificate**, with no DN and no password;
* the console's view of the live connection, and the **audit log**: every bind, add, search and modify, the unbind that ended each connection, and how each person proved who they were.

* TOC
{:toc}

## The video

* **Video:** [ldap-ldaps-session-demo.mp4](videos/ldap-ldaps-session-demo.mp4) (4 min 33 s)

  <video controls preload="metadata" width="100%" src="videos/ldap-ldaps-session-demo.mp4"></video>

## Tools used

The tools this video was made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Client recorded | The [protocol debugger](https://github.com/rcbj/id-proto-debugger), run locally |
| Browser control and screen capture | Headless Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package), and captured with its own screencast (`Page.startScreencast`) |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No screen recorder application or video editor was used.

The licences of the recording tools are on [how the flow videos were made](oidc-saml-flow-demos-production.md#licences).

## The setup

**The listener.** In product mode the plain listener on 389 is off and LDAPS on 636 is up. For SASL EXTERNAL, 636 must also ask for a client certificate, which it does not by default:

```bash
docker run -p 8081:8081 -p 636:636 \
  -e STS_LDAPS_DISABLE_OPTIONAL_CLIENT_CERT=false ... iyasec/iya-sts
```

The certificate stays optional: a client that sends none binds with a password as before. `ldap.ldapsDisableOptionalClientCertificate` is in [Configuring LDAP](configure-ldap.md) and the [settings table](ldap.md).

**The trust anchor.** The debugger verifies the directory's certificate against the iya-sts Root, served at `/pki/ca/service/root.cer` (DER; `openssl x509 -inform der -in root.cer` gives the PEM the debugger takes).

**The administrator, Dana.** A person with the **Admin Write** role (the console's **Admin roles** page, *Grant a role*), which is what a write over the socket needs in product mode. She does not hold Security Administrator: an account that holds it is changed only by an administrator who holds it too. Her **app password** is made on her user page (her user page's **Credentials** tab, *Make an app password*, the `ldap` door). In product mode a person who holds or must hold a second factor is refused their own password at LDAP, because a bind cannot ask for the second factor; an app password scoped to `ldap` is accepted there instead ([app passwords](authentication.md#the-password-only-doors-and-app-passwords)).

**The ordinary person, Alice.** She signs in to the portal with a password and an authenticator app. On the portal she made herself an **app password** for the `ldap` door, and a **TLS client certificate** (*Generate my TLS client certificate*), which this realm's CA issued and which names her as `urn:sts:person:alice`. SASL EXTERNAL binds the connection as the person the certificate belongs to.

**The two entries.** The person `uid=carol,ou=users,dc=example,dc=com` (`inetOrgPerson`) and the application `cn=payroll,ou=applications,dc=example,dc=com` (`applicationProcess` with an `appIdentifier`). An add under `ou=applications` registers the application, and the directory stamps `appRegisteredBy: ldap:<the bound DN>` on it.

## What the audit log records

| Action | When |
|---|---|
| `directory.bind` | every bind, with its mechanism (simple, app password, SASL EXTERNAL) |
| `user.create`, `entry.create` | the add of a person, and of any other entry |
| `user.query`, `directory.search` | every search |
| `user.update`, `entry.update` | every modify, with the attribute names changed and never their values |
| `directory.unbind` | an UnbindRequest ended the connection, with how it was bound and for how long |
| `directory.disconnect` | the connection ended without one: the client closed it, a sign-out closed it, a message was too large, or an error |

The **Authentication** category has a row for each bind as a sign-in, naming the method. Both are on the console's audit log (Audit log, *What happened*), filtered by category and actor as in the video, and through `GET /admin-api/audit`.

## The shots

| # | Where | On screen | Narration |
|---|---|---|---|
| 1 | Title card | The embedded LDAP directory, over LDAPS | iya STS has its own LDAP version 3 directory: people, groups and applications. This video drives it over LDAPS with the protocol debugger, as an administrator, as an ordinary person with a password, and as the same person with a client certificate. iya STS is in product mode. |
| 2 | Administrator — iya-sts admin console | The directory service: plain LDAP on 389 is off; LDAPS on 636 is up | On the admin console, the directory service. In product mode the plain listener on port 389 is off, so the directory answers only over LDAPS, TLS from the first byte, on port 636. This instance also asks each client for an optional certificate, which is what makes a SASL EXTERNAL bind possible. |
| 3 | Protocol debugger — LDAP client (local build) | Session mode · ldaps://localhost:636 · the iya-sts Root as the trust anchor · a simple bind | The debugger's LDAP page, in session mode: it opens one connection and keeps it open. The URL is LDAPS on port 636, and the debugger verifies the directory's certificate against the iya STS Root. Dana is a directory administrator. She uses a simple bind: her DN and an app password. In product mode an administrator's own password is refused at LDAP, because LDAP cannot ask for a second factor; an app password scoped to LDAP is accepted there instead. |
| 4 | Protocol debugger — LDAP client (local build) | Connect + Bind → result 0: the connection is bound as uid=dana | Connect and bind. The bind is an LDAP operation of its own, and the answer is result code zero, success. From now on, every operation on this connection is Dana's. |
| 5 | Protocol debugger — LDAP client (local build) | Add: uid=carol,ou=users,dc=example,dc=com (inetOrgPerson) | Dana adds a person, Carol, under o u equals users. The debugger sends an LDAP add with the inet org person object class, on the connection that is already bound. |
| 6 | Protocol debugger — LDAP client (local build) | Add: cn=payroll,ou=applications (applicationProcess, appIdentifier) | Then an application, payroll, under o u equals applications. In iya STS an add there registers the application, and records who registered it. |
| 7 | Protocol debugger — LDAP client (local build) | Search (base) each entry: payroll carries appRegisteredBy ldap:uid=dana,… | She reads each one back with a base search. Carol is there. So is payroll, and its app registered by attribute names Dana's DN: the directory recorded who added it. |
| 8 | Protocol debugger — LDAP client (local build) | Modify: carol's title, payroll's description (replace), then read again | Now one change in each. A modify replaces Carol's title, and another replaces the application's description. Reading payroll again shows the new value. |
| 9 | Administrator — iya-sts admin console | Sign-out → dana: one directory connection, bound on LDAPS 636 — a live session | Back on the console, the sign-out page for Dana. Her directory connection is listed as a live session: in LDAP, the bound connection is the session, and signing her out everywhere would close it. |
| 10 | Protocol debugger — LDAP client (local build) | Unbind / Disconnect: UnbindRequest sent, and the directory closed the connection | Dana unbinds. The debugger sends an unbind request, and, as RFC 4511 requires, the directory closes the connection. Eight operations ran on it. |
| 11 | Protocol debugger — LDAP client (local build) | alice, an ordinary person: her username and an app password for LDAP → result 0 | Alice is an ordinary person. She signs in to the portal with a password and an authenticator app, so her own password is refused at LDAP too. She made herself an app password for LDAP on the portal, and binds with her username and that password. Result zero. She reads her own entry, and unbinds. |
| 12 | Protocol debugger — LDAP client (local build) | SASL EXTERNAL with alice's TLS client certificate: no DN, no password → result 0 | Now with no password at all. Alice issued herself a TLS client certificate on the portal; it names her as u r n s t s person alice. The debugger presents it in the TLS handshake and sends a SASL EXTERNAL bind with an empty name. The directory binds the connection as the person the certificate belongs to. Her search of her own entry succeeds. |
| 13 | Protocol debugger — LDAP client (local build) | Unbind / Disconnect | And she unbinds. |
| 14 | Protocol debugger — LDAP client (local build) | The debugger's history: every operation, on which connection, and its result | The debugger keeps a history of every operation it sent, with its result. |
| 15 | Administrator — iya-sts admin console | Audit log · Directory · actor dana: bind, add, search, modify … and the Unbind | And iya STS keeps its own. The audit log, filtered to the directory and to Dana: her bind, the two adds, the searches, the two modifies, and last, a row for the unbind, which says how she had bound and for how long. |
| 16 | Administrator — iya-sts admin console | Audit log · Directory · actor alice: a simple bind and a SASL EXTERNAL bind, each ended by an Unbind | Alice's rows: a simple bind, then a SASL EXTERNAL bind, each with its search and its unbind. |
| 17 | Administrator — iya-sts admin console | Audit log · Authentication: how alice proved who she was, each time | And the authentication log says how she proved who she was: an app password the first time, and a TLS client certificate the second. |
| 18 | Closing card | Every bind, every change and every unbind is an audit row. | That is the directory over LDAPS: one connection, one bind, the operations on it, and an unbind, each one in the audit log. |

## Related

* [LDAP](ldap.md) and [Configuring LDAP](configure-ldap.md)
* [The LDAP schema](ldap-schema.md)
* [App passwords](authentication.md#the-password-only-doors-and-app-passwords)
* [TLS and mutual TLS](tls.md): the certificate 636 presents, and client certificates
* [Signing out](signing-out.md): a directory connection is a live session
* [Audit export](audit-export.md)
