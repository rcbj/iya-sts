---
unlisted: true
title: "Post-quantum passkeys: demonstration videos"
---

# Post-quantum passkeys: demonstration videos

Six short videos show how an identity provider moves its people from
classical passkeys (ES256, RS256 and the like) to post-quantum ML-DSA
passkeys, one maturity phase at a time:

| Phase | What it means |
|---|---|
| **Phase 1, PQ awareness** | The service accepts an ML-DSA passkey, verifies it, and says which kind each passkey is. |
| **Phase 2, PQ governance** | Administrators decide which algorithms are offered, and in what order, without changing any code. |
| **Phase 3, PQ migration** | People are moved to ML-DSA passkeys without being locked out, and the move is measured. |
| **Phase 4, PQ enforcement** | A classical passkey stops signing people in where policy requires a post-quantum one, and the person is told why. |

Every video was recorded against iya-sts 1.2.0 in product mode. The
YubiKey shots use a security key that can make ML-DSA passkeys. Every
other step is the same with any authenticator that can make one.
[Passkeys and WebAuthn](passkeys.md) is the reference for everything shown
here.

Each video says what had to be configured to record it, under
**Configuration behind the video**: the realm settings changed from their
defaults, and anything set up off camera. Every recording ran on its own
fresh 1.2.0 container in product mode, with the embedded store written to
disk (`persistence.mode=ldif`), the key-encryption key mounted as a file,
and the management API's client secret delivered by `ADMIN_API_CLIENT_SECRET`
([Docker Compose](docker-compose.md) describes the same arrangement). Those
are how the container was run, not realm settings, and they are not repeated
below.

## Tools used

The tools these videos were made with:

| Step | Tool |
|---|---|
| Service recorded | iya-sts 1.2.0 in a Docker container, in product mode |
| Browser control and screen capture | Google Chrome, driven by Node.js scripts over the Chrome DevTools Protocol (the `ws` package). The administrator's and analyst's pages are its own screencast (`Page.startScreencast`) |
| Passkeys | A real YubiKey that can make ML-DSA passkeys, its PIN typed and the key touched by a person. Chrome's virtual authenticator made the other people's passkeys, off camera |
| YubiKey shots | FFmpeg's screen grab (`x11grab`) of a visible Chrome window, because the browser's security key prompts are not part of the page |
| Narration | [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0 text-to-speech, voice `af_heart`, run locally through `kokoro-onnx`. The voice is synthetic. |
| Captions, title cards and frames | Python with Pillow, in the DejaVu fonts |
| Encoding | FFmpeg: H.264 video (`libx264`) and AAC audio, in an MP4 at 30 frames a second |
| Scripting | Claude Code, Anthropic's coding agent, wrote and ran the recording scripts |

No video editor was used.

[How the demonstration videos were made](pqc-passkey-demos-production.md) has the voice settings and the editing rules.

---

## 1. A post-quantum YubiKey registered, and the passkey labelled

* **Maturity phase:** Phase 1, PQ awareness.
* **Video:** [01-register-pqc-yubikey.mp4](videos/01-register-pqc-yubikey.mp4) (1 min 25 s)

  <video controls preload="metadata" width="100%" src="videos/01-register-pqc-yubikey.mp4"></video>

* **What you see:**
  * The administrator's **WebAuthn** page: the realm offers ML-DSA-87,
    ML-DSA-65 and ML-DSA-44 first, then the classical algorithms
    ([#2438](https://github.com/rcbj/iya-sts/issues/2438)'s default).
  * Alice opens the activation link her administrator sent her, chooses a
    passkey on a security key, enters the key's PIN in the browser's own
    prompt and touches the YubiKey. The key makes an **ML-DSA-87** passkey.
  * She signs in to the user portal with the passkey alone, no password.
  * On her **Passkeys** page (`/portal/keys`), the passkey's *Details* say
    *ML-DSA-87 (-50) post-quantum*, *post-quantum (ML-DSA)*, and that its
    attestation was verified. The preview key's attestation certificate
    authority is not published yet, so no trusted root vouches for it; with
    a released key and its root in `webauthn.attestationTrustAnchors` (or
    the FIDO Metadata Service) it is trusted as well.
  * The audit log records both ceremonies, each *completed with ML-DSA-87*.
* **Key takeaway:** The service accepts, verifies and plainly labels a
  post-quantum passkey, and the person does nothing they would not do for a
  classical one.
* **Configuration behind the video:**
  * **No realm setting was changed.** The default realm ran on its
    defaults, so `webauthn.algorithms` was 1.2.0's default order, ML-DSA-87,
    ML-DSA-65, ML-DSA-44, ES384, EdDSA, ES256, RS256
    ([#2438](https://github.com/rcbj/iya-sts/issues/2438)). The console's
    configuration page reported no runtime overrides.
  * **Off camera:** the bootstrap administrator's first sign-in (a new
    password and an authenticator app as the second factor), then Alice's
    entry made with no credential (`POST /admin-api/users/create`) and her
    activation link issued (`POST /admin-api/users/issue-activation`). In
    product mode a person's first passkey is enrolled through an activation
    link, because a password alone does not sign in to the portal.
  * **Not configured:** `webauthn.attestationTrustAnchors`. The preview
    YubiKey's attestation authority (*Yubico 2026-07 FIDO Preview CA*) is not
    published, so the attestation is verified and not trusted. With a
    released key, add its root there or turn on the FIDO Metadata Service
    and it is trusted as well.
* **Narration and production:** [how video 1 was made](pqc-passkey-demos-production.md#video-1),
  every line of its narration and the tools behind it.
* **Documentation:**
  * [Passkeys: Algorithms, classical and post-quantum](passkeys.md#algorithms-classical-and-post-quantum)
  * [Passkeys: Signing in with a passkey instead of a password](passkeys.md#signing-in-with-a-passkey-instead-of-a-password)
  * [Passkeys: Where ML-DSA passkeys are expected to work](passkeys.md#where-ml-dsa-passkeys-are-expected-to-work)
  * [Hardware tokens](hardware-tokens.md)
  * [The user portal](user-facing-pages.md#the-user-portal)

---

## 2. An administrator changes the algorithm order

* **Maturity phase:** Phase 2, PQ governance.
* **Video:** [02-algorithm-ordering.mp4](videos/02-algorithm-ordering.mp4) (1 min 30 s)

  <video controls preload="metadata" width="100%" src="videos/02-algorithm-ordering.mp4"></video>

* **What you see:**
  * An administrator opens **Protocols → WebAuthn** in the console. The
    Settings tab lists every algorithm with a checkbox (offered or not) and
    a number (its place in the order).
  * The realm starts classical first: `ES256` (COSE `-7`), then
    `ML-DSA-44` (`-48`), then `RS256` (`-257`).
  * The administrator ticks `ML-DSA-87` (`-50`) and `ML-DSA-65` (`-49`),
    orders them `ML-DSA-87`, `ML-DSA-65`, `ML-DSA-44`, then `ES256` as the
    classical fallback, unticks `RS256`, and saves. No restart.
  * The **Metadata** tab shows the `pubKeyCredParams` list a registration
    now sends, in order, and why each other algorithm is left out.
  * The console refuses to save an empty list: with nothing ticked, Save is
    disabled.
  * The same change through the management API, `POST /admin-api/config/set`.
* **Key takeaway:** Registration policy is configuration, per realm, and it
  takes effect at once. An organisation can steer authenticators toward
  the post-quantum algorithms it prefers.
* **Configuration behind the video:**
  * **Before recording, off camera:** `webauthn.algorithms` set to
    `ES256,ML-DSA-44,RS256`, a classical-first order standing in for a realm
    configured before ML-DSA was preferred. 1.2.0's default already offers
    ML-DSA-87 first, so a new realm starts where this video ends.
  * **On camera:** the one change the video makes, `webauthn.algorithms` to
    `ML-DSA-87,ML-DSA-65,ML-DSA-44,ES256`. Saving the console's WebAuthn
    form records every field of the form as a runtime override, each at
    its current value; only `webauthn.algorithms` differs from before.
  * **Afterwards:** every override cleared with **Reset all** on the
    console's configuration page.
* **Narration and production:** [how video 2 was made](pqc-passkey-demos-production.md#video-2),
  every line of its narration and the tools behind it.
* **Documentation:**
  * [Passkeys: Algorithms, classical and post-quantum](passkeys.md#algorithms-classical-and-post-quantum)
  * [Passkeys: Different rules for different applications or groups](passkeys.md#different-rules-for-different-applications-or-groups)
  * [Policies: Passkey policy](policies.md#passkey-policy)
  * [Configuration](configuration.md)
  * [Management API](management-api.md)

---

## 3. Reporting: the classical and ML-DSA passkey inventory, and its use

* **Maturity phase:** Phase 1, PQ awareness, and Phase 3, PQ migration.
* **Video:** [03-passkey-reporting.mp4](videos/03-passkey-reporting.mp4) (1 min 30 s)

  <video controls preload="metadata" width="100%" src="videos/03-passkey-reporting.mp4"></video>

* **What you see:**
  * **Monitoring → Passkeys** (`/admin/passkey-report`), on its *People*
    tab: the realm's 43 people counted as post-quantum only, classical only,
    both or none. 35 hold a passkey, 22 a post-quantum one; 13 hold only
    classical passkeys and 8 none. *list them* names the 13, with the
    algorithm each holds, and exports them as CSV or JSON.
  * The reports application (`/report`), signed in to by a report analyst:
    the `passkeyHistory` source's *Post-quantum adoption by day*, from 14
    people holding an ML-DSA passkey (41.2% of holders) on 2026-12-05 to 21
    (61.8%) on 2026-12-06. Then the `passkeyCeremonies` source, which counts
    the sign-ins themselves: by algorithm (20 with ES256, 8 with ML-DSA), and
    the classical sign-ins by application (all 14 of the wiki's, 6 of
    payroll's).
* **Key takeaway:** The inventory (who holds what) and the usage (what is
  actually used) together show where the migration stands and who has not
  moved yet.
* **Configuration behind the video** (recording on 2026-12-06):
  * **Realm:** `demo3`, with two applications, `payroll` and `wiki`, so the
    ceremonies have applications to be grouped by. `realms.maxCount` raised
    to `60` on the service, for the recording instance's other realms.
  * **People:** 40 demonstration people (`demo-finance-01` and so on) in
    groups `finance`, `engineering` and `sales`, enrolled through activation
    links with a software authenticator, and signed in through both
    applications. Day 1 (2026-12-05) left 20 classical only, 8 with both, 6
    post-quantum only and 6 with none; day 2 moved 7 of the classical-only
    people to ML-DSA, so the report's history has two real days. No row is
    back-dated.
  * **The analyst:** `report-analyst`, a person in `demo3` holding the
    `REPORT_ADMIN` role, with a passkey of her own (one of the 13 classical
    only). The reports application asks a person holding a report role.
  * **While seeding only:** `security.rateLimitPerAddress` raised to `10000`
    (every request came from one address), and reset afterwards.
* **Narration and production:** [how video 3 was made](pqc-passkey-demos-production.md#video-3),
  every line of its narration and the tools behind it.
* **Documentation:**
  * [Passkeys: Measuring the move to post-quantum passkeys](passkeys.md#measuring-the-move-to-post-quantum-passkeys)
  * [Passkeys: The ceremony audit rows](passkeys.md#watching-the-move-to-post-quantum-passkeys-the-ceremony-audit-rows)
  * [Admin console: Passkeys](admin-console.md#passkeys--adminpasskey-report)
  * [Reporting: `passkeyHistory`](reporting.md#passkeyhistory)
  * [Reporting: `passkeyCeremonies`](reporting.md#passkeyceremonies)

---

## 4. Two passkeys on one YubiKey: ML-DSA beside an existing ES256

* **Maturity phase:** Phase 3, PQ migration.
* **Video:** [04-dual-registration.mp4](videos/04-dual-registration.mp4) (1 min 19 s)

  <video controls preload="metadata" width="100%" src="videos/04-dual-registration.mp4"></video>

* **What you see:**
  * The administrator turns on **Post-quantum passkey alongside a classical
    one** (`webauthn.pqcAlongsideClassical`) on the WebAuthn page. Without
    it, a second passkey for the same account on the same key replaces the
    first.
  * Alice signs in with the passkey her YubiKey already holds. Her
    **Passkeys** page shows it: *ES256*, *classical*.
  * She adds a post-quantum passkey on the same YubiKey. The service gives it
    a second, random user handle and names the account `alice+ml-dsa`, so
    the key stores it as a separate account and leaves the classical one in
    place.
  * The portal lists both passkeys, one *classical* and one *post-quantum
    (ML-DSA)*.
  * At her next sign-in the browser offers both accounts on the key; she
    picks the post-quantum one. Either one signs her in.
  * The audit log records which lane, and which algorithm, each sign-in
    used.
* **Key takeaway:** The two kinds coexist on one authenticator. Nobody loses
  the classical passkey they still need where ML-DSA is not supported yet.
* **Configuration behind the video:**
  * **Realm:** the default realm of a new product-mode instance.
  * **On camera:** `webauthn.pqcAlongsideClassical` turned on. Saving the
    console's WebAuthn form records every field of the form as a runtime
    override, each at its current value; only this one differs from its
    default.
  * **Off camera, before recording:** Alice's classical passkey registered
    through her activation link while `webauthn.algorithms` was `ES256`
    alone (the YubiKey would otherwise answer with ML-DSA-87, the first
    algorithm offered), then the setting reset to 1.2.0's default order.
* **Narration and production:** [how video 4 was made](pqc-passkey-demos-production.md#video-4),
  every line of its narration and the tools behind it.
* **Documentation:**
  * [Passkeys: A classical and a post-quantum passkey side by side](passkeys.md#a-classical-and-a-post-quantum-passkey-side-by-side)
  * [Passkeys: How the post-quantum passkey is named](passkeys.md#how-the-post-quantum-passkey-is-named)
  * [Passkeys: How sign-in picks between them](passkeys.md#how-sign-in-picks-between-them)

---

## 5. After sign-in, the person is asked for an ML-DSA passkey

* **Maturity phase:** Phase 3, PQ migration, and Phase 4, PQ enforcement.
* **Video:** [05-post-login-upgrade.mp4](videos/05-post-login-upgrade.mp4) (1 min 23 s)

  <video controls preload="metadata" width="100%" src="videos/05-post-login-upgrade.mp4"></video>

* **What you see:**
  * The administrator's **Post-login activity policy**: a named profile for
    the group `finance` runs the activity `pqc-passkey-migration` with
    `method` `upgrade`. A person may put it off for three days at a time,
    and has fourteen days in all.
  * Alice, in `finance`, signs in with her classical passkey as usual.
  * Before she reaches the application, the service holds her sign-in on the
    page **Register a post-quantum passkey**, which explains why it asks and
    offers to skip for three days.
  * She chooses to upgrade. She uses her current passkey once to show it is
    hers, then the post-quantum passkey is created on the same YubiKey and
    replaces the classical one there.
  * The held sign-in carries on and she is in. Her **Passkeys** page shows
    one passkey, *ML-DSA*, *post-quantum*.
  * The console's **passkey report** shows the progress: one person fewer on
    a classical passkey only, one more on post-quantum only.
* **Key takeaway:** A migration campaign runs during ordinary sign-ins, at
  the person's own pace, well before anything is enforced.
* **Configuration behind the video:**
  * **Realm:** the default realm of a new product-mode instance; no realm
    setting changed.
  * **Off camera:** the group `finance` created with Alice in it, and a
    named post-login activity profile `finance` (precedence `10`) set on the
    group: `pqc-passkey-migration`, `method` `upgrade`, `snoozeDays` `3`,
    `graceDays` `14`.
  * **Off camera:** Alice's classical passkey registered while
    `webauthn.algorithms` was `ES256` alone, as in video 4, then the setting
    reset to the default.
* **Narration and production:** [how video 5 was made](pqc-passkey-demos-production.md#video-5),
  every line of its narration and the tools behind it.
* **Documentation:**
  * [Passkeys: Post-login activities, moving people to post-quantum passkeys](passkeys.md#post-login-activities-moving-people-to-post-quantum-passkeys)
  * [Passkeys: Upgrading a classical passkey](passkeys.md#upgrading-a-classical-passkey)
  * [Post-login activities](post-login-activities.md)

---

## 6. Enforcement: a classical passkey refused where ML-DSA is required

* **Maturity phase:** Phase 4, PQ enforcement.
* **Video:** [06-enforcement.mp4](videos/06-enforcement.mp4) (1 min 42 s)

  <video controls preload="metadata" width="100%" src="videos/06-enforcement.mp4"></video>

* **What you see:**
  * The protected application is **Payroll**, a demonstration application
    in [the development companion](docker-compose.md#the-companion-development-only) that
    signs people in with OpenID Connect.
  * Payroll's named passkey policy requires a post-quantum passkey at
    sign-in (`postQuantumRequired` `sign-in`), and narrows the list of
    passkeys the browser is offered (`postQuantumAllowCredentials`
    `narrow`).
  * **The silent-failure trap:** Alice signs in to payroll with her password
    and touches her classical YubiKey. The browser was told only about her
    ML-DSA passkey, so all it can say is that this key is not registered.
    Nothing says why.
  * The administrator switches payroll to `list-and-refuse`.
  * **The golden path:** the same sign-in, the same classical key. This time
    the ceremony runs, and the service refuses the ES384 passkey and says
    so: *This application requires a post-quantum passkey*, with where to
    add one.
  * With her post-quantum YubiKey the same sign-in goes through. She allows
    payroll the access it asks for, the first time, and sees her payslip;
    payroll shows she signed in with `pwd, hwk`.
  * The audit log records the refusal under `STS-AUTHN-0356`, with its
    reason.
* **Key takeaway:** Strict enforcement does not have to confuse people or
  produce helpdesk tickets. The refusal says what to do next.
* **Configuration behind the video:**
  * **Realm:** the default realm of a new product-mode instance; no realm
    setting changed. In product mode a second factor is required, so Alice
    signs in with her password and the passkey is the second step.
  * **Application:** `payroll`, a public client (`none` at the token
    endpoint, PKCE S256) with the redirect URI
    `http://localhost:9700/payroll/callback`, the scopes `openid` and
    `profile` declared, and `appPasskeyPolicy` set to `payroll-pq`. The
    companion ran with `COMPANION_STS_URL` and `COMPANION_STS_CA_FILE`
    naming this instance.
  * **Passkey policy:** a named profile `payroll-pq` (precedence `10`),
    `postQuantumRequired` `sign-in`. `postQuantumAllowCredentials` was
    `narrow` for the first take and `list-and-refuse` for the second. The
    video shows the saved value rather than the save: saving a policy needs
    a fresh sign-in (the `admin:security` scope), so the change was made with
    `POST /admin-api/policies/save-passkey-policy`.
  * **Alice:** an ES384 passkey on a classical-only YubiKey (1.2.0's default
    order offers ES384 before EdDSA and ES256, so the key answered with it)
    and an ML-DSA-87 passkey on the post-quantum YubiKey. The second passkey
    is what makes the trap appear: a person with no post-quantum passkey at
    all is told so before any prompt, under either setting.
* **Narration and production:** [how video 6 was made](pqc-passkey-demos-production.md#video-6),
  every line of its narration and the tools behind it.
* **Documentation:**
  * [Passkeys: Requiring a post-quantum passkey](passkeys.md#requiring-a-post-quantum-passkey)
  * [Passkeys: Narrow, or list and refuse](passkeys.md#narrow-or-list-and-refuse)
  * [Passkeys: Requiring a post-quantum attestation](passkeys.md#requiring-a-post-quantum-attestation)
  * [Passkeys: Different rules for different applications or groups](passkeys.md#different-rules-for-different-applications-or-groups)

---

## Related

* [Passkeys and WebAuthn](passkeys.md), the reference.
* [Post-quantum migration plan](post-quantum-migration.md#webauthn-and-passkeys),
  where passkeys stand among the service's other post-quantum surfaces.
* [Post-login activities](post-login-activities.md).

## How these videos were made

The videos were recorded in Google Chrome, driven over the Chrome DevTools
Protocol by Node.js scripts. The administrator's and analyst's pages are the
browser's own screencast. Alice's YubiKey shots are a screen recording of a
visible window, because the browser's security key and PIN prompts are not
part of the page; her PIN was typed and her key touched by a person. Pillow
composed the frames and FFmpeg encoded them.

The narrator is [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) v1.0, run
locally, in its `af_heart` voice (American English) at speed 1.0, with half a
second between sentences and before the first word. "YubiKey" is spoken from
"Yubee key" so that it comes out as "you-bee-key".

[How the demonstration videos were made](pqc-passkey-demos-production.md)
has the rest: the editing rules, and for each video a link to its
configuration and every line of its narration, with the caption shown under
it.
