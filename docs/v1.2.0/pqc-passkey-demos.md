---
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

---

## 1. A post-quantum YubiKey registered, and the passkey labelled

* **Maturity phase:** Phase 1, PQ awareness.
* **Video:** [01-register-pqc-yubikey.mp4](videos/01-register-pqc-yubikey.mp4) (1 min 36 s)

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
* **Documentation:**
  * [Passkeys: Algorithms, classical and post-quantum](passkeys.md#algorithms-classical-and-post-quantum)
  * [Passkeys: Signing in with a passkey instead of a password](passkeys.md#signing-in-with-a-passkey-instead-of-a-password)
  * [Passkeys: Where ML-DSA passkeys are expected to work](passkeys.md#where-ml-dsa-passkeys-are-expected-to-work)
  * [Hardware tokens](hardware-tokens.md)
  * [The user portal](user-facing-pages.md#the-user-portal)

---

## 2. An administrator changes the algorithm order

* **Maturity phase:** Phase 2, PQ governance.
* **Video:** [02-algorithm-ordering.mp4](videos/02-algorithm-ordering.mp4) (1 min 33 s)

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
* **Documentation:**
  * [Passkeys: Algorithms, classical and post-quantum](passkeys.md#algorithms-classical-and-post-quantum)
  * [Passkeys: Different rules for different applications or groups](passkeys.md#different-rules-for-different-applications-or-groups)
  * [Policies: Passkey policy](policies.md#passkey-policy)
  * [Configuration](configuration.md)
  * [Management API](management-api.md)

---

## 3. Reporting: the classical and ML-DSA passkey inventory, and its use

* **Maturity phase:** Phase 1, PQ awareness, and Phase 3, PQ migration.
* **Video:** [03-passkey-reporting.mp4](videos/03-passkey-reporting.mp4)
* **What you see:**
  * **Monitoring → Passkeys** (`/admin/passkey-report`): the realm's people
    counted as post-quantum only, classical only, both or none. Every
    passkey by algorithm and lane, and which authenticator models hold
    which algorithms. The *classical only* people listed and exported as
    CSV.
  * The reports application (`/report`): the `passkeyHistory` source's
    *Post-quantum adoption by day*, and the `passkeyCeremonies` source,
    which shows which kinds of passkey are actually used to sign in, by
    application and by browser.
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
    applications with varied browsers. Day 1 (2026-12-05) left 20 classical
    only, 8 with both, 6 post-quantum only and 7 with none; day 2 moves about
    a third of the classical-only people to ML-DSA, so the report's history
    has two real days. No row is back-dated.
  * **While seeding only:** `security.rateLimitPerAddress` raised to `10000`
    (every request came from one address), and reset afterwards.
* **Documentation:**
  * [Passkeys: Measuring the move to post-quantum passkeys](passkeys.md#measuring-the-move-to-post-quantum-passkeys)
  * [Passkeys: The ceremony audit rows](passkeys.md#watching-the-move-to-post-quantum-passkeys-the-ceremony-audit-rows)
  * [Admin console: Passkeys](admin-console.md#passkeys--adminpasskey-report)
  * [Reporting: `passkeyHistory`](reporting.md#passkeyhistory)
  * [Reporting: `passkeyCeremonies`](reporting.md#passkeyceremonies)

---

## 4. Two passkeys on one YubiKey: ML-DSA beside an existing ES256

* **Maturity phase:** Phase 3, PQ migration.
* **Video:** [04-dual-registration.mp4](videos/04-dual-registration.mp4)
* **What you see:**
  * A person whose YubiKey already holds a classical ES256 passkey for this
    service.
  * The administrator turns on **Post-quantum passkey alongside a classical
    one** (`webauthn.pqcAlongsideClassical`).
  * On `/portal/keys` the person adds *a post-quantum passkey*. It is created
    under a second user handle, so the YubiKey stores it as a separate
    account, `alice+ml-dsa`, and leaves the classical passkey in place.
  * The portal lists both passkeys, one *classical* and one *post-quantum
    (ML-DSA)*, and either one signs the person in.
* **Key takeaway:** The two kinds coexist on one authenticator. Nobody loses
  the classical passkey they still need where ML-DSA is not supported yet.
* **Configuration behind the video** (planned; confirmed when recorded):
  * **Realm:** `demo4`, with `webauthn.pqcAlongsideClassical` on, so a
    post-quantum passkey is registered in a lane of its own beside the
    classical one, under a second user handle.
  * **Off camera:** `webauthn.algorithms` set to `ES256` alone while Alice
    registers her classical passkey on the YubiKey (the key would otherwise
    answer with ML-DSA), then reset to the default for the recording.
* **Documentation:**
  * [Passkeys: A classical and a post-quantum passkey side by side](passkeys.md#a-classical-and-a-post-quantum-passkey-side-by-side)
  * [Passkeys: How the post-quantum passkey is named](passkeys.md#how-the-post-quantum-passkey-is-named)
  * [Passkeys: How sign-in picks between them](passkeys.md#how-sign-in-picks-between-them)

---

## 5. After sign-in, the person is asked for an ML-DSA passkey

* **Maturity phase:** Phase 3, PQ migration, and Phase 4, PQ enforcement.
* **Video:** [05-post-login-upgrade.mp4](videos/05-post-login-upgrade.mp4)
* **What you see:**
  * The administrator starts the post-login activity
    `pqc-passkey-migration` for a group, with a deadline after which
    skipping is no longer allowed.
  * A person signs in with their classical passkey. Before they reach the
    application, the page **Register a post-quantum passkey** explains why
    they are asked, and offers *Skip* for now.
  * The person registers an ML-DSA passkey on their YubiKey and goes on to
    the application.
  * The console shows the activity's progress.
* **Key takeaway:** A migration campaign runs during ordinary sign-ins, at
  the person's own pace, well before anything is enforced.
* **Configuration behind the video** (planned; confirmed when recorded):
  * **Realm:** `demo5`, Alice in group `finance`, holding an ES256 passkey
    on the YubiKey, registered as in video 4.
  * **Post-login activity:** a policy profile running
    `pqc-passkey-migration` with `method` `upgrade`, `snoozeDays` `3` and a
    deadline two weeks out, started for the group `finance`.
* **Documentation:**
  * [Passkeys: Post-login activities, moving people to post-quantum passkeys](passkeys.md#post-login-activities-moving-people-to-post-quantum-passkeys)
  * [Passkeys: Upgrading a classical passkey](passkeys.md#upgrading-a-classical-passkey)
  * [Post-login activities](post-login-activities.md)

---

## 6. Enforcement: a classical passkey refused where ML-DSA is required

* **Maturity phase:** Phase 4, PQ enforcement.
* **Video:** [06-enforcement.mp4](videos/06-enforcement.mp4)
* **What you see:**
  * A named passkey policy for one application, with the post-quantum
    row set to `sign-in`.
  * **The silent-failure trap** (`postQuantumAllowCredentials: narrow`): the
    browser is asked only for the person's ML-DSA passkeys. A YubiKey that
    holds only the classical one gets the browser's own generic message,
    which does not say why.
  * **The golden path** (`list-and-refuse`): every passkey is listed, the
    classical one is refused after the prompt, and the sign-in screen says
    *This application requires a post-quantum passkey*, with a link to add
    one.
  * The same person signs in to an application without the requirement, as
    before.
* **Key takeaway:** Strict enforcement does not have to confuse people or
  produce helpdesk tickets. The refusal says what to do next.
* **Configuration behind the video** (planned; confirmed when recorded):
  * **Realm:** `demo6`, with two applications, `payroll` (protected) and
    `wiki`.
  * **Passkey policy:** a named profile selecting `payroll` with
    `postQuantumRequired` `sign-in`; `postQuantumAllowCredentials` is
    `narrow` for the first half of the video and `list-and-refuse` for the
    second.
  * **Alice:** an ES256 passkey on a classical-only YubiKey and an ML-DSA
    passkey on the post-quantum YubiKey. The second passkey is what makes
    the trap appear: a person with no post-quantum passkey at all is told so
    before any prompt, under either setting.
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
