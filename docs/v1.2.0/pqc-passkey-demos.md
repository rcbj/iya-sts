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

---

## 1. A post-quantum YubiKey registered, and the passkey labelled

* **Maturity phase:** Phase 1, PQ awareness.
* **Video:** [01-register-pqc-yubikey.mp4](videos/01-register-pqc-yubikey.mp4)
* **What you see:**
  * A person opens the user portal's **Passkeys** page (`/portal/keys`) and
    registers a YubiKey through the ordinary passkey prompt. The service
    offers ML-DSA first, and the key makes an ML-DSA passkey.
  * The new passkey's entry shows its algorithm (for example `ML-DSA-65`),
    marked *post-quantum*, with its authenticator model and attestation.
  * The person signs out and signs in with the new passkey.
* **Key takeaway:** The service accepts, verifies and plainly labels a
  post-quantum passkey, and the person does nothing they would not do for a
  classical one.
* **Documentation:**
  * [Passkeys: Algorithms, classical and post-quantum](passkeys.md#algorithms-classical-and-post-quantum)
  * [Passkeys: Signing in with a passkey instead of a password](passkeys.md#signing-in-with-a-passkey-instead-of-a-password)
  * [Passkeys: Where ML-DSA passkeys are expected to work](passkeys.md#where-ml-dsa-passkeys-are-expected-to-work)
  * [Hardware tokens](hardware-tokens.md)
  * [The user portal](user-facing-pages.md#the-user-portal)

---

## 2. An administrator changes the algorithm order

* **Maturity phase:** Phase 2, PQ governance.
* **Video:** [02-algorithm-ordering.mp4](videos/02-algorithm-ordering.mp4)
* **What you see:**
  * An administrator opens **Protocols → WebAuthn** in the console. The
    Settings tab lists every algorithm with a checkbox (offered or not) and
    a number (its place in the order).
  * The administrator puts `ML-DSA-87` (COSE `-50`) ahead of `ML-DSA-44`
    (`-48`) and `ES256` (`-7`), unticks the algorithms the organisation does
    not want, and saves.
  * The **Metadata** tab shows the `pubKeyCredParams` list a registration
    now sends, in order, and why each other algorithm is left out.
  * The same change through the management API, `POST /admin-api/config/set`.
* **Key takeaway:** Registration policy is configuration, per realm, and it
  takes effect at once. An organisation can steer authenticators toward
  the post-quantum algorithms it prefers.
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
