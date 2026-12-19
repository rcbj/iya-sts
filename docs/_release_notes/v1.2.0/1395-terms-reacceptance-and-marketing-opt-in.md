---
title: "A person can be asked to accept new terms, and can agree to marketing later"
kind: added
issue: 1395
pr: 2969
---

**New terms at sign-in.** With the new setting `selfService.reacceptance`
on (off by default), a person whose recorded acceptance names an older
version of the terms or the privacy notice than `selfService.termsVersion`
or `selfService.privacyVersion` is asked to accept the new one after they
sign in at the sign-in screen, before their session starts
(`/authn/terms`). Accepting records the new version; declining records
nothing and does not sign them in. A version changed while the page is
open is asked again rather than recorded. A person with no recorded
acceptance is not asked, and a sign-in through a partner, a wallet,
Kerberos or a certificate is not interrupted: the person is asked the next
time they use the sign-in screen. See
[Self-registration](self-registration.md#when-the-terms-change).

**Marketing, both ways.** The self-service page now offers a person who
has not agreed to marketing messages an opt-in beside the withdrawal, while
`selfService.marketingConsent` is on (`POST
/account-api/self-service/marketing/accept`). Each choice adds a versioned
line to the person's consent record, and asking for what is already the
person's choice adds nothing.

**In the person's language.** The answers of the `/account-api/self-service`
operations are now worded in the person's language, like the rest of the
portal's, including the reason a profile value was refused.
