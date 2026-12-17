---
title: "an approval or a denial is no longer undone by the client asking for it"
kind: security
issue: 1590
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---

In a cluster, or with several request workers, a person's answer to a
backchannel (CIBA) sign-in request, or to a code shown on a device, could be
lost. The client keeps asking whether the person has answered, and each time
the time of asking was saved with the whole request. A question already being
handled at one node when the person answered at another was saved over the
answer. The person was told the answer had been recorded, and the request was
waiting again: a refused sign-in could still be approved, and an approved one
never completed.

An answer now stands, whatever a client asks in the meantime.
