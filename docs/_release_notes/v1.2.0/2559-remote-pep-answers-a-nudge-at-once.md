---
title: "The remote PEP answers a nudge without first fetching the realm's key set"
kind: fixed
issue: 2559
pr: 3095
---

Since nudges were signed, the remote PEP checked a nudge's signature before
answering it, and the first nudge after a start, or after the key set's
five-minute cache expired, fetched the realm's key set from the service
first. That round trip counted against the service's
`xacml.pepNotifyTimeoutMs` (2000 ms by default). Under load it ran over, and
the service correctly recorded the nudge as not delivered, even though the
PEP acted on it a moment later. The PEP now fetches the key set when it polls
and refreshes it before it expires, so a nudge is answered without a call
back to the service. The timeout's default is unchanged. A PEP that has no
notify URL, or has not registered yet, fetches nothing extra.
