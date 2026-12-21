---
title: "Start a verification hands the request to a wallet"
kind: fixed
issue: 2501
pr: 2502
---
On the console's **Verifier request** tab, a started verification used to show
only a one-line message. It now shows a **Hand it to a wallet** panel under
the form. The panel has a QR code of the `openid4vp://` request URI, the URI
in a read-only field with a **Copy** button, a link that opens the request
in a wallet on the same device (when the start answered a wallet URL), and
the request's state. A request by value can be too long for a QR code. The
panel then says so, and **Request** set to `reference` gives a short URI.
See [Start a verification](configure-oid4vp.md#start-a-verification-and-read-its-outcome).
