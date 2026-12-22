---
title: "The sign-in screen's checkboxes share one row, and its details fold"
kind: changed
issue: 3000
---

The sign-in screen draws its checkboxes on one row with short labels:
**Passkey 2FA**, **Passkey only**, **Remember me** and, where an
application offers it, **Choose roles**. The sentence each one carried
before, with any note about a demand or a setting that ticked or greyed it,
is the label's tooltip. The card now fits on one screen. Two notes that
tell a person what to do stay drawn under the row: the one about signing in
with a password when no passkey is registered, and "This sign-in cannot
complete". The boxes' ids and the fields they send are unchanged.

The notes at the foot of the card — whether a password is checked, the
protocol being signed in for, and the request's parameters — are now one
**Sign-in details** fold, closed until it is opened.

In development mode the first note now says it is development mode, that
the reserved password `invalid` is still refused, and that a second factor
asked for is still verified. It no longer says the service authenticates
nobody.

The Kerberos and wallet buttons share one row as well, each button's
explanation its tooltip. A door that is withheld still says why, and the
wallet's note that a second factor follows stays drawn under the row.
