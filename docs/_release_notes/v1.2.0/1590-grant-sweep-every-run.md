---
title: "Every token of a revoked OAuth grant reaches the list of revoked tokens"
kind: security
issue: 1590
pr: 2853
backport: "1.1.x"
---

When an OAuth grant is revoked while another node mints a token under it,
the grant's own cell refuses that token at once, but other cells and the
status list only refuse it once it is listed as revoked. The job
`oauth2.grant-management-ended` listed such tokens once per grant, thirty
seconds after the revocation by the clock of the node that revoked it. A
node whose clock ran ahead had the grant swept before the token arrived,
and a token whose record arrived after the sweep was never listed, so other
cells accepted it until it expired.

The job now lists, at every run, each token recorded under a revoked grant
that is not listed yet, whatever any node's clock says, and a token recorded
under a grant the node already knows was revoked is listed at once. A token
that is past its expiry but still inside `oauth2.clockSkewS`, which a
verifier still accepts, is listed too. Another
cell refuses such a token within a minute of its record arriving. Tokens
missed before the upgrade are listed at the first run once every node in a
cell runs this release.
