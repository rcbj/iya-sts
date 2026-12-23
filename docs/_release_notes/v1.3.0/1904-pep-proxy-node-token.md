---
title: "Every node of a cluster gives a remote PEP the same reverse-proxy configuration"
kind: fixed
issue: 1904
pr: 3177
backport: "1.2.x"
---

The configuration a remote PEP's reverse proxy pulls (`GET /xacml/pep/proxy`)
carried the TLS certificate of the node that answered. Each node of a cluster
has its own, so the configuration's sync token changed with the node, and a PEP
behind a load balancer rebuilt its relying party again and again with nothing
changed. `realm.tlsCaChain` now holds the certificates that verify the
listener, its issuing chain and Root, and these are the same on every node. A
renewed listener certificate no longer changes the token either. A listener
certificate that nothing in the service anchors (a self-signed one, or one an
operator supplied with no Root in its file) is still included. No PEP needs an
update.
