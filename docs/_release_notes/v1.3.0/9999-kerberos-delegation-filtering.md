---
title: "Kerberos delegation refuses expired evidence, and a trust's filtering holds onward"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
Constrained delegation refuses a user's ticket that has expired or is not
valid yet. Claims and device information a trust is set to drop stay dropped
when the partner's ticket has no logon information, when the target service has
claims of its own, and when a delegation is passed on to a third realm. A smart
card certificate is matched to its principal name component by component, and is
refused when its holder cannot be looked up. A ticket reply now names the
encryption type of the key it is sealed with.
