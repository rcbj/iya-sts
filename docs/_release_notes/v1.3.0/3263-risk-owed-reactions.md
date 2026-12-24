---
title: "A change of risk is answered even when it cannot be decided at once"
kind: security
issue: 3263
backport: "1.2.x, 1.1.x"
---
When a person's risk level changes and the `risk-response` policy or
conditional access cannot be asked, or cannot say, the change stays owed its
reactions (`STS-RISK-0020`). It is decided again at the person's next sign-in
and every five minutes by the new `risk.owed-reactions` job, and each reaction
is taken once. A disabled `risk-response` policy still takes none.
