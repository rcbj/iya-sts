---
title: "Risk scoring, in one video"
kind: added
issue: 3015
---

A new page, [Risk scoring, in one video](risk-scoring-video.md), shows risk
scoring end to end in product mode, configured on the admin console:
- the datasets are loaded (DB-IP Lite city and ASN, the Tor exit list, a
  FireHOL reputation list);
- a realm is given its own risk lines, an operator deny list and a person;
- Alice signs in from home (UNSCORED, then LOW), from a new computer
  (MEDIUM, so she is asked for her second factor) and from a café (LOW);
- somebody else with her real password on a flagged network is refused at
  HIGH;
- Alice reports the attempt as not her, and the console shows each
  assessment factor by factor.
