---
title: "Remote PEPs are not sent the risk-response and signal-response policies"
kind: fixed
issue: 2662
pr: 2665
---

`GET /xacml/pep/policies` now withholds a realm's override of the policies
named by `xacml.riskResponsePolicy` (`risk-response`) and
`xacml.signalResponsePolicy` (`signal-response`). It already withheld the
access and issuance policies. These two policies decide how this service
reacts to a change of risk or a received CAEP or RISC event, using
attributes only this service has. Before, an override of either was sent to
every remote PEP. They are now named in the answer's `withheld` list.
A `bound-application` pull no longer sends them either, and AuthZEN does
not resolve a reference to them. A reverse-proxy route cannot choose them
(`STS-XACML-0265`).
