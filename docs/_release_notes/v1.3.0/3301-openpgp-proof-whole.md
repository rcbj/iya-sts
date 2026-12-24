---
title: "An OpenPGP proof of possession is verified by every part of its signature"
kind: security
issue: 3301
pr: PRNUM
backport: "1.2.x"
---

A proof made with a composite post-quantum key is accepted when both of its
signatures verify, whether or not the signed text ends in a line end. A proof
made with an SLH-DSA key is accepted in both forms too.
