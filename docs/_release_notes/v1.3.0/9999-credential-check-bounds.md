---
title: "Checking a JSON-LD credential has a limit"
kind: security
issue: 9999
backport: "1.2.x, 1.1.x"
---
A very large document, or a BBS proof about very many statements, could hold the
service for minutes before its signature was checked. Documents are limited to
4,096 values, 64 levels and 1,048,576 characters, 32 proofs, and a BBS proof to
256 statements.
