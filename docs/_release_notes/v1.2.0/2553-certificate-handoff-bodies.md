---
title: "A certificate sign-in on the direct mutual-TLS name completes"
kind: fixed
issue: 2553
pr: 2554
---
The cross-host certificate sign-in that earlier 1.2.0 development builds
added refused every attempt: the proof from the sign-in screen, the
continuation that names the certificate's holder, and the navigation token
of `POST /tls/sign-in` were read from a request body that had not been
decoded. They are decoded now, as a form or as JSON.
