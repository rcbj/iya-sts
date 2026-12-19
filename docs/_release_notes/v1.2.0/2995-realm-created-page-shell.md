---
title: "The page after defining a trust realm is drawn in the console's whole frame"
kind: fixed
issue: 2995
---

The page that shows a new realm's administrator and one-time password was
drawn with an empty sidebar, blank details in the footer, and the warning
"This console is not protected" even in product mode with the gate on. The
console now asks for its frame again before it draws that page.
