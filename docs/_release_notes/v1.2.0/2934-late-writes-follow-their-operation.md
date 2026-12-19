---
title: What a write sets off is rolled back with the operation that made it
kind: fixed
issue: 2934
pr: 2937
---

Some writes have consequences that are recorded a moment later, such as
filing a new person for the dormant-account review. When the write was
one step of a larger request, such as one operation of a SCIM Bulk
request, its consequence was recorded outside the request. If the request
then failed and was rolled back, the consequence stayed, for example a
review row about a person who was never created. It is now kept or undone
with the request, and undone when the step it followed was undone. A SCIM
create or change is now such a step too, so one that fails after it wrote
takes back only its own writes. No setting, no upgrade step.
