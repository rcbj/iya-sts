---
title: "A choice kept across a sign-in goes back only into the form it was made in"
kind: fixed
issue: 3240
pr: 3241
backport: "1.2.x, 1.1.x"
---

When a sign-in has to leave the page, the console, the user portal and the
reports application keep the checkboxes and lists a person had set, and put
them back afterwards. They were found again by the place of the form on the
page, so after the list had changed, a choice could appear in another form. A
choice is now put back only in the same form, with the same hidden id and the
same other fields. The page says when some could not be put back.
