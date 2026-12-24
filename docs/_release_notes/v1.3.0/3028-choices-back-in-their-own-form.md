---
title: "A choice kept across a sign-in goes back only into the form it was made in"
kind: fixed
issue: 3028
---

When a sign-in has to leave the page, the console, the user portal and the
reports application keep the checkboxes and lists a person had set, and put
them back afterwards. They were put back by the place of the form on the page.
When the list had changed in the meantime, a tick could appear on another
request. A choice is now put back only when the form is the same one, with the
same hidden id and the same other fields. Otherwise it stays off, and the page
says to check it. The console and the reports application now also say that an
act was not sent when the page had no choice to put back, as the portal does.
Saving a report definition also sets the groups it is shared with. Where only
that second part was interrupted or refused, the page says that the definition
was saved and its sharing was not.
