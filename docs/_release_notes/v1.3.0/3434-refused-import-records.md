---
title: "A bulk import's refused record keeps nobody else out"
kind: fixed
issue: 3434
backport: "1.2.x"
---
A record of a bulk import that was refused still held its usernames against
later records of the same batch. A person nobody conflicted with was then left
out, the report named a holder who was not in the directory, and the result
depended on `--batch`. A refused record now holds nothing, and the same file
gives the same people with every batch size.

An email address used as a sign-in name (`stsPseudonym`) is now compared with
the mail of records earlier in the file, and no longer with later records of
the same batch, which also depended on `--batch`.

If you imported a file whose records share usernames, run the same import
again: people who were left out are added, and everybody else is counted as
present.
