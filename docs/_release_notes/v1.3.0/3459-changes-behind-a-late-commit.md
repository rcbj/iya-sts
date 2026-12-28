---
title: "Every change behind a late commit reaches every process"
kind: security
issue: 3459
backport: "1.2.x, 1.1.x"
---
A process of this service learns what the others wrote from the change log in
the database. Every change of a transaction reaches every process as soon as
that transaction commits, however large it is and however late it commits. A
change-log number is given up only when the database shows that nothing can
still write it, and what a process remembers of the numbers it waits for is
bounded without giving any of them up.

A transaction left open in the database for more than ten minutes is reported
once in a while (`STS-STORE-0219`), with what holds it. It loses nothing, but
the change log is not trimmed above it until somebody ends it. `STS-STORE-0217`
says that the database could not be asked, and `STS-STORE-0218` that very much
is outstanding at once.

**On MariaDB**, a server shared with other applications or accounts needs the
service's account to hold `PROCESS`, so that it can see every statement that
may still write a number; without it, such numbers are kept while another
account's statement runs, and on a server that is never quiet the change log
is not trimmed. `PROCESS` also lets that account read other accounts'
statements, values included, so a server of its own is the better choice;
it needs nothing.

**At an upgrade**, every process that uses the database has to run the new
version for this to hold: in a rolling update, a process still on the old one
reads the change log as before. A process that is restarted reads the current
state from the database, so nothing else has to be done.
