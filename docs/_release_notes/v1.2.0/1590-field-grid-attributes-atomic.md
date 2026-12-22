---
title: "A refused attribute in a field-grid save is left exactly as it was"
kind: fixed
issue: 1590
pr: 2766
---

When the application or person field grid saved a list attribute, such as
redirect URIs or phone numbers, it removed and added one value at a time.
If one of those values was refused, the attribute could be left
half-changed: some values taken out and the new ones not put in. Each
attribute is now saved as one step, so a refused attribute keeps the values
it had. The application save still saves the other attributes and lists
what was refused. The person save still saves nothing when any part is
refused. With a persistence store, the rollback puts everything back, so
it no longer reports attributes that "could not be put back". In memory
mode the directory keeps no copy of an entry's earlier state, so each save
reads the entry back and rewrites by hand whatever is still changed. If the
save fails in the store, none of it is kept.
