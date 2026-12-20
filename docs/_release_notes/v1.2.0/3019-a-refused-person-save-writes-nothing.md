---
title: "A refused person save writes nothing"
kind: fixed
issue: 3019
pr: 3031
---

A person's field save that the console can refuse on its own (an attribute
not edited there, or more than one value for an attribute that holds one)
is now refused before anything is written. Before, the attributes saved
ahead of the refusal were written and then put back by hand where the
directory keeps no before-image (the memory store), so the values came back
right but the entry's `modifyTimestamp` moved. The answer is unchanged:
`STS-ADMIN-0839`, nothing saved.
