---
title: "The console edits settings that are lists with controls, in tabs"
kind: changed
issue: 3256
---

In the console a setting that is a list of pairs, such as `risk.signalFactors`,
is now edited one line per entry, and a choice from a fixed list, such as
`gnap.tokenFormats`, with a check box for each value. What is stored, what is
checked and what the management API takes are unchanged.

**Server configuration → Configuration** has a tab for each group of settings
and a box that finds any setting of the service by key, name or description.

A save in the console now sends only the settings that were changed. Before, it
sent the whole group, so every setting in it became an override and a page left
open could put back a value that another administrator had changed. Changes that
are not saved yet are marked, and stay when another tab is opened or saved.

In a trust realm, a setting that the realm set now says so and has a **Reset**.
Before, the console said that it was derived from another setting and offered no
way to put it back; only the management API could. **Configuration** counts the
settings that the realm set itself. It has no **Reset all** in a realm, because
that would also clear what the realm was created with.

A row's **Reset** works again. The console answered it with an error and changed
nothing. **Enter** in a box now saves the settings; it pressed the first
**Reset** of the form where there was one.

There is nothing to do after upgrading. Overrides that earlier saves created
stay until they are reset.
