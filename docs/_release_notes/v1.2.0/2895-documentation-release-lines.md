---
title: "The documentation is named by release line, 1.2.x and 1.1.x"
kind: changed
issue: 2895
pr: 2897
---
The documentation site names each release line rather than its first
release: the 1.2 pages are at `/v1.2.x/` and the 1.1 pages at `/v1.1.x/`.
A patch release, such as 1.1.1, needs no folder of its own. Every
release, of every line, has its own page under
[Release notes](../release-notes/index.md). The
1.1.x pages now have the 1.2.x layout: the same sidebar sections and the
same overview order. Their text is unchanged.

Every address under `/v1.2.0/` and `/v1.1.0/` still answers. Each one
redirects to the same page under the new folder, keeping the `#` section,
and names the new page as the canonical address, so a bookmark or a
search result keeps working. The service's console, portal, footer and
front door link to `/v1.2.x/` directly.
