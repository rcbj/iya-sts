---
title: Release notes
---

# Release notes

Each release of iya-sts has a page of its own, newest first. A release's
page lists what changed in it, grouped under Security, Behaviour changes,
New features, Changes, Fixes, Dependencies and Metadata. A group with
nothing in it is left out.
{% assign rn_pages = site.pages | where_exp: "p", "p.release_order" | sort: "release_order" | reverse %}
{% for v in site.data.versions %}
{%- assign rn_line = v.label | remove: ".x" | append: "." %}
{%- assign rn_shown = false %}
{%- for p in rn_pages %}
{%- assign rn_head = p.release | slice: 0, rn_line.size %}
{%- if rn_head == rn_line or p.release == v.label %}
{%- unless rn_shown %}

## {{ v.label }}{% if v.lts %} LTS{% endif %}
{% assign rn_shown = true %}
{%- endunless %}
* [{{ p.release }}]({{ p.url | relative_url }}){% if p.content contains "Prerelease: not yet published." %} (prerelease){% endif %}
{%- endif %}
{%- endfor %}
{%- endfor %}
