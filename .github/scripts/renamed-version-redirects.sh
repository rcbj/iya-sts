#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# File: .github/scripts/renamed-version-redirects.sh
#
# ---------------------------------------------------------------------------
# THE ADDRESSES OF A RENAMED DOCUMENTATION VERSION KEEP WORKING (rcbj,
# 2026-12-17).
#
#   .github/scripts/renamed-version-redirects.sh <site-dir> [<site-url>]
#
# The 1.2 and 1.1 documentation were published under /v1.2.0/ and
# /v1.1.0/ until they were renamed for their release lines, /v1.2.x/ and
# /v1.1.x/. Search engines, bookmarks and other sites hold the old
# addresses, and none of them may answer 404. A row of
# docs/_data/versions.yml that carries `was: <old folder>` gets, in a BUILT
# site (Jekyll's _site, with the API references already copied in), a file
# at every old address for every file under its folder:
#
#   * an HTML page becomes a redirect page: a script that keeps the query
#     and the #fragment (location.replace), a meta refresh for a reader
#     with no script, a canonical link to the new address, and a plain
#     link. GitHub Pages cannot send a 301; a zero-second meta refresh with
#     a canonical link is the static equivalent search engines honour;
#   * any other file (an image, a diagram, the API reference's scripts) is
#     COPIED, because a redirect page served as an image is a broken image.
#     The canonical link on the redirect pages keeps the copies out of any
#     search engine's list of duplicate pages.
#
# Generated at deploy rather than committed, the arrangement
# root-redirects.sh has: a page added to a renamed version is covered with
# no hand edit, and the old folders are not kept in the repository.
# A path that exists already is never overwritten. <site-url> is the
# absolute address of the site (pages.yml passes configure-pages'
# base_url); without it the canonical link is the path from _config.yml's
# baseurl.
# ---------------------------------------------------------------------------
set -u -o pipefail

SITE="${1:?usage: renamed-version-redirects.sh <site-dir> [<site-url>]}"
# Not `git rev-parse`: pages.yml runs this under sudo (root-redirects.sh
# says why).
ROOT="$(cd "$(dirname "$(realpath "$0")")/../.." && pwd)" || exit 1
SITE="$(realpath "${SITE}")" || exit 1

BASEURL="$(sed -nE 's/^baseurl: *"?([^"]*)"?.*/\1/p' \
             "${ROOT}/docs/_config.yml")"
SITEURL="${2:-${BASEURL}}"
SITEURL="${SITEURL%/}"

ROWS="$(grep -E '^- *\{' "${ROOT}/docs/_data/versions.yml" |
        grep -E 'was: *"?[A-Za-z0-9._-]+')"
if [ -z "${ROWS}" ];
then
  echo "renamed-version-redirects.sh: no row of versions.yml has was:"
  exit 0
fi

pages=0
copies=0
kept=0
while IFS= read -r row;
do
  folder="$(sed -nE 's/.*folder: *"?([A-Za-z0-9._-]+)"?.*/\1/p' <<< "${row}")"
  was="$(sed -nE 's/.*was: *"?([A-Za-z0-9._-]+)"?.*/\1/p' <<< "${row}")"
  label="$(sed -nE 's/.*label: *"([^"]*)".*/\1/p' <<< "${row}")"
  if [ -z "${folder}" ] || [ -z "${was}" ] || [ "${folder}" = "${was}" ];
  then
    echo "renamed-version-redirects.sh: cannot read: ${row}" >&2
    exit 1
  fi
  if [ ! -d "${SITE}/${folder}" ];
  then
    echo "renamed-version-redirects.sh: ${folder} is not in the built site" >&2
    exit 1
  fi
  while IFS= read -r rel;
  do
    case "${rel}" in
      *[\"\'\<\>\\]*)
        echo "renamed-version-redirects.sh: refusing the path ${rel}" >&2
        exit 1
        ;;
    esac
    target="${SITE}/${was}/${rel}"
    if [ -e "${target}" ];
    then
      kept=$((kept + 1))
      continue
    fi
    mkdir -p "$(dirname "${target}")" || exit 1
    case "${rel}" in
      *.html)
        ;;
      *)
        cp -p "${SITE}/${folder}/${rel}" "${target}" || exit 1
        copies=$((copies + 1))
        continue
        ;;
    esac
    # A folder's index answers at the folder's own address.
    page="${rel}"
    if [ "${page}" = "index.html" ];
    then
      page=""
    elif [ "${page%/index.html}" != "${page}" ];
    then
      page="${page%index.html}"
    fi
    to="${BASEURL}/${folder}/${page}"
    canonical="${SITEURL}/${folder}/${page}"
    cat > "${target}" <<EOF
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Moved to iya-sts ${label:-${folder}}</title>
<link rel="canonical" href="${canonical}">
<script>location.replace("${to}" + location.search + location.hash);</script>
<meta http-equiv="refresh" content="0; url=${to}">
</head>
<body>
<p>The ${label:-${folder}} documentation has moved from /${was}/ to
/${folder}/. This page is now at <a href="${to}">${canonical}</a>.</p>
</body>
</html>
EOF
    pages=$((pages + 1))
  done < <(cd "${SITE}/${folder}" &&
           find . -type f | sed 's|^\./||' | sort)
done <<< "${ROWS}"

echo "Renamed-version redirects: ${pages} page(s), ${copies} file(s)" \
     "copied, ${kept} already present."
