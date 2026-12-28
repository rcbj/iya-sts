// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: index.mjs
//
// ---------------------------------------------------------------------------
// MINIMATCH 11.0.28, AS TYPEDOC 0.28 CALLS IT (the API reference's tools only).
//
// #3475 raised every minimatch 10 and 11 to 11.0.28: no 10.x is clear of
// GHSA-c859-jr93-m5j4 and GHSA-g3hv-75wg-m249. TypeDoc 0.28.20, the latest,
// still asks for ^10.2.5, and its glob calls `Minimatch#matchOne(file, row,
// partial)` for every directory it recurses into. minimatch 11 made that
// method private (`#matchOne`), so TypeDoc stopped with "mini.matchOne is not
// a function" and the docs deploy built no API reference.
//
// This package is minimatch 11.0.28 and nothing else, with that one method
// put back: it asks the same pattern again with `partial`, an option in 11,
// which answers what TypeDoc asks (could a file under this directory match?).
// Every match is still made by 11.0.28. TypeDoc gets this package through the
// override in ../package.json; every other minimatch is 11.0.28 itself.
// Remove it once a TypeDoc release accepts minimatch 11.
//
// Runs under node in the docs build only, so it logs nothing.
// ---------------------------------------------------------------------------

import * as real from 'minimatch-11';

export * from 'minimatch-11';

export class Minimatch extends real.Minimatch {
  matchOne(file, _row, partial) {
    // `_row` is one of `this.set`; TypeDoc asks about every row and takes any
    // yes, which is what one match over the whole pattern answers.
    const asked = new real.Minimatch(this.pattern,
      Object.assign({}, this.options, { partial: !!partial }));
    return asked.match([].concat(file).join('/'));
  }
}
