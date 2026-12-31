// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: dual_control_kit.js
//
// ===========================================================================
// THE QUESTION PRODUCT ASKS, FOR A TWO-PERSON APPROVAL TEST (#3670).
// Development mode asks no second administrator, so a test that holds an act
// to the control would find nothing held. Putting the whole process in
// product would change far more than that one answer — the attribute policy,
// LDAP's authorization, a federated sign-in — so these tests keep
// development and answer `mode.asksSecondAdministrator()` as product does,
// and put it back after. `dual_control_one_word.js` asks both modes as they
// are, without this.
// ===========================================================================

const log = require('bunyan').createLogger({
  name: 'dual_control_kit', level: process.env.LOG_LEVEL || 'info' });

/**
 * Answers `mode.asksSecondAdministrator()` as product mode does, in every
 * realm, until the function it returns is called.
 *
 * @returns a function that puts the predicate back
 */
function asksAsProduct() {
  log.debug("Entering asksAsProduct().");
  const mode = require('../common/mode');
  const asks = mode.asksSecondAdministrator;
  mode.asksSecondAdministrator = function asksInTest() {
    log.debug("Entering asksInTest().");
    log.debug("Leaving asksInTest().");
    return true;
  };
  log.debug("Leaving asksAsProduct().");
  return function putBack() {
    log.debug("Entering putBack().");
    mode.asksSecondAdministrator = asks;
    log.debug("Leaving putBack().");
  };
}

/**
 * Runs a test's body with the question answered as product does
 * (`asksAsProduct()`).
 *
 * @param t - the harness's recorder
 * @param body - the test's own run
 * @returns its promise
 */
async function inProduct(t, body) {
  log.debug("Entering inProduct().");
  const putBack = asksAsProduct();
  try {
    await body(t);
  } finally {
    putBack();
  }
  log.debug("Leaving inProduct().");
}

module.exports = {
  asksAsProduct: asksAsProduct,
  inProduct: inProduct
};
