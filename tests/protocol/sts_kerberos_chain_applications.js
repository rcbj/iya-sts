// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

"use strict";
//
// File: sts_kerberos_chain_applications.js
//
// ---------------------------------------------------------------------------
// THE KERBEROS IMPERSONATION CHAIN WHOSE TIERS ARE ORDINARY APPLICATIONS
// (#2668, rcbj 2026-12-12: one application entry is the whole application
// across protocols). `sts_kerberos_chain_impersonation.js`'s chain, made
// with `kerberos_chain_kit.js`'s `applications` option: each tier is an
// application identified as `<stem>-krbapp` that lists its SPN on
// `krb5ServicePrincipalName`, created through `/admin-api/applications/
// create` BEFORE its SPN is created, so `create-service` keys THAT entry
// and makes no `SPN@REALM` entry beside it.
//
//   bob_end_user-krbapp signs in to webapp1-krbapp without Kerberos;
//   apigw1-krbapp makes an S4U2Self (its entry allows `impersonation`),
//   then S4U2Proxy to esb1-krbapp and esb1-krbapp to sp1-krbapp, each rule
//   on `appAllowedToDelegateTo` naming the next APPLICATION by its
//   identifier.
//
// WHAT IT ASSERTS beyond the chain job's four layers: every key answer
// names the tier's application as the entry holding it; the PAC's
// S4U_DELEGATION_INFO still names the transited services `SPN@REALM` (the
// wire format did not change); and the register files each act, its rule
// and the picture's boxes under the application identifiers — one box per
// application, none for an SPN.
//
// Runs in both modes. LEFT BEHIND for the picture, as the chain jobs leave
// theirs; a rerun reconciles the entries and rotates the keys.
// ---------------------------------------------------------------------------
const { Command, Option } = require("commander");
const kit = require("./kerberos_chain_kit.js");

var appconfig;
let appconfigProblem = null;
try {
  appconfig = require(process.env.CONFIG_FILE);
} catch (e) {
  // The launchers always set CONFIG_FILE; a hand run without one still loads.
  appconfigProblem = e;
  appconfig = {};
}
var bunyan = require("bunyan");
var log = bunyan.createLogger({ name: "sts_kerberos_chain_applications",
                                level: appconfig.LOG_LEVEL || "info" });
if (appconfigProblem) {
  log.debug("CONFIG_FILE could not be read, so the configuration is empty: " +
            appconfigProblem.message);
}

const TAG = "krbapp";
const PLAN = {
  apigw1: { semantics: ["impersonation", "delegation"],
            default: "impersonation", delegates: true },
  esb1: { semantics: ["delegation"], default: "delegation", delegates: true }
};

// THE FIRST STEP: how bob's identity reaches apigw1 — his NAME, from a
// sign-in to webapp1 that is not Kerberos, and so no ticket of his at all.
// apigw1 turns the name into a ticket by protocol transition.
async function signIn(K, cast) {
  log.debug("Entering signIn().");
  log.info("=== bob signs in to webapp1 without Kerberos; apigw1 is told " +
           "his name and transitions (S4U2Self) ===");
  const r = await kit.s4u2self(K, cast, cast.gateway);
  kit.assertReply(K, cast, r, cast.gateway, true,
                  "apigw1's S4U2Self ticket for bob");
  const held = await kit.accept(K, cast, cast.gateway, r);
  kit.assertDelegationInfo(held, cast.gateway, null);
  log.debug("Leaving signIn().");
  return held;
}

async function test() {
  log.debug("Entering test().");
  const K = await kit.kdcContext();
  const cast = kit.castFor(K, TAG, { applications: true });
  await kit.provisionCast(K, cast, PLAN);
  const baselineAt = await kit.registerBaseline(K.base);

  let held = await signIn(K, cast);
  const transited = [];
  for (const tier of [cast.gateway, cast.esb]) {
    log.info("=== " + tier.stem + " delegates to " + tier.next.stem +
             " (S4U2Proxy) ===");
    const r = await kit.s4u2proxy(K, cast, tier, held.ticket);
    kit.assertReply(K, cast, r, tier.next, true,
                    tier.stem + "'s ticket to " + tier.next.stem);
    held = await kit.accept(K, cast, tier.next, r);
    transited.push(tier);
    kit.assertDelegationInfo(held, tier.next, transited.slice());
  }
  log.info("[target] sp1 holds a ticket for " + cast.principal + " that " +
           "records apigw1 and esb1, and not webapp1.");

  log.info("=== the register and the picture ===");
  const seen = await kit.registerSince(K, cast, baselineAt);
  kit.assertAct(K, cast,
    kit.actFor(cast, seen.acts, "krb5-s4u2self", cast.gateway), {
      type: "krb5-s4u2self", mode: "impersonation",
      requester: cast.gateway, target: cast.gateway,
      semantics: "impersonation", classic: false });
  for (const tier of [cast.gateway, cast.esb]) {
    kit.assertAct(K, cast,
      kit.actFor(cast, seen.acts, "krb5-s4u2proxy-classic", tier.next), {
        type: "krb5-s4u2proxy-classic", mode: "delegation",
        requester: tier, target: tier.next, semantics: "delegation",
        classic: true });
  }
  kit.assertGraphIsAChain(cast, seen.graph, cast.gateway, cast.esb);
  log.info("Test completed successfully.");
  log.debug("Leaving test().");
}

const program = new Command();
program
  .name("sts_kerberos_chain_applications")
  .description("The four-tier Kerberos impersonation chain whose tiers " +
    "are ordinary applications listing their SPNs (#2668): keys on the " +
    "applications' entries, S4U2Self and S4U2Proxy decided by their " +
    "rules, the PAC's S4U_DELEGATION_INFO, the register and the picture.")
  .addOption(new Option("-u, --url <url>", "base url (unused: this test " +
                                           "needs no browser)"))
  .parse(process.argv);

test().catch(function (e) {
  log.error(e.stack || e.message);
  process.exit(1);
});
