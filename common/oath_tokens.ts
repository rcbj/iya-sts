// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: oath_tokens.ts
//
// ===========================================================================
// PRE-PROVISIONED OATH TOKENS: THE INVENTORY (#1955 P4, design S3 and X3).
//
// An enterprise that buys hardware OATH tokens gets their secrets from the
// vendor in a PSKC seed file (RFC 6030, `common/pskc.ts`). An administrator
// uploads it on Directory → Hardware tokens (or `POST /admin-api/
// hardware-tokens/import-pskc`, rule 7) with the file's pre-shared key or
// password, and every HOTP or TOTP key in it is kept here, UNASSIGNED, keyed
// by `<vendor>/<serial>/<key id>` — the device serial the vendor's
// DeviceInfo names, which is what is printed on the token. A token then
// reaches a person one of two ways:
//
//   * an ADMINISTRATOR ASSIGNS it by serial to a named person; or
//   * the PERSON CLAIMS it on the OATH tab of Tokens and keys (the form
//     posts to `/portal/tokens`) by typing the serial on the back of the
//     token they were handed AND a code it shows
//     now, which proves they hold that token and not merely know its
//     number. A claim spends that code.
//
// Either way the secret becomes the person's credential of the token's kind
// (`credentials.installImportedOath()`: an HOTP token is their
// `stsHotpCredential`, a TOTP token their authenticator), the token is
// recorded in the hardware token register with evidence `pskc-import`
// (`hardware_tokens.recordAttested()`), and the inventory row keeps the
// token's description and drops its secret — the person's entry holds it
// now, sealed, and nothing else should.
//
// **WHY AN IMPORTED TOKEN MAY EARN `hwk` AND A QR-ENROLLED SECRET NEVER
// DOES (X3).** A secret this service minted and showed in a QR code has been
// on a screen, in a camera, perhaps in a phone backup: nothing says where it
// lives now. A vendor's seeded token's secret was generated for the device
// and existed only inside it and in the vendor's encrypted file, which this
// service opened with a key given with the upload and kept nowhere. That is
// as good as the evidence a FIDO attestation gives, and only while the
// register holds the token ACTIVE: a token reported lost proves nothing.
// `credentials.oathHardware()` asks `hardware_tokens.oathEvidence()` at each
// sign-in, and `authn.ts`'s `finishTotp()` puts `hwk` beside `otp`. Never
// `phr`: a typed code is phishable.
//
// **THE LOST KEY (X2).** This module registers the `hotp` and `totp`
// RETIRERS with the register (`registerRetirer()`, rule 3e's hook): a token
// reported lost has its credential removed from the person's entry (only if
// it is still that token's — a person who replaced it since keeps the
// replacement) and its inventory row marked retired. A retired token is not
// assigned again: its secret may be with whoever found it.
//
// **WHERE IT IS KEPT.** A per-realm store at its declaration
// (`realms.map()`, `persist: 'oath_tokens.inventory'`), cell tier
// (`persistence/tiers.js`), on demand with an index by serial (`s:`), by
// holder (`h:`) and by status (`st:`), sealed in `sts_minted` like every
// minted row — and the secret of an unassigned token sealed AGAIN under the
// key-encryption key (`oath-token-secret`), as a TOTP secret on an entry is,
// so a store dump prints ciphertext twice over. No table is added, so no
// schema version. **Like every minted store it is not kept across a restart
// in DEVELOPMENT mode** (`persistence/CLAUDE.md`); in product mode it is.
//
// A LIBRARY (rule 3): it registers no route. `credentials`, the register,
// `hotp`, `totp`, `pskc` and the keystore are reached at the moment of use.
// ===========================================================================

import helpers = require('./helpers');
import InstanceSlot = require('./instance_slot');
import realms = require('./realms');
import audit = require('./audit');
import errorCodes = require('./error_codes');
import cacheRegistry = require('./cache_registry');

type Json = any;

const STATUSES = ['unassigned', 'assigned', 'retired'];
const KINDS = ['hotp', 'totp'];
import CommonProperties = require('./properties');
const MAX_PAGE = CommonProperties.MAX_PAGE;
const NEWEST_CAP = CommonProperties.NEWEST_CAP;
const MAX_TEXT = 128;

// ---------------------------------------------------------------------------
// THE INVENTORY, per realm at its declaration. `indexBy` and `sortBy` run on
// every row a flush writes, so neither has an Entering/Leaving pair (a hot
// path).
// ---------------------------------------------------------------------------
const inventory = realms.map({
  persist: 'oath_tokens.inventory',
  onDemand: { maxEntries: 5000 },
  indexBy: function (row: Json): string[] {
    const out: string[] = [];
    if (!row) {
      return out;
    }
    if (row.serial) {
      const serial = String(row.serial);
      out.push('s:' + serial.toLowerCase());
      // As written, for a node of an earlier release (#3195).
      if (serial !== serial.toLowerCase()) {
        out.push('s:' + serial);
      }
    }
    if (row.holder) {
      out.push('h:' + String(row.holder));
    }
    if (row.status) {
      out.push('st:' + String(row.status));
    }
    // A row whose holder's entry was not written (#2051).
    if (row.entrySync === 'pending') {
      out.push('e:pending');
    }
    return out;
  },
  sortBy: function (row: Json): number | null {
    const at = row ? Date.parse(String(row.importedAt || '')) : NaN;
    return at > 0 ? at : null;
  }
});

cacheRegistry.register({
  name: 'oath_tokens.inventory',
  title: 'OATH token inventory',
  description: 'One row per HOTP or TOTP key an administrator imported ' +
    'from a vendor\'s PSKC seed file (RFC 6030), keyed by vendor, serial ' +
    'and key id: unassigned (its secret sealed), assigned to a person (the ' +
    'secret dropped, now on their entry) or retired.',
  owner: 'common/oath_tokens.ts',
  scope: 'realm',
  kind: 'cache',
  persisted: true,
  settings: [],
  maxEntries: function (): number {
    return 5000;
  },
  bound: 'Enforced: the rows a process holds are a cache of 5,000 per ' +
    'realm, the oldest dropped and read from the store again when next ' +
    'asked; the inventory is bounded by what administrators import, at ' +
    'most 2,000 keys a file.',
  lifetime: function (): string {
    return 'Until an unassigned token is removed; an assigned or retired ' +
      'token is kept.';
  },
  entries: function (): unknown[] {
    return cacheRegistry.realmMapRows(realms, inventory,
      function (row: Json, key: unknown): object {
        return { key: String(key) + ' (' + String((row && row.status) ||
                      '?') + ')', basis: 'none' };
      });
  }
});

// THE ASSIGNMENT'S COMPARE-AND-SET (`assign()`): a cluster claim per row,
// held for a day — long past any assignment, and the row's own status says
// `assigned` from then on.
const ASSIGN_SCOPE = 'oath_tokens.assign';
const ASSIGN_TTL_MS = CommonProperties.ASSIGN_TTL_MS;

interface OathTokensDeps {
  log: typeof helpers.log;
  helpers: typeof helpers;
  audit: typeof audit;
  errorCodes: typeof errorCodes;
  now: () => number;
  // Reached at the moment of use (header).
  loadCredentials: () => Json;
  loadHardwareTokens: () => Json;
  loadDeviceBlocks: () => Json;
  loadClaims: () => Json;
  loadPskc: () => Json;
  loadHotp: () => Json;
  loadTotp: () => Json;
  loadKeystore: () => Json;
}

/**
 * The inventory of OATH tokens imported from PSKC seed files (#1955 P4):
 * import, assignment by an administrator, a person's claim, and the
 * lost-key retirers.
 */
class OathTokens {
  static readonly STATUSES = STATUSES;
  static readonly KINDS = KINDS;
  static readonly MAX_PAGE = MAX_PAGE;

  /**
   * Builds the inventory over its dependencies.
   *
   * @param deps - the modules it reads through
   */
  constructor(private readonly deps: OathTokensDeps) {
    deps.log.debug("Entering OathTokens.constructor().");
    deps.log.debug("Leaving OathTokens.constructor().");
  }

  /**
   * The dependencies the service uses.
   *
   * @returns the dependencies
   */
  static defaultDeps(): OathTokensDeps {
    helpers.log.debug("Entering OathTokens.defaultDeps().");
    helpers.log.debug("Leaving OathTokens.defaultDeps().");
    return {
      log: helpers.log, helpers: helpers, audit: audit,
      errorCodes: errorCodes, now: Date.now,
      loadCredentials: function (): Json {
        return require('./credentials');
      },
      loadHardwareTokens: function (): Json {
        return require('./hardware_tokens');
      },
      loadDeviceBlocks: function (): Json {
        return require('./device_blocks');
      },
      loadClaims: function (): Json {
        return require('../cluster/cluster_claims');
      },
      loadPskc: function (): Json {
        return require('./pskc');
      },
      loadHotp: function (): Json {
        return require('./hotp');
      },
      loadTotp: function (): Json {
        return require('./totp');
      },
      loadKeystore: function (): Json {
        return require('./keystore');
      }
    };
  }

  // -------------------------------------------------------------------------
  // THE RETIRERS (header), installed when the instance is: the register's
  // hook, rule 3e. A retirer that cannot reach the register logs and leaves
  // the kind unretired, which the lost-key act reports as such.
  // -------------------------------------------------------------------------
  /**
   * Registers the `hotp` and `totp` retirers with the hardware token
   * register.
   *
   * @param instance - the installed instance
   */
  static wire(instance: OathTokens): void {
    helpers.log.debug("Entering OathTokens.wire().");
    instance.installRetirers();
    helpers.log.debug("Leaving OathTokens.wire().");
  }

  private installRetirers(): void {
    const { log } = this.deps;
    log.debug("Entering OathTokens.installRetirers().");
    const self = this;
    try {
      const register = this.deps.loadHardwareTokens();
      KINDS.forEach(function (kind) {
        register.registerRetirer(kind, {
          label: kind === 'hotp' ? 'HOTP token secret' : 'TOTP token secret',
          retire: function (token: Json, c: Json, ctx: Json): Promise<Json> {
            return self.retire(kind, c, ctx);
          },
          // One that cannot be read counts (#3168).
          holds: function (c: Json, username: string): boolean {
            const credentials = self.deps.loadCredentials();
            const one = kind === 'hotp' ? credentials.hotpOf(username)
                                        : credentials.totpOf(username);
            return !!one && (!!one.unusable ||
                             String(one.token || '') === String(c.ref));
          }
        });
      });
    } catch (e) {
      log.error(this.deps.errorCodes.tag('STS-OATH-0047') + 'oath tokens: ' +
                'the retirers could not be registered: ' +
                ((e && e.message) || e));
    }
    log.debug("Leaving OathTokens.installRetirers().");
  }

  private nowIso(): string {
    return new Date(this.deps.now()).toISOString();
  }

  private refuse(code: string, why: string, extra?: Json): Json {
    const { log, errorCodes: codes } = this.deps;
    log.debug("Entering OathTokens.refuse(). " + code);
    log.debug("Leaving OathTokens.refuse().");
    return codes.mark(Object.assign({ ok: false, error: why, errors: [why] },
                                    extra || {}), code);
  }

  // HOT PATH: text() cleans every field of every key of an import of up to
  // two thousand, so no Entering/Leaving pair.
  private static text(value: unknown): string {
    return String(value === undefined || value === null ? '' : value)
      .replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_TEXT);
  }

  /**
   * An inventory row's key.
   *
   * @param vendor - the vendor slug
   * @param serial - the device serial
   * @param keyId - the key's id in the seed file
   * @returns `<vendor>/<serial>/<key id>`
   */
  static keyOf(vendor: string, serial: string, keyId: string): string {
    helpers.log.debug("Entering OathTokens.keyOf().");
    const slug = require('./hardware_tokens').HardwareTokens
      .vendorSlug(vendor) || 'unknown';
    helpers.log.debug("Leaving OathTokens.keyOf().");
    return slug + '/' + OathTokens.text(serial) + '/' +
      (OathTokens.text(keyId).replace(/\//g, '-') || '1');
  }

  private holderOf(username: string): string {
    const { log, helpers: h } = this.deps;
    log.debug("Entering OathTokens.holderOf().");
    const sub = String(h.subjectForName(username) || '');
    log.debug("Leaving OathTokens.holderOf().");
    return sub.indexOf('urn:uuid:') === 0 ? sub.slice(9) : '';
  }

  private nameOfHolder(holder: string): string {
    const { log, helpers: h } = this.deps;
    log.debug("Entering OathTokens.nameOfHolder().");
    const name = holder ? String(h.nameForSubject('urn:uuid:' + holder) ||
                                 '') : '';
    log.debug("Leaving OathTokens.nameOfHolder().");
    return name;
  }

  private recordAudit(action: string, actor: string, target: string,
                      summary: string, detail: Json, code?: string): void {
    const { log } = this.deps;
    log.debug("Entering OathTokens.recordAudit().");
    this.deps.audit.audit(Object.assign({
      action: action, actor: String(actor || ''),
      target: String(target || ''), outcome: code ? 'failure' : 'success',
      summary: summary, detail: detail || {}
    }, code ? { errorCode: code } : {}));
    log.debug("Leaving OathTokens.recordAudit().");
  }

  // What a token's sealed secret is bound to (2026-12-02): the realm and the
  // token's inventory key, so a secret copied onto another token's row, or
  // another realm's, does not open there (`keystore.js`, *WHAT A SEALED
  // VALUE IS OPENED AS*). A row sealed before then is unbound and opens.
  private static binding(key: string): string {
    helpers.log.debug("Entering OathTokens.binding().");
    helpers.log.debug("Leaving OathTokens.binding().");
    return 'oath-token|' + (String(realms.currentId() || '') || 'default') +
           '|' + String(key || '');
  }

  // The secret as an unassigned row keeps it: sealed where the key outlives
  // the process, base32 in the clear in development (`credentials.ts`'s
  // `writeTotpRecord()` rule, and its reason). Null when it cannot be
  // sealed.
  private sealSecret(base32: string, key: string):
      { secret: string; sealed: boolean } | null {
    const { log } = this.deps;
    log.debug("Entering OathTokens.sealSecret().");
    const keystore = this.deps.loadKeystore();
    if (!keystore.persists()) {
      log.debug("Leaving OathTokens.sealSecret(). In the clear.");
      return { secret: base32, sealed: false };
    }
    const sealed = keystore.seal(base32, 'oath-token-secret', 'cell',
                                 { binding: OathTokens.binding(key) });
    log.debug("Leaving OathTokens.sealSecret(). " + !!sealed);
    return sealed ? { secret: sealed, sealed: true } : null;
  }

  private openSecret(row: Json): string {
    const { log } = this.deps;
    log.debug("Entering OathTokens.openSecret().");
    if (!row || !row.secret) {
      log.debug("Leaving OathTokens.openSecret(). None.");
      return '';
    }
    if (!row.sealed) {
      log.debug("Leaving OathTokens.openSecret(). Clear.");
      return String(row.secret);
    }
    const opened = this.deps.loadKeystore().open(String(row.secret),
      'oath-token-secret', { binding: OathTokens.binding(row.key),
                             realm: String(realms.currentId() || '') });
    log.debug("Leaving OathTokens.openSecret(). " + !!opened);
    return opened ? String(opened) : '';
  }

  // -------------------------------------------------------------------------
  // IMPORT. `spec`: { pskc (the XML text), preSharedKey?, password?, actor,
  // via }. The key and password are handed to `pskc.open()` and to nothing
  // else (`pskc.ts`'s header); the audit row names the file's protection,
  // never them.
  // -------------------------------------------------------------------------
  /**
   * Imports every HOTP and TOTP key of a PSKC seed file as an unassigned
   * token.
   *
   * @param spec - the file, its key or password, who and through which door
   * @returns a promise of `{ ok, imported, skipped, protection }`, or a
   *   refusal
   */
  async importPskc(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.importPskc().");
    const s = spec || {};
    const pskc = this.deps.loadPskc();
    const totp = this.deps.loadTotp();
    // `manufacturer`: the maker of the keys whose package names none.
    const parsed = pskc.parse(s.pskc);
    if (!parsed.ok) {
      this.recordAudit('oath-token.import', s.actor, '', 'A PSKC seed file ' +
        'was refused', { via: s.via || '' },
        this.deps.errorCodes.codeOf(parsed) || 'STS-OATH-0020');
      log.debug("Leaving OathTokens.importPskc(). Not parsed.");
      return parsed;
    }
    const opened = await pskc.open(parsed, { preSharedKey: s.preSharedKey,
                                             password: s.password });
    if (!opened.ok) {
      this.recordAudit('oath-token.import', s.actor, '', 'A PSKC seed file ' +
        'did not open', { via: s.via || '', protection: parsed.protection },
        this.deps.errorCodes.codeOf(opened) || 'STS-OATH-0026');
      log.debug("Leaving OathTokens.importPskc(). Not opened.");
      return opened;
    }
    const maker = OathTokens.text(s.manufacturer);
    if (maker && !OathTokens.isMaker(maker)) {
      log.debug("Leaving OathTokens.importPskc(). Not a maker's name.");
      return this.notAMaker();
    }
    const now = this.nowIso();
    const imported: Json[] = [];
    const skipped: Json[] = (opened.skipped || []).slice(0);
    for (const k of opened.keys) {
      // The maker the file names, or else the one the administrator did.
      const vendor = OathTokens.text(k.vendor) || maker;
      const key = OathTokens.keyOf(vendor, k.serial, k.keyId);
      // A DEVICE REPORTED LOST OR STOLEN is not taken back into the
      // inventory; once an administrator unblocks it, its retired row is
      // replaced by the seed file's (#3147). The HOTP counter carries on
      // from the cluster's (`credentials.installImportedOath()`), so a code
      // already spent stays spent.
      const refusedDevice = this.deps.loadDeviceBlocks().refusalFor({
        vendor: vendor || 'unknown', serial: k.serial });
      if (refusedDevice) {
        skipped.push({ index: k.index, serial: k.serial, keyId: k.keyId,
                       errorCode:
                         this.deps.errorCodes.codeOf(refusedDevice),
                       why: String(refusedDevice.why) });
        continue;
      }
      const known = await this.rowOf(key) ||
        await this.sameKey(vendor, k.serial, k.keyId);
      if (known && !(known.status === 'retired' &&
                     await this.unblocked(vendor || 'unknown',
                                          k.serial))) {
        skipped.push({ index: k.index, serial: k.serial, keyId: k.keyId,
                       errorCode: 'STS-OATH-0030',
                       why: 'Token ' + String(known.key || key) +
                            ' is already in this realm\'s ' +
                            'inventory.' });
        continue;
      }
      const held = this.sealSecret(totp.base32Encode(k.secret), key);
      if (!held) {
        log.error(this.deps.errorCodes.tag('STS-OATH-0046') + 'oath ' +
                  'tokens: the secret of ' + key + ' could not be sealed, ' +
                  'so the import stopped.');
        this.recordAudit('oath-token.import', s.actor, '', 'A PSKC import ' +
          'stopped: a secret could not be sealed',
          { via: s.via || '', imported: imported.length }, 'STS-OATH-0046');
        log.debug("Leaving OathTokens.importPskc(). Not sealed.");
        return this.refuse('STS-OATH-0046', 'A token\'s secret could not be ' +
          'encrypted, so the import stopped after ' + imported.length +
          ' token(s).', { imported: imported, skipped: skipped });
      }
      const row = {
        key: key,
        vendor: vendor, serial: OathTokens.text(k.serial),
        model: OathTokens.text(k.model), issueNo: OathTokens.text(k.issueNo),
        keyId: OathTokens.text(k.keyId), issuer: OathTokens.text(k.issuer),
        kind: k.kind, digits: k.digits, algorithm: k.algorithm,
        counter: k.counter, period: k.period,
        secret: held.secret, sealed: held.sealed,
        status: 'unassigned', holder: '',
        importedAt: now, importedBy: OathTokens.text(s.actor),
        protection: opened.protection,
        assignedAt: '', assignedBy: '', assignedVia: '', retiredAt: ''
      };
      inventory.set(key, row);
      imported.push(this.view(key, row));
    }
    this.recordAudit('oath-token.import', s.actor, '', 'A PSKC seed file ' +
      'was imported: ' + imported.length + ' token(s), ' + skipped.length +
      ' skipped', { via: s.via || '', protection: opened.protection,
                    imported: imported.map(function (r: Json): string {
                      return r.key;
                    }),
                    skipped: skipped.length });
    log.info('oath tokens: a PSKC seed file was imported: ' +
             imported.length + ' token(s), ' + skipped.length + ' skipped.');
    log.debug("Leaving OathTokens.importPskc().");
    return { ok: true, protection: opened.protection, imported: imported,
             // Each needs its maker named (#3195, `nameMaker()`).
             noMaker: imported.filter(function (r: Json): boolean {
               return !r.vendor;
             }).map(function (r: Json): string {
               return r.key;
             }),
             skipped: skipped.map(function (r: Json): Json {
               return { index: r.index, serial: r.serial, keyId: r.keyId,
                        errorCode: r.errorCode || '', why: r.why };
             }) };
  }

  // Whether this names a maker: something is left of it as the register
  // keys one, and it is not the register's word for none.
  private static isMaker(name: string): boolean {
    helpers.log.debug("Entering OathTokens.isMaker().");
    helpers.log.debug("Leaving OathTokens.isMaker().");
    return !!require('./hardware_tokens').HardwareTokens.makerOf(name);
  }

  private notAMaker(): Json {
    const { log } = this.deps;
    log.debug("Entering OathTokens.notAMaker().");
    log.debug("Leaving OathTokens.notAMaker().");
    return this.refuse('STS-OATH-0052', 'manufacturer must be the name of ' +
      'the token\'s maker, with a letter or a digit in it.');
  }

  // The same key of the same device already here under another spelling of
  // its maker or its serial (#3195), or null.
  private async sameKey(vendor: string, serial: string, keyId: string):
      Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.sameKey().");
    const makerOf = function (name: unknown): string {
      return require('./hardware_tokens').HardwareTokens.makerOf(name);
    };
    const id = OathTokens.text(keyId);
    const found = (await this.rowsBySerial(OathTokens.text(serial))).filter(
      function (r: Json): boolean {
        return String(r.value.keyId || '') === id &&
          makerOf(r.value.vendor) === makerOf(vendor);
      })[0];
    log.debug("Leaving OathTokens.sameKey(). " + !!found);
    return found ? found.value : null;
  }

  // -------------------------------------------------------------------------
  // THE MAKER OF A TOKEN WHOSE FILE NAMED NONE (#3195). Its key stays, which
  // its secret is bound to. Only an unassigned one: the register has a
  // record of an assigned one, which `hardware_tokens.merge()` joins to the
  // device's own.
  // -------------------------------------------------------------------------
  /**
   * Names the maker of an unassigned token whose seed file named none.
   *
   * @param spec - `{ key, manufacturer, actor, via }`
   * @returns a promise of `{ ok, token, others }`, `others` the hardware
   *   tokens with the same number that are not that maker's, or a refusal
   */
  async nameMaker(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.nameMaker().");
    const s = spec || {};
    const key = String(s.key || '');
    const maker = OathTokens.text(s.manufacturer);
    const read = await this.rowOf(key);
    if (!read) {
      log.debug("Leaving OathTokens.nameMaker(). No token.");
      return this.refuse('STS-OATH-0040', 'No token "' +
        OathTokens.text(key) + '" is in this realm\'s inventory.');
    }
    if (!OathTokens.isMaker(maker)) {
      log.debug("Leaving OathTokens.nameMaker(). No name.");
      return this.notAMaker();
    }
    if (read.vendor) {
      log.debug("Leaving OathTokens.nameMaker(). Named.");
      return this.refuse('STS-OATH-0053', 'Token ' + key + ' already names ' +
        'its maker, ' + String(read.vendor) + '.');
    }
    const other = await this.sameKey(maker, read.serial, read.keyId);
    if (other) {
      log.debug("Leaving OathTokens.nameMaker(). Known.");
      return this.refuse('STS-OATH-0053', 'Token ' + String(other.key) +
        ' is already in the inventory with that maker, serial number and ' +
        'key id. Remove one of the two.');
    }
    const others: string[] = await this.deps.loadHardwareTokens()
      .othersOfNumber({ vendor: maker, serial: read.serial });
    // The assignment's own claim, so neither writes over the other.
    const taken = await this.deps.loadClaims().claim({ scope: ASSIGN_SCOPE,
      value: key + ' ' + String(read.importedAt || ''),
      ttlMs: ASSIGN_TTL_MS });
    const row = taken && taken.ok ? await this.rowOf(key) : null;
    if (!row || row.status !== 'unassigned') {
      if (taken && taken.ok) {
        await this.deps.loadClaims().release(taken.handle);
      }
      log.debug("Leaving OathTokens.nameMaker(). Not unassigned.");
      return this.refuse('STS-OATH-0041', 'Token ' + key + ' is not waiting ' +
        'to be assigned. Name the maker on its hardware token instead.');
    }
    const next = Object.assign({}, row, { vendor: maker });
    this.put(key, next);
    await this.deps.loadClaims().release(taken.handle);
    this.recordAudit('oath-token.name-maker', s.actor, '', 'The maker of ' +
      'OATH token ' + key + ' was named: ' + maker,
      { key: key, manufacturer: maker, others: others, via: s.via || '' });
    log.debug("Leaving OathTokens.nameMaker(). Named now.");
    return { ok: true, token: this.view(key, next), others: others };
  }

  // Whether this device was reported lost and an administrator released it.
  private async unblocked(vendor: string, serial: string): Promise<boolean> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.unblocked().");
    const out = await this.deps.loadHardwareTokens().wasUnblocked(vendor,
                                                                  serial);
    log.debug("Leaving OathTokens.unblocked(). " + out);
    return out;
  }

  // A row this process does not hold may still be in the store (on demand):
  // `warm()` reads it in, then the Map answers.
  private async rowOf(key: string): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.rowOf().");
    const k = String(key || '');
    if (!inventory.get(k)) {
      try {
        await inventory.warm([k]);
      } catch (e) {
        log.debug("Caught in OathTokens.rowOf(): " + ((e && e.message) || e));
        // The store cannot be asked: what this process holds decides.
      }
    }
    const row = inventory.get(k) || null;
    log.debug("Leaving OathTokens.rowOf(). " + !!row);
    return row;
  }

  private async rowsBySerial(serial: string): Promise<Json[]> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.rowsBySerial().");
    let rows: Json[] = [];
    const asked = serial.toLowerCase();
    // Without its case (#3195); as written and in capitals too, for a row
    // an earlier release wrote. One it wrote in both cases is found only as
    // written, as it was there: nothing reads those rows again, and the
    // register and the blocks still refuse such a token when it is assigned.
    for (const one of new Set([asked, serial, serial.toUpperCase()])) {
      try {
        rows = rows.concat(await inventory.lookupEntriesAsync('s:' + one));
      } catch (e) {
        log.debug("Caught in OathTokens.rowsBySerial(): " +
                  ((e && e.message) || e));
        // The read pool cannot be asked: what this process holds.
        rows = rows.concat(inventory.lookup('s:' + one).map(
          function (k: Json): Json {
            return { key: k, value: inventory.get(k) };
          }));
      }
    }
    const seen: Record<string, boolean> = {};
    const out = rows.filter(function (r: Json): boolean {
      const ok = !!(r && r.value &&
                    String(r.value.serial).toLowerCase() === asked &&
                    !seen[String(r.key)]);
      seen[String(r && r.key)] = true;
      return ok;
    });
    log.debug("Leaving OathTokens.rowsBySerial(). " + out.length);
    return out;
  }

  // -------------------------------------------------------------------------
  // ASSIGNMENT: the one writer of a person's imported credential. `spec`:
  // { key, username, actor, via, counter?, lastCounter? } — the two counters
  // set by a claim, whose code is then spent.
  // -------------------------------------------------------------------------
  /**
   * Assigns an unassigned token to a person: their credential of its kind,
   * the register's `pskc-import` evidence, the row's secret dropped.
   *
   * @param spec - the token, the person, who and through which door
   * @returns a promise of `{ ok, token }`, or a refusal
   */
  async assign(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.assign().");
    const s = spec || {};
    const key = String(s.key || '');
    const username = String(s.username || '').trim();
    let row = await this.rowOf(key);
    if (!row) {
      log.debug("Leaving OathTokens.assign(). No token.");
      return this.refuse('STS-OATH-0040', 'No token "' +
        OathTokens.text(key) + '" is in this realm\'s inventory.');
    }
    if (row.status !== 'unassigned') {
      log.debug("Leaving OathTokens.assign(). Not unassigned.");
      return this.refuse('STS-OATH-0041', 'Token ' + key + ' is ' +
        String(row.status) + (row.status === 'assigned'
          ? ' to ' + (this.nameOfHolder(row.holder) || 'somebody') : '') +
        ', so it cannot be assigned.');
    }
    const holder = this.holderOf(username);
    if (!holder) {
      log.debug("Leaving OathTokens.assign(). No person.");
      return this.refuse('STS-OATH-0042', 'There is nobody called "' +
        OathTokens.text(username) + '" in this realm\'s directory.');
    }
    const lib = row.kind === 'totp' ? this.deps.loadTotp()
                                    : this.deps.loadHotp();
    if (!lib.offered()) {
      log.debug("Leaving OathTokens.assign(). The policy has it off.");
      return this.refuse('STS-OATH-0044', 'The authentication policy has ' +
        (row.kind === 'totp' ? 'authenticator apps (totp)'
                             : 'one-time code tokens (hotp)') + ' off, so ' +
        'this token cannot be given to anybody.');
    }
    // A TOKEN REPORTED LOST OR STOLEN (#3147) is given to nobody until an
    // administrator unblocks it.
    const refusedDevice = this.deps.loadDeviceBlocks().refusalFor({
      vendor: row.vendor || 'unknown', serial: row.serial });
    if (refusedDevice) {
      log.debug("Leaving OathTokens.assign(). A blocked device.");
      return refusedDevice;
    }
    // AND ONE WHOSE MAKER NOBODY NAMED, where its number is on a device it
    // may be (#3195).
    const unnamed = await this.deps.loadHardwareTokens().unnamedRefusalFor({
      username: username, vendor: row.vendor || 'unknown',
      serial: row.serial });
    if (unnamed) {
      log.debug("Leaving OathTokens.assign(). No maker.");
      return unnamed;
    }
    const secret = this.openSecret(row);
    if (!secret) {
      log.error(this.deps.errorCodes.tag('STS-OATH-0045') + 'oath tokens: ' +
                'the secret of ' + key + ' will not open under this ' +
                'process\'s key-encryption key.');
      log.debug("Leaving OathTokens.assign(). The secret will not open.");
      return this.refuse('STS-OATH-0045', 'The token\'s secret cannot be ' +
        'read by this service, so it cannot be assigned.');
    }
    // THE ROW IS TAKEN BY COMPARE-AND-SET FIRST (the #1955 review): a claim
    // in the store, once for the cluster, before anything is installed, so
    // two assignments — two administrators, an administrator and a claim,
    // two nodes — cannot both install the token's secret on two people. The
    // row's `unassigned` above was a read; this is the write that decides.
    // A loser is told the token is taken; a winner that fails to install
    // releases the claim so the token can be assigned again.
    // THE CLAIM IS ON THIS IMPORT OF THE TOKEN (#3147), not on its key
    // alone: a claim outlives its assignment by a day, so a token unblocked,
    // or removed, and imported again was refused as "being assigned" until
    // then. Within one import it is still won once.
    const taken = await this.deps.loadClaims().claim({
      scope: ASSIGN_SCOPE,
      value: key + ' ' + String(row.importedAt || ''),
      ttlMs: ASSIGN_TTL_MS });
    if (!taken || !taken.ok) {
      const store = !!taken && taken.reason === 'store';
      log.debug("Leaving OathTokens.assign(). " +
                (store ? 'No store.' : 'Taken by another assignment.'));
      return store
        ? this.refuse('STS-OATH-0006', 'The token could not be reserved ' +
            'just now. Try again.')
        : this.refuse('STS-OATH-0041', 'Token ' + key + ' is being ' +
            'assigned to somebody else, so it cannot be assigned.');
    }
    const fresh = await this.rowOf(key);
    if (!fresh || fresh.status !== 'unassigned') {
      log.debug("Leaving OathTokens.assign(). Assigned since the read.");
      return this.refuse('STS-OATH-0041', 'Token ' + key + ' was assigned ' +
        'by another request just now, so it cannot be assigned.');
    }
    // As it is now: its maker may have been named since the read.
    row = fresh;
    const putBack = this.deps.loadCredentials().codeCredentialCopy(
      username, row.kind, key);
    const installed = await this.deps.loadCredentials().installImportedOath(
      username, { key: key, kind: row.kind, secret: secret,
                  algorithm: row.algorithm, digits: row.digits,
                  counter: s.counter === undefined ? row.counter : s.counter,
                  lastCounter: s.lastCounter, period: row.period,
                  vendor: row.vendor, serial: row.serial, model: row.model,
                  // A claim's code must be the one that is spent: a store
                  // already past it means another request spent it.
                  claim: s.via === 'claim' });
    if (!installed || !installed.ok) {
      try {
        await this.deps.loadClaims().release(taken.handle);
      } catch (e) {
        log.debug("Caught in OathTokens.assign(): " + ((e && e.message) || e));
        // The reservation expires on its own (ASSIGN_TTL_MS).
      }
      log.debug("Leaving OathTokens.assign(). Not installed.");
      return installed;
    }
    const tokens = this.deps.loadHardwareTokens();
    const recorded = await tokens.underDevice({ username: username,
      vendor: row.vendor || 'unknown', serial: row.serial },
                                              function (): Json {
      return tokens.recordAttested({
        username: username, vendor: row.vendor || 'unknown',
        serial: row.serial, model: row.model,
        credential: { kind: row.kind, ref: key,
                      label: (row.kind === 'hotp' ? 'HOTP' : 'TOTP') +
                             ' key ' + (row.keyId || '1') },
        evidence: { source: 'pskc-import', keyId: row.keyId,
                    detail: 'imported ' + String(row.importedAt || '') },
        actor: s.actor || username, via: s.via || '' });
    });
    const blocks = this.deps.loadDeviceBlocks();
    const since = blocks.DeviceBlocks.isRefusal(recorded) ? recorded
      : blocks.refusalFor({ vendor: row.vendor || 'unknown',
                            serial: row.serial });
    if (since) {
      // REPORTED LOST WHILE IT WAS BEING ASSIGNED (#3147): taken back off
      // the person, who has what they had before, and the row left
      // unassigned for when it is unblocked. The former token comes back
      // even where its own device cannot be told of (STS-HWTOKEN-0019), and
      // not as `openpgp_keys.ts`'s `putBack()` does: `lostTokenRefusal()`
      // (`credentials.ts`: `hotpPrepare()`, `totpPrepare()`) asks at every
      // sign-in and refuses until it can be told.
      if (!putBack()) {
        log.error(this.deps.errorCodes.tag('STS-OATH-0011') + 'oath tokens: ' +
                  'the refused token ' + key + ' could not be taken back ' +
                  'off ' + username + '. Its device refuses it at a sign-in.');
      }
      await this.deps.loadClaims().release(taken.handle);
      log.debug("Leaving OathTokens.assign(). Blocked since.");
      return since;
    }
    if (!recorded || !recorded.ok) {
      // The credential stands, as a QR-enrolled one would: without the
      // register row it simply earns no `hwk`. Logged under the register's
      // own code.
      log.warn('oath tokens: token ' + key + ' was assigned to ' + username +
               ' and the hardware token register did not record it (' +
               String((recorded && recorded.error) || 'no answer') + ').');
    }
    const next = Object.assign({}, row, {
      status: 'assigned', holder: holder, secret: '', sealed: false,
      assignedAt: this.nowIso(), assignedBy: OathTokens.text(s.actor),
      assignedVia: OathTokens.text(s.via) });
    this.put(key, next);
    this.recordAudit('oath-token.assign', s.actor || username, username,
      'OATH token ' + key + ' was ' + (s.via === 'claim' ? 'claimed by '
                                                          : 'assigned to ') +
      username, { key: key, kind: row.kind, via: s.via || '' });
    log.info('oath tokens: ' + key + ' was ' + (s.via === 'claim'
      ? 'claimed by ' : 'assigned to ') + username + '.');
    log.debug("Leaving OathTokens.assign(). Assigned.");
    return { ok: true, token: this.view(key, next) };
  }

  // -------------------------------------------------------------------------
  // THE CLAIM: a serial and a code the token shows now. Every unassigned
  // token of that serial is tried (a device may carry two keys, the way a
  // YubiKey has two OTP slots), and the first whose code matches is
  // assigned with that code SPENT — an HOTP token's counter past it, a TOTP
  // token's step recorded. A wrong serial and a wrong code are one refusal,
  // so a claim cannot be used to learn which serials are in stock. The door
  // throttles it (`websecurity.attemptShared('mfa-code')`).
  // -------------------------------------------------------------------------
  /**
   * A person claims an unassigned token by its serial and a current code.
   *
   * @param spec - `{ username, serial, code }`
   * @returns a promise of `{ ok, token }`, or a refusal
   */
  async claim(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.claim().");
    const s = spec || {};
    const username = String(s.username || '').trim();
    const serial = OathTokens.text(s.serial).replace(/\s+/g, '');
    if (!serial || !username) {
      log.debug("Leaving OathTokens.claim(). Nothing given.");
      return this.noClaim();
    }
    const rows = (await this.rowsBySerial(serial)).filter(function (r: Json) {
      return r.value.status === 'unassigned';
    });
    for (const r of rows) {
      const row = r.value;
      const secret = this.openSecret(row);
      if (!secret) {
        continue;
      }
      const record = { secret: secret, digits: row.digits,
                       algorithm: row.algorithm, counter: row.counter,
                       period: row.period };
      const verdict = row.kind === 'totp'
        ? this.deps.loadTotp().verify(record, s.code)
        : this.deps.loadHotp().verify(record, s.code);
      if (!verdict.ok) {
        continue;
      }
      const out = await this.assign({
        key: String(r.key), username: username, actor: username,
        via: 'claim',
        counter: row.kind === 'hotp' ? verdict.next : undefined,
        lastCounter: row.kind === 'totp' ? verdict.counter : undefined });
      log.debug("Leaving OathTokens.claim(). " + (out.ok ? 'Claimed.'
                                                         : 'Refused.'));
      return out;
    }
    this.recordAudit('oath-token.claim', username, username, 'A claim of ' +
      'an OATH token was refused', { serial: serial }, 'STS-OATH-0043');
    log.debug("Leaving OathTokens.claim(). No match.");
    return this.noClaim();
  }

  // ONE refusal for a wrong serial and a wrong code (the claim's header).
  private noClaim(): Json {
    const { log } = this.deps;
    log.debug("Entering OathTokens.noClaim().");
    log.debug("Leaving OathTokens.noClaim().");
    return this.refuse('STS-OATH-0043', 'No token waiting to be claimed ' +
      'has that serial and shows that code. Check the serial on the token, ' +
      'and press it (or wait) for a new code.');
  }

  /**
   * Removes an unassigned token (a mistaken import); an assigned one is
   * retired by reporting its hardware token lost instead.
   *
   * @param spec - `{ key, actor, via }`
   * @returns a promise of `{ ok, key }`, or a refusal
   */
  async remove(spec: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.remove().");
    const s = spec || {};
    const key = String(s.key || '');
    const row = await this.rowOf(key);
    if (!row) {
      log.debug("Leaving OathTokens.remove(). No token.");
      return this.refuse('STS-OATH-0040', 'No token "' +
        OathTokens.text(key) + '" is in this realm\'s inventory.');
    }
    if (row.status === 'assigned') {
      log.debug("Leaving OathTokens.remove(). Assigned.");
      return this.refuse('STS-OATH-0049', 'Token ' + key + ' is assigned. ' +
        'Report its hardware token lost to retire it.');
    }
    inventory.delete(key);
    this.recordAudit('oath-token.remove', s.actor, '', 'OATH token ' + key +
      ' was removed from the inventory', { key: key, via: s.via || '' });
    log.debug("Leaving OathTokens.remove(). Removed.");
    return { ok: true, key: key };
  }

  /**
   * Tells the account signals that a token's credential was retired with
   * its lost token (#2163): CAEP credential-change, and the person's mail,
   * which `hardware_tokens.markLost()` gathers into one notice. Required at
   * the moment of use, as `mail_factor.ts` does; never throws.
   *
   * @param username - the holder
   * @param typeName - the account signals' credential-type constant's name
   * @param ref - the token's key or serial
   * @param ctx - the retirement's `{ initiatingEntity, via, actor }`
   */
  static toldRetired(username: string, typeName: string, ref: string,
                     ctx: Json): void {
    helpers.log.debug("Entering OathTokens.toldRetired(). " + typeName);
    try {
      const signals = require('../ssf/account_signals');
      signals.credentialChanged({ username: username,
        credentialType: signals[typeName], changeType: 'delete',
        initiatingEntity: ctx && ctx.initiatingEntity === 'admin'
          ? 'admin' : 'user',
        via: String((ctx && ctx.via) || ''),
        reasonAdmin: 'Token ' + ref + ' of ' + username + ' was reported ' +
                     'lost by ' + String((ctx && ctx.actor) || 'someone') +
                     ', and its credential was retired.',
        reasonUser: 'A token of yours was reported lost, and its ' +
                    'credential was removed.' });
    } catch (e) {
      helpers.log.debug("Caught in OathTokens.toldRetired(): " +
                        ((e && e.message) || e));
      // The credential is retired whether or not anybody is told.
    }
    helpers.log.debug("Leaving OathTokens.toldRetired().");
  }

  // The lost-key retirer of one kind (header): the person's credential goes
  // only if it is still this token's.
  private async retire(kind: string, c: Json, ctx: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.retire(). " + kind);
    const key = String((c && c.ref) || '');
    const username = String((ctx && ctx.username) || '');
    const credentials = this.deps.loadCredentials();
    let removed: Json = { ok: true, already: true };
    if (kind === 'hotp') {
      const held = credentials.mechanismsFor(username).hotpDetail;
      if (held && held.token === key) {
        removed = credentials.removeHotp(username, { onlyToken: key });
      }
    } else {
      const record = credentials.totpOf(username);
      if (record && !record.unusable && record.token === key) {
        removed = credentials.removeTotp(username);
      }
    }
    if (removed && removed.ok && !removed.already) {
      OathTokens.toldRetired(username, kind === 'hotp'
        ? 'HOTP_CREDENTIAL_TYPE' : 'TOTP_CREDENTIAL_TYPE', key, ctx);
    }
    const row = await this.rowOf(key);
    if (row) {
      this.put(key, Object.assign({}, row, {
        status: 'retired', secret: '', sealed: false,
        retiredAt: this.nowIso() }));
    }
    if (!removed || !removed.ok) {
      log.debug("Leaving OathTokens.retire(). Not removed.");
      return { ok: false, errorCode: 'STS-OATH-0047',
               why: String(((removed && removed.errors) || ['not removed'])[0])
      };
    }
    log.debug("Leaving OathTokens.retire(). Retired.");
    return { ok: true };
  }

  // -------------------------------------------------------------------------
  // THE LIST, PAGED: P1's register's shape. `q` is a serial (exact) or a
  // username (that person's tokens).
  // -------------------------------------------------------------------------
  /**
   * A page of the realm's OATH token inventory.
   *
   * @param opts - `offset`, `limit`, `status`, `q`
   * @returns a promise of `{ ok, tokens, total, offset, limit, capped }`
   */
  async list(opts?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.list().");
    const o = opts || {};
    const limit = Math.max(1, Math.min(MAX_PAGE, Number(o.limit) || 25));
    const offset = Math.max(0, Number(o.offset) || 0);
    const status = STATUSES.indexOf(String(o.status || '')) >= 0
      ? String(o.status) : '';
    const q = OathTokens.text(o.q);
    let rows: Json[] = [];
    let capped = false;
    let total: number | null = null;
    if (q) {
      const bySerial = await this.rowsBySerial(q);
      const holder = this.holderOf(q);
      let byHolder: Json[] = [];
      if (holder) {
        try {
          byHolder = await inventory.lookupEntriesAsync('h:' + holder);
        } catch (e) {
          log.debug("Caught in OathTokens.list(): " + ((e && e.message) || e));
          byHolder = inventory.lookup('h:' + holder).map(function (k: Json) {
            return { key: k, value: inventory.get(k) };
          });
        }
      }
      const seen: Record<string, boolean> = {};
      rows = bySerial.concat(byHolder).filter(function (r: Json): boolean {
        const ok = !!(r && r.value) && !seen[String(r.key)];
        seen[String(r && r.key)] = true;
        return ok;
      }).map((r: Json) => {
        return this.view(String(r.key), r.value);
      });
    } else if (inventory.onDemandLive()) {
      const newest = await inventory.newestAsync(NEWEST_CAP);
      rows = (newest || []).map((r: Json) => {
        return this.view(String(r.key), r.value);
      });
      total = await inventory.countAsync();
      capped = total !== null && total > rows.length;
    } else {
      inventory.forEach((value: Json, key: Json) => {
        rows.push(this.view(String(key), value));
      });
      rows.sort(function (a: Json, b: Json): number {
        return String(b.importedAt).localeCompare(String(a.importedAt));
      });
    }
    if (status) {
      rows = rows.filter(function (r) {
        return r.status === status;
      });
    }
    log.debug("Leaving OathTokens.list(). " + rows.length + " row(s).");
    return { ok: true, tokens: rows.slice(offset, offset + limit),
             total: total !== null && !status && !q ? total : rows.length,
             offset: offset, limit: limit, capped: capped };
  }

  // What a page draws: never the secret, never the file's key.
  private view(key: string, row: Json): Json {
    const { log } = this.deps;
    log.debug("Entering OathTokens.view().");
    const r = row || {};
    const out = {
      key: key, kind: String(r.kind || ''), vendor: String(r.vendor || ''),
      serial: String(r.serial || ''), model: String(r.model || ''),
      keyId: String(r.keyId || ''), issuer: String(r.issuer || ''),
      digits: Number(r.digits || 0), algorithm: String(r.algorithm || ''),
      period: r.kind === 'totp' ? Number(r.period || 30) : 0,
      status: String(r.status || 'unassigned'),
      holder: this.nameOfHolder(String(r.holder || '')),
      importedAt: String(r.importedAt || ''),
      importedBy: String(r.importedBy || ''),
      protection: String(r.protection || ''),
      assignedAt: String(r.assignedAt || ''),
      assignedVia: String(r.assignedVia || ''),
      retiredAt: String(r.retiredAt || '')
    };
    log.debug("Leaving OathTokens.view().");
    return out;
  }

  /**
   * Clears the ambient realm's inventory; for tests only.
   */
  forgetForTests(): void {
    const { log } = this.deps;
    log.debug("Entering OathTokens.forgetForTests().");
    inventory.clear();
    log.debug("Leaving OathTokens.forgetForTests().");
  }

  // -------------------------------------------------------------------------
  // AN ASSIGNED TOKEN ON ITS HOLDER'S ENTRY (#2051, `common/token_entries.ts`):
  // the entry's `stsOathToken` is the master once the token is assigned, and
  // this row its index. An unassigned row has no person, so it is the
  // staging inventory and holds the sealed secret until then.
  // -------------------------------------------------------------------------

  /**
   * A row's value of `stsOathToken`: what the inventory knows of the token,
   * never its secret.
   *
   * @param key - the inventory key
   * @param row - the inventory row
   * @returns the value
   */
  static entryValueOf(key: string, row: Json): Json {
    helpers.log.debug("Entering OathTokens.entryValueOf().");
    const r = row || {};
    const value: Json = {
      key: String(key), kind: String(r.kind || ''),
      vendor: String(r.vendor || ''), serial: String(r.serial || ''),
      model: String(r.model || ''), keyId: String(r.keyId || ''),
      issuer: String(r.issuer || ''), status: String(r.status || ''),
      importedAt: String(r.importedAt || ''),
      assignedAt: String(r.assignedAt || ''),
      assignedBy: String(r.assignedBy || ''),
      assignedVia: String(r.assignedVia || ''),
      retiredAt: String(r.retiredAt || '')
    };
    helpers.log.debug("Leaving OathTokens.entryValueOf().");
    return value;
  }

  // THE ENTRY FIRST, THEN THE INDEX (above): a row with a holder is
  // written onto their entry, and marked pending where it could not be.
  private put(key: string, row: Json): void {
    const { log } = this.deps;
    log.debug("Entering OathTokens.put().");
    const entries = require('./token_entries');
    const state = row.holder
      ? entries.project('urn:uuid:' + String(row.holder),
                        entries.ATTRIBUTES.oath, key,
                        OathTokens.entryValueOf(key, row))
      : 'done';
    const next = Object.assign({}, row);
    if (state === 'failed') {
      next.entrySync = 'pending';
    } else {
      delete next.entrySync;
    }
    inventory.set(key, next);
    log.debug("Leaving OathTokens.put(). " + state);
  }

  /**
   * The entries job's part: every pending row written again, and with
   * `backfill` every row with a holder, in the ambient realm.
   *
   * @param opts - `{ backfill }`
   * @returns a promise of `{ ok, written, pending }`
   */
  async syncEntries(opts?: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.syncEntries().");
    const rows: Json[] = [];
    if (opts && opts.backfill) {
      await inventory.scanAsync(function (value: Json, key: unknown) {
        if (value && value.holder) {
          rows.push({ key: String(key), value: value });
        }
      });
    } else {
      rows.push.apply(rows, await inventory.lookupEntriesAsync('e:pending'));
    }
    const entries = require('./token_entries');
    let written = 0;
    let pending = 0;
    for (const one of rows) {
      if (!one || !one.value || !one.value.holder) {
        continue;
      }
      const state = await entries.projectAsync(
        'urn:uuid:' + String(one.value.holder), entries.ATTRIBUTES.oath,
        String(one.key), OathTokens.entryValueOf(String(one.key), one.value));
      const failed = state === 'failed';
      if (failed) {
        pending += 1;
      } else {
        written += 1;
      }
      if (failed !== (one.value.entrySync === 'pending')) {
        const next = Object.assign({}, one.value);
        if (failed) {
          next.entrySync = 'pending';
        } else {
          delete next.entrySync;
        }
        inventory.set(String(one.key), next);
      }
    }
    log.debug("Leaving OathTokens.syncEntries(). " + written + "/" +
              pending);
    return { ok: true, written: written, pending: pending };
  }

  /**
   * What the inventory holds for one person's value of a token (the entry
   * observer's check, `token_entries.ts`), or null.
   *
   * @param key - the inventory key
   * @param change - the observer's change (`subject` the person)
   * @returns a promise of the value, or null
   */
  async entryValueFor(key: string, change: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.entryValueFor().");
    const person = String((change && change.subject) || '')
      .replace(/^urn:uuid:/i, '');
    const row = await this.rowOf(String(key));
    log.debug("Leaving OathTokens.entryValueFor().");
    return row && person && String(row.holder || '') === person
      ? OathTokens.entryValueOf(String(key), row) : null;
  }

  /**
   * A token's value removed from its holder's entry by another door (the
   * entry observer): the entry is the master, so the token is RETIRED — its
   * credential removed when it is still this token's, as a lost report
   * would — and the row no longer names a holder. The entry first: it is
   * kept off, then the row is written.
   *
   * @param key - the inventory key
   * @param change - the observer's change
   * @returns a promise of `{ ok, changed }`
   */
  async entryRemoved(key: string, change: Json): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.entryRemoved().");
    const c = change || {};
    const person = String(c.subject || '').replace(/^urn:uuid:/i, '');
    const row = await this.rowOf(String(key));
    if (!row || !person || String(row.holder || '') !== person) {
      log.debug("Leaving OathTokens.entryRemoved(). Not theirs.");
      return { ok: true, changed: false };
    }
    if (row.status === 'assigned') {
      await this.retire(String(row.kind || ''), { ref: String(key) },
                        { username: String(c.username || '') });
    }
    const entries = require('./token_entries');
    entries.project(String(c.subject), entries.ATTRIBUTES.oath, String(key),
                    null);
    const fresh = (await this.rowOf(String(key))) || row;
    const next = Object.assign({}, fresh, {
      status: 'retired', holder: '', retiredFrom: person,
      retiredAt: String(fresh.retiredAt || this.nowIso()) });
    delete next.entrySync;
    inventory.set(String(key), next);
    this.recordAudit('oath-token.retire', String(c.actor || c.door ||
      'directory'), String(c.username || ''), 'OATH token ' + key + ' was ' +
      'retired: it was removed from the entry of ' + String(c.username || ''),
      { key: String(key), door: String(c.door || '') });
    log.debug("Leaving OathTokens.entryRemoved(). Retired.");
    return { ok: true, changed: true };
  }

  /**
   * The inventory's assigned and retired rows rebuilt from the entries,
   * which are the master; a row the entries name and the inventory lost is
   * made again, without a secret.
   *
   * @returns a promise of `{ ok, rebuilt }`
   */
  async rebuildFromEntries(): Promise<Json> {
    const { log } = this.deps;
    log.debug("Entering OathTokens.rebuildFromEntries().");
    const entries = require('./token_entries');
    const holders = await entries.holdersOf(entries.ATTRIBUTES.oath);
    let rebuilt = 0;
    for (const person of holders) {
      const holder = this.holderOf(person.username);
      for (const value of person.values || []) {
        const key = String((value && value.key) || '');
        if (!key || !holder) {
          continue;
        }
        const held = (await this.rowOf(key)) || {};
        const next = Object.assign({}, held, {
          key: key, kind: value.kind, vendor: value.vendor,
          serial: value.serial, model: value.model, keyId: value.keyId,
          issuer: value.issuer, status: value.status, holder: holder,
          importedAt: value.importedAt, assignedAt: value.assignedAt,
          assignedBy: value.assignedBy, assignedVia: value.assignedVia,
          retiredAt: value.retiredAt, secret: '', sealed: false });
        delete next.entrySync;
        const before = Object.assign({}, held);
        delete before.entrySync;
        if (entries.stored(before) !== entries.stored(next)) {
          inventory.set(key, next);
          rebuilt += 1;
        }
      }
    }
    log.debug("Leaving OathTokens.rebuildFromEntries(). " + rebuilt);
    return { ok: true, rebuilt: rebuilt };
  }
}

const slot = new InstanceSlot<OathTokens>(
  'common/oath_tokens',
  () => new OathTokens(OathTokens.defaultDeps()),
  OathTokens.wire,
  helpers.log);

slot.buildNowUnlessDeferred();

/**
 * The OATH token inventory (#1955 P4). A library (rule 3).
 * @namespace
 */
export = {
  OathTokens: OathTokens,
  STATUSES: STATUSES,
  KINDS: KINDS,
  installInstance: (instance: OathTokens): void => slot.install(instance),
  instanceOrigin: (): string => slot.origin(),
  importPskc: slot.forward('importPskc'),
  assign: slot.forward('assign'),
  nameMaker: slot.forward('nameMaker'),
  claim: slot.forward('claim'),
  remove: slot.forward('remove'),
  list: slot.forward('list'),
  entryValueOf: OathTokens.entryValueOf,
  syncEntries: slot.forward('syncEntries'),
  rebuildFromEntries: slot.forward('rebuildFromEntries'),
  entryValueFor: slot.forward('entryValueFor'),
  entryRemoved: slot.forward('entryRemoved'),
  forgetForTests: slot.forward('forgetForTests')
};
