// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: localized_descriptions.js
//
// ===========================================================================
// A TRANSLATION IS A VALUE ON THE ENTRY, AND THE PAGE PICKS (#1329).
//
// The consent screen, the sign-in pages and GNAP's approval page redraw
// from the view they already hold. The view therefore carries every
// translation, and the browser chooses. What is here is the part no
// request can be asked to show:
//
//   * the grammar, including a tag canonicalised so `fr-fr` and `fr-FR`
//     are one value, and a sentence that refuses an operator error code
//     without quoting it;
//   * which list a reader keeps — a permission's own rows and never the
//     catalog, a declared scope merged with the six built-in sentences,
//     an access type from the application that was asked for;
//   * a value an `ldapmodify` wrote that does not parse, or that carries
//     a code, which a reader skips and a remove still takes off.
//
// The wire — a registration echoed, the sign-in and consent views, and
// `img-src` naming every logo origin — is
// `tests/protocol/sts_localized_metadata.js`.
// ===========================================================================

delete process.env.CONFIG_FILE;

const applications = require('../common/applications');
const errorCodes = require('../common/error_codes');
const LocalizedText = require('../common/localized_text');
const WebLocalized = require('../common/web_localized');

const log = require('bunyan').createLogger({ name: 'localized-descriptions',
  level: process.env.LOG_LEVEL || 'info' });

const CODE = /STS-[A-Z]+-[0-9]{4}/;

function page(locale, chain) {
  log.debug("Entering page().");
  log.debug("Leaving page().");
  return { negotiated: { locale: locale, chain: chain } };
}

function tagText(rows, tag) {
  log.debug("Entering tagText().");
  const found = (rows || []).filter(function (row) {
    return row && row.tag === tag;
  })[0];
  log.debug("Leaving tagText().");
  return found ? String(found.text || found.uri || '') : '';
}

function entry(identifier, attributes) {
  log.debug("Entering entry().");
  const attrs = {
    objectClass: ['stsApplication'],
    cn: [identifier],
    appIdentifier: [identifier],
    appName: [identifier]
  };
  Object.keys(attributes || {}).forEach(function (name) {
    attrs[name] = attributes[name];
  });
  log.debug("Leaving entry().");
  return {
    dn: 'cn=' + identifier + ',ou=applications',
    origin: 'test', createdAt: '2026-12-01T00:00:00.000Z',
    modifiedAt: '2026-12-01T00:00:00.000Z', operational: [],
    attributes: attrs
  };
}

function install(registry) {
  log.debug("Entering install().");
  applications.setDirectory({
    allApplications: function () {
      log.debug("Entering allApplications().");
      log.debug("Leaving allApplications().");
      return registry;
    },
    readApplication: function (identifier) {
      log.debug("Entering readApplication().");
      const found = registry.filter(function (one) {
        return (one.attributes.appIdentifier || [])[0] === identifier;
      })[0] || null;
      log.debug("Leaving readApplication().");
      return found;
    },
    // The listing freezes the entry it parsed. A write replaces the slot
    // with a new entry rather than assigning onto that frozen object.
    writeApplication: function (identifier, attributes) {
      log.debug("Entering writeApplication().");
      let at = -1;
      registry.forEach(function (one, index) {
        if ((one.attributes.appIdentifier || [])[0] === identifier) {
          at = index;
        }
      });
      if (at < 0) {
        log.debug("Leaving writeApplication(). None.");
        return false;
      }
      registry[at] = {
        dn: registry[at].dn, origin: 'test',
        createdAt: registry[at].createdAt,
        modifiedAt: '2026-12-01T00:00:01.000Z', operational: [],
        attributes: attributes
      };
      log.debug("Leaving writeApplication().");
      return true;
    }
  });
  log.debug("Leaving install().");
}

function run(t) {
  log.debug("Entering run().");
  const beforeDirectory = applications.directoryInstalled();
  try {
    library(t);
    registry(t);
  } finally {
    applications.setDirectory(beforeDirectory);
  }
  log.debug("Leaving run().");
}

function library(t) {
  log.debug("Entering library().");
  t.log.info('the grammar: a tag is canonical, and a code is not quoted');
  t.equal(LocalizedText.descriptionStored(
    'scope openid fr-fr connexion'),
          'scope openid fr-FR connexion',
          'fr-fr is stored as fr-FR, so the two spellings are one value');
  t.equal(LocalizedText.canonicalTag('!!!'), '',
          'a tag Intl refuses is not a language');
  const coded = LocalizedText.descriptionProblem(
    'scope openid en see STS-OAUTH-0001');
  t.equal(coded && coded.code, 'STS-REG-0376',
          'an operator code in a translation is refused');
  t.check(coded && !CODE.test(coded.problem) &&
          coded.problem.indexOf('STS-OAUTH-0001') < 0,
          'and the sentence does not quote the code, so a 400 body ' +
          'cannot send one');
  const badTag = LocalizedText.descriptionProblem(
    'scope openid !!! connexion');
  t.equal(badTag && badTag.problem, '"!!!" is not a language tag.',
          'a tag that is not one is named, and nothing else is guessed');
  const dup = LocalizedText.duplicateDescriptionSentence(
    LocalizedText.parseDescription('scope openid fr-FR one'));
  t.check(dup.indexOf('scope') >= 0 && dup.indexOf('openid') >= 0 &&
          dup.indexOf('fr-FR') >= 0 && !CODE.test(dup),
          'a second translation of the same kind, key and tag names the ' +
          'three tokens');

  const meta = LocalizedText.metadataProblem(
    'client_name de ' + new Array(300).join('x'));
  t.equal(meta && meta.code, 'STS-REG-0377',
          'a language-tagged client_name longer than 256 characters is ' +
          'refused');
  t.check(meta && meta.problem.indexOf('256') >= 0,
          'and the sentence says the limit');
  const httpLogo = LocalizedText.metadataProblem(
    'logo_uri fr http://cdn.example/logo.png');
  t.equal(httpLogo && httpLogo.code, 'STS-REG-0377',
          'a tagged logo that is not https is the same refusal');
  const nameCode = LocalizedText.metadataProblem(
    'client_name ja STS-REG-0001 name');
  t.check(nameCode && nameCode.code === 'STS-REG-0377' &&
          !CODE.test(nameCode.problem),
          'a code in a tagged client_name is refused without being quoted');

  t.equal(LocalizedText.registrationValues({
    'client_name#fr-fr': 'Nom francais',
    'logo_uri#fr': 'https://cdn.fr.example/logo.png'
  }).join('\n'),
          'client_name fr-FR Nom francais\n' +
          'logo_uri fr https://cdn.fr.example/logo.png',
          'a registration\'s member#tag keys are stored as the attribute');
  const both = applications.oidcRegistrationProblem({
    redirect_uris: ['https://rp.example/cb'],
    'client_name#fr': 'Un', 'client_name#FR': 'Deux'
  });
  t.equal(both && both.errorCode, 'STS-REG-0377',
          'client_name#fr and client_name#FR are one language');
  t.check(both && both.description.indexOf('member:') !== 0 &&
          !CODE.test(both.description),
          'the registration sentence is not prefixed and carries no code');

  const skipped = LocalizedText.descriptionRows([
    'scope openid fr connexion',
    'scope openid en STS-REG-0001 leaked',
    'not a translation',
    'permission read fr lire'
  ], 'scope', 'openid');
  t.equal(tagText(skipped, 'fr'), 'connexion',
          'a reader keeps the translation that parses');
  t.equal(skipped.length, 1,
          'and skips a code, a value that is not the grammar, and ' +
          'another kind');

  const merged = LocalizedText.merge(
    [{ tag: 'fr', text: 'admin' }, { tag: 'fr-FR', text: 'connexion' }],
    [{ tag: 'fr', text: 'catalog' }, { tag: 'en', text: 'english' }]);
  t.equal(tagText(merged, 'fr'), 'admin',
          'an administrator\'s tag wins over the same catalog tag');
  t.equal(tagText(merged, 'en'), 'english',
          'and a catalog tag nobody overrode is kept');
  t.equal(tagText(merged, 'fr-FR'), 'connexion',
          'a different tag of the same language stays, because the match ' +
          'is the tag and not the language');

  const catalog = LocalizedText.oidcCatalogRows('openid');
  t.equal(tagText(catalog, 'en'),
          'sign you in and confirm who you are',
          'the English consent catalog is the built-in openid sentence');
  t.equal(tagText(catalog, 'fr'),
          'vous connecter et confirmer qui vous êtes',
          'and each base catalog carries the same key');
  t.equal(tagText(catalog, 'fr-CA'), '',
          'an overlay that omits the key contributes nothing');
  t.equal(catalog.length, 10,
          'the ten base catalogs, and no overlay');
  t.equal(LocalizedText.oidcCatalogRows('custom').length, 0,
          'a scope an application declared has no catalog sentence');

  t.log.info('the page picks a tag in its chain, and does not invent one');
  const french = [{ tag: 'fr-FR', text: 'france' },
                  { tag: 'fr-CA', text: 'quebec' },
                  { tag: 'en', text: 'english' }];
  t.equal(WebLocalized.text(french,
                            page('fr-FR', ['fr-FR', 'fr', 'en'])),
          'france',
          'an exact tag wins before a softer match');
  t.equal(WebLocalized.text([{ tag: 'fr-CA', text: 'quebec' }],
                            page('fr-FR', ['fr-FR'])), '',
          'fr-FR does not pick fr-CA: a different region is not this page');
  t.equal(WebLocalized.text([{ tag: 'en-US', text: 'us' }],
                            page('en', ['en'])), '',
          'a page whose tag is en does not pick en-US');
  t.equal(WebLocalized.text([{ tag: 'en', text: 'english' }],
                            page('fr', ['fr', 'en'])), 'english',
          'the chain falls through to English when that is what it holds');
  t.equal(WebLocalized.uri(
    [{ tag: 'de', uri: 'https://rp.example/de/privacy' }],
    page('de', ['de', 'en'])), 'https://rp.example/de/privacy',
          'a policy URI is picked the same way');
  t.equal(WebLocalized.text(null, page('en', ['en'])), '',
          'nothing stored is nothing shown');
  log.debug("Leaving library().");
}

function registry(t) {
  log.debug("Entering registry().");
  t.log.info('what a reader keeps, from the entry');
  const webapp = entry('webapp1', {
    appAllowedProtocol: ['oauth2', 'oidc'],
    oauthClientId: ['webapp1'],
    oauthLogoUri: ['https://cdn.example/logo.png'],
    oauthLocalizedDescription: [
      'scope openid fr-fr connexion',
      'scope custom fr une portee',
      'not a translation',
      'scope openid fr STS-REG-0001 leaked'
    ],
    oauthLocalizedClientMetadata: [
      'client_name fr-fr Nom francais',
      'logo_uri fr https://cdn.fr.example/logo.png',
      'logo_uri en https://cdn.en.example/logo.png',
      'policy_uri de https://rp.example/de/privacy',
      'client_name ja STS-REG-0001 name'
    ]
  });
  const resource = entry('resource1', {
    appAllowedProtocol: ['oauth2'],
    oauthClientId: ['resource1'],
    oauthPermissionBaseUri: ['https://resource1.example/'],
    oauthPermission: ['read|Read the data'],
    oauthLocalizedDescription: [
      'permission read fr lire les donnees',
      'permission read en read the data',
      'scope openid fr should not be used'
    ]
  });
  const firstType = entry('aaa', {
    oauthAuthorizationDetailsType: [
      JSON.stringify({ type: 'payment', description: 'first text' }),
      '{not json'
    ],
    oauthLocalizedDescription: ['type payment fr premier']
  });
  const preferredType = entry('zzz', {
    oauthClientId: ['zzz-client'],
    oauthAuthorizationDetailsType: [
      JSON.stringify({ type: 'payment', description: '' })
    ],
    oauthLocalizedDescription: ['type payment de Zahlung']
  });
  const nameOnly = entry('name-only', {
    oauthClientId: ['name-only']
  });
  const translatedOnly = entry('translated-only', {
    oauthClientId: ['translated-only'],
    oauthLocalizedClientMetadata: ['client_name fr Seulement']
  });
  const registry = [webapp, resource, firstType, preferredType, nameOnly,
                    translatedOnly];
  install(registry);

  const openid = applications.scopeDescriptions('webapp1', 'openid', null);
  t.equal(tagText(openid, 'fr-FR'), 'connexion',
          'the asking client\'s tag is kept, canonicalised');
  t.equal(tagText(openid, 'en'),
          'sign you in and confirm who you are',
          'and the catalog\'s English sentence is merged in');
  t.equal(tagText(openid, 'fr'),
          'vous connecter et confirmer qui vous êtes',
          'a catalog tag the administrator did not write stays');
  t.check(openid.every(function (row) {
    return !CODE.test(row.text);
  }), 'a value carrying an operator code is not a sentence on the page');
  t.equal(tagText(applications.scopeDescriptions('webapp1', 'custom', null),
                  'fr'), 'une portee',
          'a declared scope has only the translations the client stored');

  const defined = applications.forPermission(
    'https://resource1.example/read');
  const permissionRows = applications.scopeDescriptions(
    'webapp1', 'https://resource1.example/read', defined);
  t.equal(tagText(permissionRows, 'fr'), 'lire les donnees',
          'a permission\'s rows come from the resource that defines it');
  t.equal(permissionRows.length, 2,
          'and the catalog, and the resource\'s scope-kind row, are not ' +
          'mixed in');

  const display = applications.clientDisplayOf('webapp1');
  t.equal(tagText(display && display.names, 'fr-FR'), 'Nom francais',
          'a tagged client_name is a list, with the tag canonical');
  t.check(display && !(display.names || []).some(function (row) {
    return row.tag === 'ja';
  }), 'a tagged name carrying a code is left off the list');
  t.equal((display && display.logos || []).length, 2,
          'each tagged logo is kept');
  t.equal(tagText(display && display.policies, 'de'),
          'https://rp.example/de/privacy',
          'and a tagged policy');
  t.check(display && !display.terms,
          'an empty list is omitted, so an untagged-only display stays ' +
          'the object it was');
  t.equal(display && display.logo, 'https://cdn.example/logo.png',
          'the untagged logo is unchanged');
  const origins = applications.clientDisplayImageOrigins(display);
  t.check(origins.indexOf('https://cdn.example') >= 0 &&
          origins.indexOf('https://cdn.fr.example') >= 0 &&
          origins.indexOf('https://cdn.en.example') >= 0,
          'img-src is named for the untagged logo and every tagged one');
  t.equal(applications.clientDisplayOf('nobody'), null,
          'a client_id nobody registered shows nothing');
  t.equal(applications.clientDisplayOf('name-only'), null,
          'a name alone, with no logo and no translation, shows nothing');
  t.equal(tagText(
    (applications.clientDisplayOf('translated-only') || {}).names, 'fr'),
          'Seulement',
          'a client that registered only a translation is shown');

  const asked = applications.typePresentation('payment', ['zzz-client']);
  t.equal(asked.description, 'first text',
          'an empty untagged description falls back to the first ' +
          'declaration');
  t.equal(tagText(asked.descriptions, 'de'), 'Zahlung',
          'and the translations come from the application that was asked');
  t.equal(tagText(asked.descriptions, 'fr'), '',
          'not from the other declaration of the same type');
  const fallback = applications.typePresentation('payment', []);
  t.equal(fallback.description, 'first text',
          'with nobody asked, the first identifier\'s declaration is the ' +
          'one');
  t.equal(tagText(fallback.descriptions, 'fr'), 'premier',
          'and its translations');
  t.equal(applications.typePresentation('no-such-type', []).description, '',
          'a type nobody declared has no sentence');

  t.log.info('a write refuses the grammar, and stores the canonical tag');
  const duplicate = applications.normaliseFields({
    oauthLocalizedDescription: ['scope openid fr-fr one',
                                'scope openid fr-FR two']
  });
  t.equal(errorCodes.codeOf(duplicate), 'STS-REG-0376',
          'a create that names one translation twice is refused');
  t.check(duplicate.errors.join(' ').indexOf('fr-FR') >= 0 &&
          !CODE.test(duplicate.errors.join(' ')),
          'and the sentence names the canonical tag without a code');
  const created = applications.normaliseFields({
    oauthLocalizedClientMetadata: ['client_name fr-fr Nom francais']
  });
  t.equal(created.ok, true, 'a well-formed translation is stored');
  t.equal(created.fields.oauthLocalizedClientMetadata[0],
          'client_name fr-FR Nom francais',
          'as the canonical spelling, on the create');

  const refused = applications.updateApplication('webapp1', {
    attribute: 'oauthLocalizedDescription', mode: 'add',
    value: 'scope openid !!! nope'
  });
  t.equal(errorCodes.codeOf(refused), 'STS-REG-0376',
          'an add of a bad tag is the same code');
  const clash = applications.updateApplication('webapp1', {
    attribute: 'oauthLocalizedDescription', mode: 'add',
    value: 'scope openid fr-fr autre'
  });
  t.equal(errorCodes.codeOf(clash), 'STS-REG-0376',
          'an add of a tag the entry already holds, under another ' +
          'spelling, is refused');
  const leaked = applications.updateApplication('webapp1', {
    attribute: 'oauthLocalizedDescription', mode: 'add',
    value: 'scope extra en see STS-OAUTH-0001'
  });
  t.equal(errorCodes.codeOf(leaked), 'STS-REG-0376',
          'an add whose text carries a code is refused');
  t.check((leaked.errors || []).join(' ').indexOf('STS-OAUTH-0001') < 0,
          'and that refusal does not quote it either');
  const added = applications.updateApplication('webapp1', {
    attribute: 'oauthLocalizedDescription', mode: 'add',
    value: 'scope extra de mehr'
  });
  t.equal(added.ok, true, 'a well-formed add is kept');
  t.check(String(added.message || '').indexOf('scope extra de mehr') >= 0,
          'and the reply quotes the canonical value');
  const removed = applications.updateApplication('webapp1', {
    attribute: 'oauthLocalizedDescription', mode: 'remove',
    value: 'not a translation'
  });
  t.equal(removed.ok, true,
          'a remove names the value as it is stored and is not checked');
  log.debug("Leaving registry().");
}

module.exports = {
  name: 'localized descriptions',
  describe: 'a translation is a value on the entry, and the page picks',
  run: run
};
