// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
// File: tests/keycloak_migrate.js
//
// The Keycloak migration tool plans in process. Nothing here listens and
// nothing is posted: apply, the token endpoint and SCIM are not called.
// What a running service does with the plan is the management API, SCIM
// and the UMA protection API, which this job does not start.

const bunyan = require('bunyan');
const tool = require('../utilities/keycloak_migrate.js');

const log = bunyan.createLogger({ name: 'keycloak_migrate',
  level: process.env.STS_LOG_LEVEL || 'info' });

function demoRealm() {
  log.debug("Entering demoRealm().");
  const realm = {
    realm: 'demo',
    roles: {
      realm: [
        { id: 'role-reader', name: 'reader', description: 'Reads' },
        { id: 'role-offline', name: 'offline_access' },
        { id: 'role-admin', name: 'ADMIN_READ' },
        {
          id: 'role-default',
          name: 'default-roles-demo',
          composite: true,
          composites: { realm: ['reader', 'offline_access'] }
        }
      ],
      client: {
        api: [{
          id: 'role-api-reader',
          name: 'api-reader',
          description: 'Reads the API'
        }]
      }
    },
    clients: [
      { clientId: 'account', protocol: 'openid-connect' },
      {
        clientId: 'portal',
        name: 'Portal',
        description: 'The portal application',
        protocol: 'openid-connect',
        secret: 's3cret',
        standardFlowEnabled: true,
        directAccessGrantsEnabled: true,
        fullScopeAllowed: true,
        consentRequired: false,
        rootUrl: 'https://app.example.com',
        baseUrl: 'https://app.example.com/home',
        redirectUris: [
          'https://app.example.com/cb',
          'https://app.example.com/*'
        ],
        webOrigins: ['+', '*'],
        defaultClientScopes: [
          'openid', 'profile', 'email', 'web-origins'
        ],
        optionalClientScopes: ['offline_access'],
        protocolMappers: [{ name: 'a' }, { name: 'b' }],
        attributes: {
          'post.logout.redirect.uris':
            'https://app.example.com/logout',
          'frontchannel.logout.url': 'https://app.example.com/front',
          'frontchannel.logout.session.required': 'true',
          'pkce.code.challenge.method': 'plain',
          'oauth2.device.authorization.grant.enabled': 'true',
          'oidc.ciba.grant.enabled': 'true'
        }
      },
      {
        clientId: 'spa',
        publicClient: true,
        protocol: 'openid-connect',
        secret: 'should-not-copy',
        standardFlowEnabled: true,
        rootUrl: 'https://spa.example.com',
        redirectUris: ['/callback'],
        defaultClientScopes: ['openid']
      },
      {
        clientId: 'api',
        name: 'API',
        protocol: 'openid-connect',
        bearerOnly: true,
        secret: 'api-secret',
        authorizationServicesEnabled: true,
        rootUrl: 'https://api.example.com/v1',
        authorizationSettings: {
          scopes: [{ id: 's-read', name: 'read' }],
          resources: [{
            name: 'widgets',
            type: 'urn:widgets',
            uris: ['/widgets/*'],
            ownerManagedAccess: true,
            scopes: [{ name: 'read' }]
          }],
          policies: [
            {
              id: 'pol-role',
              name: 'r-reader',
              type: 'role',
              config: { roles: '[{"id":"role-reader"}]' }
            },
            { id: 'pol-js', name: 'scripts', type: 'js', config: {} },
            {
              id: 'pol-perm',
              name: 'read widgets',
              type: 'scope',
              config: {
                scopes: '["s-read"]',
                applyPolicies: '["pol-role","pol-js"]'
              }
            }
          ]
        }
      },
      {
        clientId: 'saml-app',
        name: 'SAML app',
        protocol: 'saml',
        attributes: {
          saml_assertion_consumer_url_post:
            'https://sp.example.com/acs',
          saml_single_logout_service_url_redirect:
            'https://sp.example.com/slo',
          saml_name_id_format: 'email',
          'saml.assertion.signature': 'true',
          'saml.server.signature': 'false',
          'saml.encrypt': 'true'
        }
      },
      {
        clientId: 'old',
        protocol: 'openid-connect',
        enabled: false,
        standardFlowEnabled: true,
        redirectUris: ['https://old.example.com/cb']
      }
    ],
    users: [
      {
        id: 'user-alice',
        username: 'alice',
        firstName: 'Alice',
        lastName: 'Ng',
        email: 'alice@example.com',
        enabled: true,
        credentials: [{
          type: 'password',
          secretData: '{"value":"hash"}'
        }],
        realmRoles: ['reader'],
        clientRoles: { api: ['api-reader'] },
        groups: ['/eng/platform']
      },
      {
        id: 'user-sa',
        username: 'service-account-api',
        enabled: true,
        realmRoles: ['reader']
      }
    ],
    groups: [{
      id: 'group-eng',
      name: 'eng',
      path: '/eng',
      subGroups: [{
        id: 'group-platform',
        name: 'platform',
        path: '/eng/platform',
        realmRoles: ['reader'],
        subGroups: []
      }]
    }]
  };
  log.debug("Leaving demoRealm().");
  return realm;
}

function bodyOf(plan, id) {
  log.debug("Entering bodyOf().");
  let found = null;
  plan.steps.forEach(function (step) {
    if (step.body && step.body.identifier === id) {
      found = step.body;
    }
  });
  log.debug("Leaving bodyOf().");
  return found;
}

function stepBody(plan, operationId, part) {
  log.debug("Entering stepBody().");
  let found = null;
  plan.steps.forEach(function (step) {
    if (step.operationId === operationId &&
        step.summary.indexOf(part) >= 0) {
      found = step.body;
    }
  });
  log.debug("Leaving stepBody().");
  return found;
}

function warns(plan, text) {
  log.debug("Entering warns().");
  let hit = false;
  plan.warnings.forEach(function (warning) {
    if (warning.indexOf(text) >= 0) {
      hit = true;
    }
  });
  log.debug("Leaving warns().");
  return hit;
}

function same(t, actual, expected, what) {
  log.debug("Entering same().");
  t.equal(JSON.stringify(actual), JSON.stringify(expected), what);
  log.debug("Leaving same().");
}

function checkTranslation(t) {
  log.debug("Entering checkTranslation().");
  const plan = tool.planFromExport(demoRealm(), {});
  t.equal(bodyOf(plan, 'account'), null,
    '1. a built-in client is not an application');
  const portal = bodyOf(plan, 'portal');
  same(t, portal.protocols, ['oauth2', 'oidc'],
    '2. a confidential OpenID client is oauth2 and oidc');
  same(t, portal.fields.oauthGrantType, [
    'authorization_code',
    'password',
    'refresh_token',
    tool.GRANT_DEVICE,
    tool.GRANT_CIBA
  ], '3. code, password, refresh, device and CIBA');
  t.equal(tool.GRANT_DEVICE,
    'urn:ietf:params:oauth:grant-type:device_code',
    '4. the device grant is the URN');
  t.equal(tool.GRANT_CIBA, 'urn:openid:params:grant-type:ciba',
    '5. the CIBA grant is the URN');
  same(t, portal.fields.oauthTokenEndpointAuthMethod, [
    'client_secret_basic', 'client_secret_post'
  ], '6. a secret client takes basic and post');
  t.equal(portal.fields.oauthClientSecret, 's3cret',
    '7. the export secret is copied onto the application');
  same(t, portal.fields.oauthRedirectUri,
    ['https://app.example.com/cb'],
    '8. a wildcard redirect is not written');
  same(t, portal.fields.appCorsOrigin, ['https://app.example.com'],
    '9. + takes the origin of a redirect that was kept');
  t.equal(portal.fields.oauthPostLogoutRedirectUri[0],
    'https://app.example.com/logout',
    '10. the post-logout redirect is kept');
  t.equal(portal.fields.oauthFrontchannelLogoutUri,
    'https://app.example.com/front',
    '11. the front-channel logout URL is kept');
  t.equal(portal.fields.oauthFrontchannelLogoutSessionRequired, 'TRUE',
    '12. a Keycloak true is the directory TRUE');
  same(t, portal.fields.oauthGlobalConsent, [
    'openid', 'profile', 'email', 'offline_access'
  ], '13. consent that is not required becomes global consent');
  t.check(warns(plan, 'https://app.example.com/*'),
    '14. the wildcard redirect is a warning');
  t.check(warns(plan, 'fullScopeAllowed') ||
    warns(plan, 'every realm client scope'),
    '15. full scope allowed is not copied');
  t.check(warns(plan, '2 protocol mapper'),
    '16. protocol mappers are counted and not copied');

  const spa = bodyOf(plan, 'spa');
  same(t, spa.fields.oauthTokenEndpointAuthMethod, ['none'],
    '17. a public client authenticates with none');
  t.equal(spa.fields.oauthClientSecret, undefined,
    '18. a public client secret is not copied');
  same(t, spa.fields.oauthRedirectUri,
    ['https://spa.example.com/callback'],
    '19. a relative redirect resolves against rootUrl');
  t.check(warns(plan, 'should-not-copy') ||
    warns(plan, 'spa is public'),
    '20. dropping the public secret is said');

  const api = bodyOf(plan, 'api');
  same(t, api.protocols, ['oauth2', 'uma'],
    '21. a bearer-only UMA server is not an OpenID client');
  same(t, api.fields.oauthGrantType, [
    tool.GRANT_UMA, 'client_credentials'
  ], '22. UMA adds the ticket grant and client credentials');
  t.equal(tool.GRANT_UMA,
    'urn:ietf:params:oauth:grant-type:uma-ticket',
    '23. the UMA grant is the URN');
  same(t, api.fields.oauthResponseType, ['none'],
    '24. a resource server has no browser response type');
  same(t, api.fields.oauthTokenEndpointAuthMethod, [
    'client_secret_basic', 'client_secret_post'
  ], '25. a bearer-only UMA client stays confidential');
  t.equal(api.fields.oauthClientSecret, 'api-secret',
    '26. that client keeps the secret a protection token needs');
  t.equal(api.fields.oauthPermissionBaseUri,
    'https://api.example.com/v1/',
    '27. the permission base is the root URL');
  same(t, stepBody(plan, 'definePermission', 'read'),
    { resource: 'api', name: 'read' },
    '28. an authorization scope is a permission');
  same(t, stepBody(plan, 'addRolePermission', 'reader'),
    { role: 'reader', permission: 'https://api.example.com/v1/read' },
    '29. a role policy grants that permission');
  same(t, stepBody(plan, 'setSettings', 'uma.enabled'),
    { action: 'set-many', 'uma.enabled': 'true' },
    '30. UMA is switched on for the realm');
  same(t, stepBody(plan, 'enableUmaResourceServer', 'api'),
    { application: 'api' },
    '31. the application is a resource server');
  same(t, stepBody(plan, 'setUmaOwnsResources', 'api'),
    { application: 'api', value: 'TRUE' },
    '32. it owns the resources it registers');
  t.equal(plan.umaRegistrations.length, 1,
    '33. one UMA resource is registered');
  t.equal(plan.umaRegistrations[0].body.name, 'widgets',
    '34. the resource keeps its name');
  same(t, plan.umaRegistrations[0].body.resource_scopes, ['read'],
    '35. the resource keeps its scopes');
  t.equal(plan.umaRegistrations[0].body.uris, undefined,
    '36. resource URIs are not sent');
  t.check(warns(plan, 'cannot be translated'),
    '37. a JavaScript policy is skipped');
  t.check(warns(plan, 'protection token'),
    '38. keeping the bearer-only client confidential is said');

  const saml = bodyOf(plan, 'saml-app');
  same(t, saml.protocols, ['saml2'],
    '39. a SAML client is a SAML 2.0 application');
  t.equal(saml.fields.samlEntityId, 'saml-app',
    '40. the client id is the entity id');
  same(t, saml.fields.samlAssertionConsumerService,
    ['https://sp.example.com/acs'],
    '41. the assertion consumer URL is kept');
  same(t, saml.fields.samlSingleLogoutService,
    ['https://sp.example.com/slo'], '42. the logout URL is kept');
  t.equal(saml.fields.saml2NameIdFormat,
    'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    '43. an email NameID is the email URN');
  t.equal(saml.fields.saml2SignAssertion, 'TRUE',
    '44. assertion signing is TRUE');
  t.equal(saml.fields.saml2SignResponse, 'FALSE',
    '45. response signing is FALSE');
  t.equal(plan.credentials['saml-app'], 'none',
    '46. a SAML application has no OAuth secret');

  t.check(bodyOf(plan, 'old') !== null,
    '47. a disabled client is still created');
  t.check(warns(plan, 'no disabled flag'),
    '48. creating it enabled is said');
  const text = JSON.stringify(plan.users);
  t.check(text.indexOf('secretData') < 0 && text.indexOf('hash') < 0,
    '49. a password hash is not a SCIM attribute');
  t.equal(plan.users.length, 1, '50. one person is migrated');
  t.equal(plan.users[0].userName, 'alice', '51. alice is that person');
  same(t, plan.users[0].groups, ['eng', 'platform'],
    '52. a nested group also adds the person to each ancestor');
  t.equal(plan.users.some(function (user) {
    return user.userName.indexOf('service-account-') === 0;
  }), false, '53. a service account is not a person');
  same(t, stepBody(plan, 'addRoleMember', 'application api'),
    { role: 'reader', kind: 'application', member: 'api' },
    '54. the service account role is held by the application');
  same(t, stepBody(plan, 'addRoleMember',
    'Grant reader to user alice'),
    { role: 'reader', kind: 'user', member: 'alice' },
    '55. alice holds the realm role');
  t.check(stepBody(plan, 'addRoleMember', 'api-reader@api') !== null,
    '56. alice holds the client role');
  t.equal(stepBody(plan, 'createRole', 'Create role reader').role,
    'reader', '57. the realm role is created');
  t.equal(plan.steps.some(function (step) {
    return step.operationId === 'createRole' &&
      step.body.role === 'ADMIN_READ';
  }), false, '58. a reserved role is not created');
  t.equal(plan.steps.some(function (step) {
    return step.operationId === 'createRole' &&
      step.summary.indexOf('default-roles-') >= 0;
  }), false, '59. a Keycloak default-roles composite is not created');
  t.equal(plan.groups[0].members[0], 'alice',
    '60. eng includes alice');
  t.equal(plan.groups[1].members[0], 'alice',
    '61. platform includes alice');
  t.equal(plan.credentials.portal, 'export',
    '62. a copied secret is marked on the plan');
  t.check(warns(plan, 'Protect the file'),
    '63. the plan says it contains secrets');
  t.check(warns(plan, 'registers UMA resources again'),
    '64. a second apply of UMA resources is said');
  log.debug("Leaving checkTranslation().");
}

function checkSwitches(t) {
  log.debug("Entering checkSwitches().");
  const realm = demoRealm();
  const skipped = tool.planFromExport(realm, { skipDisabled: true });
  t.equal(bodyOf(skipped, 'old'), null,
    '65. --skip-disabled omits a disabled client');
  const noAuthz = tool.planFromExport(realm, {
    includeAuthorization: false
  });
  t.equal(noAuthz.steps.some(function (step) {
    return step.operationId === 'definePermission';
  }), false, '66. --skip-authorization defines no permission');
  t.equal(noAuthz.umaRegistrations.length, 1,
    '67. UMA registration still runs when authorization is skipped');
  t.check(noAuthz.steps.some(function (step) {
    return step.operationId === 'createRole' &&
      step.body.role === 'reader';
  }), '68. the role catalogue is still copied');
  const noUma = tool.planFromExport(realm, { includeUma: false });
  t.equal(noUma.umaRegistrations.length, 0,
    '69. --skip-uma registers nothing');
  same(t, bodyOf(noUma, 'api').protocols, ['oauth2'],
    '70. without UMA the bearer client is not a resource server');
  t.equal(bodyOf(noUma, 'api').fields.oauthClientSecret, undefined,
    '71. without UMA that client does not keep a secret');
  log.debug("Leaving checkSwitches().");
}

function checkOutcomes(t) {
  log.debug("Entering checkOutcomes().");
  t.equal(tool.classifyOutcome(409, {
    error: 'already in this registry'
  }), 'skip', '72. an existing identifier is a skip');
  t.equal(tool.classifyOutcome(202, { pending: true }), 'pending',
    '73. a second administrator is pending');
  t.equal(tool.classifyOutcome(400, {
    error: 'transaction_required'
  }), 'transaction', '74. a missing transaction id is named');
  t.equal(tool.classifyOutcome(200, { ok: true }), 'ok',
    '75. a 200 is ok');
  t.equal(tool.classifyOutcome(500, { error: 'nope' }), 'fail',
    '76. a 500 is a failure');
  t.equal(tool.classifyOutcome(200, {
    ok: false,
    error: 'already defines this permission'
  }), 'skip', '77. already defines on a 200 with ok false is a skip');
  t.check(tool.httpProblem('http://example.com', false)
    .indexOf('example.com') >= 0,
    '78. plain HTTP to another host is refused');
  t.equal(tool.httpProblem('http://localhost:8081', false), '',
    '79. loopback HTTP is accepted');
  t.equal(tool.httpProblem('https://sts.example.com', false), '',
    '80. HTTPS is accepted');
  t.equal(tool.httpProblem('http://10.0.0.5', true), '',
    '81. --allow-http accepts another host');
  t.equal(tool.httpProblem('http://127.0.0.1:8081', false), '',
    '82. 127.0.0.1 is loopback');
  t.equal(tool.directoryName('a,b'), 'a-b',
    '83. a comma is not a directory character');
  t.equal(tool.directoryName('#bob'), 'bob',
    '84. a leading hash is stripped');
  const args = tool.parseArgs([
    'plan', '--skip-users', '--realm', 'a.json'
  ]);
  t.equal(args._[0], 'plan', '85. the command is the first word');
  t.equal(args.skipUsers, true, '86. --skip-users is a boolean');
  t.equal(args.realm, 'a.json', '87. --realm takes the next word');
  log.debug("Leaving checkOutcomes().");
}

function run(t) {
  log.debug("Entering run().");
  checkTranslation(t);
  checkSwitches(t);
  checkOutcomes(t);
  log.debug("Leaving run().");
}

module.exports = {
  name: 'keycloak_migrate',
  describe: 'a Keycloak realm export becomes a plan of applications, ' +
            'roles, people and groups, with no request sent',
  run: run
};
