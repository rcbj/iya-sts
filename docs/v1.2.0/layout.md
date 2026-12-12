---
title: Repository layout
nav_order: 17
---

# Repository layout

For contributors. The modules are in directories by protocol family.

```
server.js            the shell: requires the modules and listens
sts_metadata.ts      reads the router to list what everything else registered

common/              config, helpers, the express app, the counters, the audit
                     log, the application registry, the claim catalogues
common/crypto_impl/  the crypto engines common/crypto.js rests on (X.509,
                     keys, JWE, XML Signature, bbs-2023), and the contexts
oauth-oidc/          the authorization server, RFC 9700 mode, DPoP, mTLS,
                     client authentication, the multi-AS profiles
authn/               the sign-in service, which owns the session: the
                     screens, /authn-api and the WebAuthn relying party
logout/, launch/     /logout, and /launch/{app}
saml/                SAML 2.0 and SAML 1.1, each its own identity provider
ws-trust/            WS-Trust 1.0-1.4
ws-federation/       WS-Federation 1.2
kerberos/            the KDC, the acceptor, SPNEGO, and the codec
federation/          federation relationships, in either direction
oidfed/              OpenID Federation 1.1
ldap/                the embedded directory
models/              the abstract model in TypeSpec: directory objects,
                     database tables and every API's bodies; the image
                     build generates what the service reads from it.
                     See docs/v1.2.0/data-model.md
persistence/         the only place this service writes anything down:
                     memory | ldif (RFC 2849) | postgres | mariadb
cluster/             several containers against one store, and the
                     scheduler every periodic job runs on
scim/                /scim/v2, its authentication, its attribute mapping
ssf/                 Shared Signals: the transmitter, the RFC 9493 subject
                     grammar, the RFC 8417 envelope, the streams, the gate,
                     and the second outbound request in this repository
spiffe/              six libraries, one server module, the vendored protos
tls/                 the certificate the sockets share, the client
                     truststore, and GET /tls/sign-in
oid4vc/              OpenID4VCI, OpenID4VP, DID Core
pki/                 the certificate authority's public surface: CRLs,
                     OCSP, chains
acme/, est/, scep/   certificate enrollment
xacml/, authzen/     XACML 3.0 and ALFA, and AuthZEN over the same engine
gnap/, uma/          GNAP, and User-Managed Access
risk/                risk scoring and its datasets
attribute-sources/   operators' SQL databases a realm reads attributes from
admin-core/          what both admin surfaces do
admin-ui/            the console at /admin
mgmt-api/            /admin-api and its generated OpenAPI document
portal/, account-api/  the user portal and /account-api, its only door
report/              /report and /report-api
home/                the front door: GET / and /home-api
debugger/            the embedded protocol debugger, on its own listener
tests/               every test: in-process files, and the protocol jobs
                     in tests/protocol/

env/                 the appconfig files; CONFIG_FILE selects one
postgres/, mariadb/  the database schema and upgrade scripts
openbao/, xacml-pep/ the secret store's and the remote PEP's containers
deploy/              Terraform for a cluster on AWS, Google Cloud, Azure
docs/                this site
node-ldapjs/         a git SUBMODULE
```

Each directory carries a `CLAUDE.md` with the reasoning for the modules in it.
Those are the maintainer-facing documents; this site is the user-facing one.

## Four things about the layout that are load-bearing

**The order in `common/protocol_stack.ts` is the route order.** A module written
in TypeScript exports `registerRoutes(app)` and registers nothing when it is
required; that file — the composition root, loaded by `server.js` — calls each
one in turn, and requires the modules still written in JavaScript, which register
their routes at that require. Express applies middleware only to routes added
after it, so that one sequence decides which handler wins. There is a table of
the ordering constraints in the root `CLAUDE.md`; each one is a real dependency
rather than a preference.

**`common/crypto_impl/` began as copies** of files in the
[OAuth2/OIDC Debugger](https://idptools.com) and is this service's own code
now. Most of it is the far end of an exchange with the debugger, so a change
there is made with care for what the other end does. `contexts/` sits inside
that directory because `bbs2023.js` resolves `path.join(__dirname,
'contexts')`.

**`node-ldapjs` is a submodule and must sit inside this package root.** npm
installs a `file:` dependency as a symlink and node resolves that package's own
requires by walking up from where the *real* directory lives, so a copy one level
up never reaches `node_modules` here. The failure is `Cannot find module
'abstract-logging'` from inside ldapjs.

**`CONFIG_FILE` is made absolute before anything reads it.** Fourteen modules
read the appconfig file directly for a log level, and node resolves a relative
`require()` against the directory of the module doing the requiring — which was
harmless while every module was in the package root and is not now.
`common/config_file.js` is the one place that decides it, and it is required
first by `server.js`, `common/config.js` and `common/helpers.js`.

## Adding an endpoint

Costs one entry in `sts_metadata.ts`. That page reads the endpoint list off the
live router so it cannot go stale by omission, but it reports two kinds of drift
and this repository's `tests/protocol/sts_metadata.js` fails on both: a route
registered and undescribed, and a description whose path is not registered
(what a rename produces). A module written in TypeScript also needs its
`register()` line in `common/protocol_stack.ts`, or its routes do not exist.

Coverage notes there must start `full`, `partial` or `minimal` and say what is
missing. A list of fifty specifications that did not mention that in development
mode this service checks no passwords would be the most misleading thing in the
repository.

## Adding a console page

A control added to `/admin` gets an operation on `/admin-api` **in the same
change**, and both get pagination. An API that covers eight of nine controls is
worse than one that covers none, because the ninth is found by a caller who has
already written the code that assumed it.

That is cheap rather than a matter of discipline: every API operation calls the
*same* action function the console's form posts to, every API GET calls the same
JSON view the page's `?format=json` answers, and the OpenAPI document is
written in the model and served for the routes that exist — so an operation
cannot be documented and not exist, and an answer it does not describe is
not sent.

What no code here can check is a new console control with **no** row. Nothing in
this service can see a form appear on a page, so the parity is asserted from
outside by this repository's own `tests/protocol/admin_api.js`, which reads the facts off
the *service* rather than off a list in the test.

## Tests

**Every test is in `tests/`.** The in-process files run in the tests image
(`./docker-npm-test.sh`); the protocol jobs in `tests/protocol/` run over HTTP
against a running service, and `./run-tests.sh` runs every job in every mode
in containers, which is what CI runs. `tests/CLAUDE.md` has the job table and
where a new test goes.
