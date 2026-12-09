# CLAUDE.md — `env/`

## What is in here

| File | What it is |
|---|---|
| `defaults.js` | **GENERATED, and never hand-edited.** One row per setting in `common/config.js`'s `SETTINGS`, written from its `dflt` column by `generate_defaults.js`. It is not selected by anything — it is the layer UNDER whichever file is, and OVER the table's own defaults, so an older or missing copy costs a warning, not the start. |
| `generate_defaults.js` | `node env/generate_defaults.js` writes the above. Adding a setting is one edit: add the row to `SETTINGS`, regenerate. |
| `local.js` | the appconfig for a host run — `CONFIG_FILE=./env/local.js node server.js` — and the default of the image (`Dockerfile`) and of `docker-compose.yml` |
| `test.js` | the appconfig the test launchers pick for a run below debug level (the *THE SERVICE'S LOG LEVEL* block of `run-tests.sh` and of `run-coverage.sh`) |
| `docker-tests.js` | the default appconfig of the service container in `docker-compose-run-tests.yml` |

**`CONFIG_FILE` selects one of the last three and it is a LAYER, not the whole
configuration.** The selected file is unioned on top of `defaults.js`, key by
key, with the selected file winning; above both sit the environment variables,
and above those the runtime overrides the console and `/admin-api` set in
memory. **Beneath `defaults.js` is the row's own `dflt`, the image's floor
(2026-11-16)**: a setting this directory's `defaults.js` lacks — because it is
an OLDER copy, mounted over the image's `env/` or kept beside a deployment —
takes the table's default, and the start warns (`STS-CORE-0177`) naming the
setting and the file; a value here that is not the table's default is used and
warned of (`STS-CORE-0178`). Until then such a setting stopped the start
(`STS-CORE-0002`), which is how an upgraded image crash-looped on port 8081's
mounted `env/`. **So nothing in this directory may be what an image NEEDS** —
it is what an operator may replace. `common/CLAUDE.md` (*The image's floor*)
argues the whole layering and is the one place it is written down; this file
lists the files. A regenerated `defaults.js` is still owed with every new row:
`tests/config_defaults_layer.js` fails until the file and the table agree.
`docs/v1.2.0/configuration.md`'s *Every setting* lists every setting, its environment
variable and its default.

**A `derived` row is not compared, so a stale value of one is silent.** The
case that matters is 1.1.x's `outboundAllowedHosts: ""`, which meant any host
then and refuses every public host since #2474. An upgraded database store
carries the marker `security.outboundEmptyMeansAny`, which reads an EMPTY
effective list as `*` and warns once (`STS-FED-0254`); a list that names hosts
is used as written, so the upgrade never stores a `*` list that would sit
above this directory's values (rcbj, #2481, 2026-12-08). Without the marker
(the in-memory and ldif stores) the mounted `""` is strict, and that is
documented rather than warned: `docs/v1.2.0/configuration.md`, *From 1.1.x: an
empty `security.outboundAllowedHosts` now refuses every public host*.

**`common/config_file.js` makes `CONFIG_FILE` absolute before anything reads
it**, because a relative path resolves against the directory of the module doing
the requiring and nineteen modules read it directly (the list is in that file's
header). It is the first require in `server.js` for that reason.

## THESE FILES ARE WHAT MADE THE MAIN PORT HTTPS (2026-08-30)

**All three appconfig files here carry `global.https: true`, and both compose
files set `STS_HTTPS` to the same answer** so a container's healthcheck probes
the scheme its service is bound in. That is where the switch lives — **the
SETTING was not touched.** `global.https` is still `derived: true` with
`oauth2.rfc9700` (or, since 2026-09-13, `oauth2.oauth21`) as its default, so a
service handed somebody else's appconfig file (the parent project's in-process
Kerberos jobs) still gets plain HTTP, and `tests/config_realm_layer.js` still
asserts what it always did. What changed is what these files SAY.

The argument was one sentence: 8443, 9443 and LDAPS 636 were TLS on a certificate
the main port did not use, so a caller who had trusted this service's key for
three sockets still met an unencrypted fourth on the port every protocol family
actually answers on. **Two of those sockets were deleted on 2026-09-16 and the
sentence is stronger for it**: LDAPS 636 and the debugger's listener are TLS on
that certificate, and the port every protocol family answers on — which is now
also the port a client certificate is presented to — has no business being the
one in the clear. **`STS_HTTPS=false` is the way back and is a supported
configuration, not an escape hatch.**

**And these files no longer carry a `tls.port` or a `tls.mutualPort`**, which
went with the listeners: a deployment that sets either gets the "unknown
setting" warning at startup rather than a silent no-op.

What it costs is that the FIRST fetch of the certificate cannot be verified —
there is no plain listener left and the key does not exist until the process
starts. `docs/v1.2.0/configuration.md`'s `global.https` section is the user-facing half;
`tls/CLAUDE.md` says what it takes away from the truststore's first add, and
`tests/tools/trust.js` is what pays for it in a test run.

## AND THEY ARE WHAT RAISED THE RATE LIMITS (2026-09-06)

**The second use of the same placement, and it is worth having as a pair with
the one above.** All three files now carry a `security` block raising
`rateLimitPerAddress` to 500 and `rateLimitPerIdentity` to 100.
**`env/defaults.js` still says 20 and 5** — it is GENERATED from `config.js`,
and `config.js` describes what this service IS.

The problem was structural rather than a wrong number. The limiter's shipped
values are right for what it was written for: a SIGN-IN, where five attempts a
minute is generous and a sixth is somebody guessing. **A test suite is the
wrong shape for them**, because every job in it comes from ONE ADDRESS — the
runner — so the address bucket counts the whole suite as one caller while the
identity bucket, the one that is actually about credential guessing, stays
nearly empty.

MEASURED before it was changed, with the limiter effectively off and the whole
suite driven against one instance:

| action | bucket | peak | shipped limit |
|---|---|---|---|
| `activation` | address | **25** | 20 |
| `activation` | identity | 2 | 5 |
| `xacml-pip` | address | 7 | 20 |
| `sign-in` | address | never accumulated | 20 |

**One door did it.** `sts_portal_sessions.js` and `sts_admin_console.js` each
issue and open several activation links, and the address bucket is not cleared
by an activation that WORKS the way a sign-in's is — `succeeded()` is called on
the sign-in path and not there. The symptom was a 429 on a link the console had
just handed over, which reads exactly like a broken handler.

500 and 100 are 20× and 50× the measured peaks, so the suite can grow several
times over before this needs looking at again, and both remain a real control.

**Two things keep this honest, and neither existed before the change.**
`tests/rate_limiter.js` drives `websecurity.attempt()` in process with limits
passed as arguments, so the control is TESTED rather than merely exercised by
accident — before this, the suite's own 429s were the only thing touching it,
and raising the limit would have made it invisible. And the numbers above are
reproducible: put a peak counter in `attempt()`, run the suite with
`STS_SECURITY_RATE_PER_ADDRESS` very high, and read it back.

**THE THIRD USE, 2026-09-13: `acme.attemptsPerAddress` at 5000.** ACME counts
REFUSED requests per address (shipped 120), and `sts_route_inputs.js` — which
sends every route a malformed request on purpose — leaves 132 of them on the
runner's one address, so `sts_metadata_anonymous.js` met a 429 on
`/enroll/acme/directory` twelve seconds later. Measured off
`GET /admin-api/acme/monitor` after that job alone; EST and SCEP were 10 each
against 60 and have no block. The enrollment jobs that assert the throttle set
their own limits inside their realms, so the layer hides none of them.

**THE FOURTH USE, #368: `realms.maxCount` at 100000 in the two test files
only.** The shipped default is 10, counting the default realm, and each realm
costs memory in every node. The protocol suite leaves the realms it creates
standing — a kept stack has held well over ten — so `test.js` and
`docker-tests.js` raise the cap to the setting's own maximum. `local.js`, the
image default, does not: a deployment's effective value stays 10 until a
service administrator sets it in the default realm, or `STS_REALMS_MAX_COUNT`
is set. The in-process suite raises the same variable in `tests/run.js`,
`tests/tools/service.js` for the throwaway instance a debug, trace or coverage
run starts on `env/local.js`, and `deploy/aws/environment` (`realms_max_count`)
for the AWS suite environments.
`common/CLAUDE.md` argues the cap.

## The union is also what keeps a file that is NOT this service's loadable

The parent project's in-process Kerberos jobs point `CONFIG_FILE` at that test
suite's own config, which carries exactly one of our keys — `logLevel`, the one
key every appconfig file in this ecosystem has. Because the selected file is a
layer rather than the configuration, every other setting comes from
`defaults.js` and the service starts. Do not add a check that refuses a file it
does not recognise.

## A value in these files is held to the same check as a write (#86, 2026-09-26)

`common/config.js`'s `refuseMalformedSettings()` runs every value the
environment, the operator's file and `defaults.js` hold through
`TYPES[type].check()` — the check `/admin/config`, `/admin-api/config` and a
realm override already made: an enum's `enumValues`, a list's `csvValues`, an
integer's bounds, a boolean's spellings. One that fails stops the start
(`STS-CORE-0108`), naming each value and where it was found, beside
`requireComplete()` and `refuseReplacedSettings()` and for their reason. Every
layer that holds a value is checked, a shadowed one included.

**It refuses a bad VALUE, never an unrecognised FILE**, so the rule in the
section above still holds: the parent project's test config carries no key of
ours, and nothing in it is checked. What the parent's jobs DO hand this module
is `KRB5_*` variables, and all fourteen were read against the check on the day
it was written. A new file here, or a new variable in a launcher, that holds a
value the console would refuse will stop the stack at start — which is the
point, and the message says which line.

## The three issuer names are set in no file here (#480, #494)

`saml.issuer`, `wstrust.issuer` and `wsfed.entityId` were set to
`urn:wstrust:mock:sts` in `local.js`, the image's default, so a product
deployment signed with the placeholder; #480 unset them there. #494 unset
them in `docker-tests.js` and `test.js` as well, and emptied the shipped
default, so the suites run the rule a deployment signs under: in either
mode an unset name is the realm's SAML 2.0 entityID, and a registered
application's own (`<entityID>:<application>`) for a token to it
(`common/issuer_names.ts`). A file that sets one chooses it for every
application.
