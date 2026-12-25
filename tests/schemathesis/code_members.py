# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# ===========================================================================
# tests/schemathesis/code_members.py -- WHERE AN ANSWER MAY NAME AN ERROR CODE
# (#1357), for sts_checks.py's no_error_code_leak.
#
# A code is recorded and never sent, with two exceptions, both rcbj's and both
# confined to a successful answer of /admin-api (root CLAUDE.md, Every failure
# has an error code):
#
#   DIAGNOSTIC_ROUTES  a read that draws recorded failures for an administrator
#                      (#1355). tests/openapi_response_models.js's
#                      DRAWN_CODE_OPERATIONS and DRAWN_PLAIN_CODES say which,
#                      and tests/schemathesis_plan.js holds this table to them.
#   the help text      a sentence this service wrote that tells an
#                      administrator which code to look for ("refused under
#                      hard-fail (STS-PKI-0188)"), rcbj's decision of
#                      2026-11-06. It is the same text whatever the request.
#
# AND ONE THING IS NOT A LEAK AT ALL: a member whose whole text is a string this
# very request sent (fuzz run 14, 2026-11-11). An administrator's description
# stored and answered back is the caller's own input, not a code this service
# recorded; see leaked()'s `echoed`, matched whole and for this request only.
#
# THE HELP TEXT IS LISTED BY ROUTE AND MEMBER, EXACTLY, AND NOT BY A MEMBER'S
# NAME. `description` or `what` allowed everywhere would pass a refusal's
# reason, or a row of live data, that happened to use the word. A code anywhere
# else fails, every code in the answer is read rather than the first, and a
# member that turns up in a run is added here only after somebody has read that
# it is fixed text. Moved or renamed text fails the fuzz run, which is the
# safe direction.
#
# No schemathesis import, so tests/schemathesis_plan.js can drive this file with
# plain python3 (`python3 code_members.py`, one JSON case per line on stdin).
# ===========================================================================

import json
import re
import sys

_CODE = re.compile(r"STS-[A-Z]+-[0-9]{4}")
_INDEX = re.compile(r"\[[0-9]+\]")

# operationId -> the read's path, GET only.
DIAGNOSTIC_ROUTES = {
    "getAcmeMonitor": "/admin-api/acme/monitor",
    "getApplications": "/admin-api/applications",
    "getAttributeSources": "/admin-api/attribute-sources",
    "getAudit": "/admin-api/audit",
    "getErrorCodes": "/admin-api/error-codes",
    "getEstMonitor": "/admin-api/est/monitor",
    "getListeners": "/admin-api/listeners",
    "getLiveSessions": "/admin-api/logout",
    "getMailOutbox": "/admin-api/mail/outbox",
    "getOutboundDeliveries": "/admin-api/deliveries",
    "getProviderCommands": "/admin-api/commands",
    "getRisk": "/admin-api/risk",
    "getScepMonitor": "/admin-api/scep/monitor",
    "getScheduler": "/admin-api/scheduler",
    "getScim": "/admin-api/scim",
    "getScimClients": "/admin-api/scim/clients",
    "getSsf": "/admin-api/ssf",
    "getSsfDeadLetters": "/admin-api/ssf/dead-letters",
    "getUma": "/admin-api/uma",
    "getUsers": "/admin-api/users",
    # The roles page's eligibility test draws why a person is not eligible,
    # its code beside the sentence (#1072, #2698).
    "testRoleEligibility": "/admin-api/roles/eligibility",
}

# The settings block, which many pages and some acts answer. Its descriptions
# are config.js's rows.
HELP_TEXT_ANYWHERE = frozenset((
    ".groups[].settings[].description",
    ".settings.groups[].settings[].description",
    ".settings[].description",
    ".settingsForms.groups[].settings[].description",
))

HELP_TEXT_BY_ROUTE = {
    "/admin-api/acme": (
        ".mode.inForce",
        ".mode.product",
    ),
    "/admin-api/applications/new": (
        ".declarations[].what",
        ".fields[].described.description",
        ".fields[].what",
    ),
    # Literal text a store declares about its bound: `bound` is sent only when
    # literalOnly() has read it as one (common/cache_registry.js).
    "/admin-api/caches": (
        ".caches[].bound",
    ),
    # The one setting `config/set` answers with: config.js's row, the same
    # fixed help text as `.settings[].description` (fuzz run #569, where
    # webauthn.insecureAlgorithms's names STS-AUTHN-0294).
    "/admin-api/config/set": (
        ".setting.description",
    ),
    "/admin-api/crypto": (
        ".families[].algorithms[].how",
    ),
    # encryption_admin.ts's constant sentence on where a realm signs (#1955),
    # which names the refusal of a blocking HSM call.
    "/admin-api/encryption": (
        ".signingKeys.note",
    ),
    "/admin-api/est": (
        ".mode.inForce",
        ".mode.product",
    ),
    "/admin-api/ldap/applications": (
        ".schema.attributes[].what",
    ),
    "/admin-api/ldap/federations": (
        ".schema.attributes[].what",
    ),
    # The PEP schema's `stsXacmlPepHostname` names the refusal (#1760).
    "/admin-api/ldap/peps": (
        ".schema.attributes[].what",
    ),
    # Each requirement's three sentences are mode.js's REQUIREMENTS, fixed
    # text; `development` names STS-REG-0374 on access-type-schemas (#2698).
    "/admin-api/mode": (
        ".requirements[].development",
        ".requirements[].inForce",
        ".requirements[].product",
    ),
    "/admin-api/pki": (
        ".revocationNote",
    ),
    "/admin-api/oauth2": (
        ".alsoHtml[]",
        ".notes[]",
    ),
    # The seeded document names the codes its obligations record (#1406).
    # A description is stored text and is not listed.
    "/admin-api/ldap/policies": (
        ".policies[].attributes.xacmlPolicyDocument[]",
    ),
    # The directory read returns that same stored document on the entry
    # (#1406). A description there is stored text and is not listed.
    "/admin-api/ldap/directory": (
        ".entries[].attributes.xacmlPolicyDocument[]",
    ),
    "/admin-api/policies": (
        ".serviceAccount.fields[].what",
        ".serviceAccount.schema.attributes[].what",
        # A named profile's fields are the same sentences (#1406).
        ".serviceAccount.named[].fields[].what",
    ),
    "/admin-api/scep": (
        ".mode.requirement.inForce",
        ".mode.requirement.product",
    ),
    "/admin-api/scim/monitor": (
        ".schemes[].description",
    ),
    # admin-ui/secrets_admin.ts's constant sentences on each primordial secret.
    "/admin-api/secrets": (
        ".notes.mail-smtp-password.without",
        ".notes.previous-kek.without",
    ),
    # The editor draws the same seeded policy documents the two rows above
    # list: an obligation value in xacml/xacml_templates.ts names the code the
    # door records. Each member is that document or a rendering of it.
    "/admin-api/xacml/editor": (
        ".alfa",
        ".document",
        ".tree[].detail",
        ".tree[].edit.node.lexical",
        ".tree[].label",
    ),
    "/admin-api/sts-metadata": (
        ".endpoints[].description",
        ".rows[].what",
        ".specifications[].coverage",
    ),
}

# The account API's OpenAPI document as the console's page holds it: its
# descriptions, which docs/v1.3.x/openapi/ publishes as well.
_DOCUMENT_ROUTE = "/admin-api/account-api"
_DOCUMENT_PREFIX = ".document.paths."


def _strings(value, path):
    """Every string in a parsed answer, keys included, with its member path;
    an array index is written []."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for one in value:
            yield from _strings(one, path + "[]")
    elif isinstance(value, dict):
        for key, one in value.items():
            yield path + "{key}", str(key)
            yield from _strings(one, path + "." + str(key))


def _help_text(path_of_route, member):
    """Is this member fixed text this route may name a code in?"""
    if member in HELP_TEXT_ANYWHERE:
        return True
    if member in HELP_TEXT_BY_ROUTE.get(path_of_route, ()):
        return True
    return (path_of_route == _DOCUMENT_ROUTE
            and member.startswith(_DOCUMENT_PREFIX)
            and member.endswith(".description"))


def leaked(method, path_of_route, status, body, echoed=()):
    """The codes this answer may not carry, as (member, code); empty when it
    is clean. `body` is text. Anything that is not a successful answer of
    /admin-api, or is not JSON, may carry none at all.

    `echoed` is every string value THIS REQUEST sent (sts_checks.py's
    _request_strings). A member of a successful /admin-api answer whose whole
    text is one of them is the caller's own input handed back -- fuzz run 14's
    `POST /admin-api/authorization-servers/create` stored the description it
    was sent, `STS-AUTHN-0356`, and answered the profile with it -- and
    discloses nothing this service recorded. It is matched whole, so a code
    the service put BESIDE the caller's text, or a code the caller sent that
    reappears in some other member, still fails; and it is this request's
    input only, so text an earlier request stored (a role's description, a
    directory entry's) is still read as a leak, which is the safe direction."""
    admin = path_of_route.startswith("/admin-api/")
    success = isinstance(status, int) and 200 <= status < 300
    if not (admin and success):
        return [("(body)", code) for code in _CODE.findall(body)]
    if (method == "GET"
            and path_of_route in DIAGNOSTIC_ROUTES.values()):
        return []
    try:
        answer = json.loads(body)
    except ValueError:
        return [("(body)", code) for code in _CODE.findall(body)]
    found = []
    for member, text in _strings(answer, ""):
        if (_CODE.search(text) and not _help_text(path_of_route, member)
                and text not in echoed):
            found.extend((member, code) for code in _CODE.findall(text))
    return found


def _main():
    """One JSON case per line in, one JSON answer per line out."""
    if sys.argv[1:] == ["--diagnostic-operations"]:
        print(json.dumps(sorted(DIAGNOSTIC_ROUTES)))
        return
    for line in sys.stdin:
        case = json.loads(line)
        print(json.dumps(leaked(case["method"], case["path"], case["status"],
                                case["body"],
                                frozenset(case.get("echoed", ())))))


if __name__ == "__main__":
    _main()
