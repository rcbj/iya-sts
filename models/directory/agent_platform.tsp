// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/agent_platform.tsp
//
// Written by hand (#3028, section 20). THIS IS THE SOURCE of one platform
// registration: an outside issuer whose Workload Authorization Grants or
// Identity Assertion Authorization Grants this realm redeems. The attribute
// numbers are the OIDs, from 1780, and 2120 for the rules; the class is stsAgentPlatform (40).
// A registration authorizes nothing by itself.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

@entry(#{
  id: "agentPlatform",
  source: "./agent_platforms",
  container: "ou=agentPlatforms",
  ownContainer: true,
  authored: true,
  section: "docs/v1.3.x/agent-tokens.md",
  note: "One outside platform whose agent assertions this realm redeems, made by a Security Administrator. It says who is believed, and authorizes nothing by itself.",
  key: "cn",
  naming: #{
    attribute: "cn",
    what: "The registration id, a UUID this service assigns."
  },
  objectClasses: #[
    #{
      name: "top",
      standard: true,
      what: "The abstract class every entry carries."
    },
    #{
      name: "stsAgentPlatform",
      where: "this service (#3028)",
      standard: false,
      what: "A platform registration: the issuer, its keys, its tenant, and the limits a redeemed grant is held to. Not an agent."
    }
  ]
})
model AgentPlatform {
  @protectedField(#{why: "It names the entry: the registration id, a UUID."})
  @attr(#{
    kind: "single",
    what: "The registration id, a UUID this service assigns."
  })
  cn?: string;

  // OID 1780.
  @attr(#{
    kind: "single",
    what: "The name an administrator reads. It is never matched."
  })
  stsAgentPlatformName?: string;

  // OID 1781.
  @attr(#{
    kind: "single",
    what: "Which grant this registration redeems: wag, a Workload Authorization Grant, or id-jag, an Identity Assertion Authorization Grant. Never both."
  })
  stsAgentPlatformProfile?: string;

  // OID 1782.
  @attr(#{
    kind: "single",
    what: "The issuer identifier, an https URL. An assertion matches when its iss is this exact string."
  })
  stsAgentPlatformIssuer?: string;

  // OID 1783.
  @attr(#{
    kind: "single",
    what: "The claim that tells the tenants of one issuer apart, or absent. An assertion without the claim does not match."
  })
  stsAgentPlatformTenantClaim?: string;

  // OID 1784.
  @attr(#{
    kind: "single",
    what: "The value that claim must have, compared exactly."
  })
  stsAgentPlatformTenantValue?: string;

  // OID 1785.
  @attr(#{
    kind: "single",
    what: "The JWK Set the issuer signs with, public keys only. With stsAgentPlatformJwksUri it is one or the other. No key an assertion carries is ever used."
  })
  stsAgentPlatformJwks?: string;

  // OID 1786.
  @attr(#{
    kind: "single",
    what: "The https URL the JWK Set is fetched from."
  })
  stsAgentPlatformJwksUri?: string;

  // OID 1787.
  @attr(#{
    kind: "single",
    what: "The person every agent of a wag registration acts for. A redeemed grant needs a live delegation from them."
  })
  stsAgentPlatformSponsor?: string;

  // OID 1788.
  @attr(#{
    kind: "multi",
    what: "A scope a grant of this registration may carry. Empty allows nothing."
  })
  stsAgentPlatformScope?: string[];

  // OID 1789.
  @attr(#{
    kind: "multi",
    what: "An audience a grant of this registration may be for. Empty allows nothing."
  })
  stsAgentPlatformAudience?: string[];

  // OID 1790.
  @attr(#{
    kind: "single",
    what: "The agent host the holds are asked about, by its id."
  })
  stsAgentPlatformHost?: string;

  // OID 1791.
  @attr(#{
    kind: "single",
    what: "TRUE when an unknown workload of this issuer is registered as an agent the first time it presents a grant. Absent is off."
  })
  stsAgentPlatformFirstUse?: DirectoryBoolean;

  // OID 1792.
  @attr(#{
    kind: "single",
    what: "How many agents first use may register, at most 100."
  })
  stsAgentPlatformAgentLimit?: DirectoryInteger;

  // OID 1793.
  @attr(#{
    kind: "single",
    what: "How many days the delegation that first use records lasts."
  })
  stsAgentPlatformDelegationDays?: DirectoryInteger;

  // OID 1794.
  @attr(#{
    kind: "single",
    what: "The federation relationship whose links say which person an id-jag subject is."
  })
  stsAgentPlatformFederation?: string;

  // OID 1795.
  @attr(#{
    kind: "single",
    what: "active or suspended. Nothing of a suspended registration is accepted."
  })
  stsAgentPlatformStatus?: string;

  // OID 1796.
  @attr(#{
    kind: "single",
    what: "Who registered it."
  })
  stsAgentPlatformCreatedBy?: string;

  // OID 1797.
  @attr(#{
    kind: "multi",
    what: "An operation the delegation made at a first use lists. First use needs one."
  })
  stsAgentPlatformOperation?: string[];

  // OID 1798.
  @attr(#{
    kind: "single",
    what: "TRUE when the issuer's keys are found from the metadata it publishes (RFC 8414 or OpenID Connect Discovery), whose issuer has to be stsAgentPlatformIssuer exactly. It takes the place of stsAgentPlatformJwks and stsAgentPlatformJwksUri. Absent is off."
  })
  stsAgentPlatformIssuerMetadata?: DirectoryBoolean;

  // OID 1799.
  @attr(#{
    kind: "single",
    what: "Who may present an assertion: assertion, only the holder of the key the assertion names; request, whoever proves a key, to which the token is bound; none, anybody, for a wag registration only. Absent is request. An assertion that names a key is its holder's whatever this says."
  })
  stsAgentPlatformBinding?: string;

  // OID 2120.
  @attr(#{
    kind: "multi",
    what: "A rule that turns what a wag assertion says about its agent into scopes, as JSON: claim, value, scopes, and audiences where the rule is not for all of them. With any rule, a scope no rule allows is not issued. A rule only takes away from what the registration, the delegation and the policies allow."
  })
  stsAgentPlatformRule?: string[];
}
