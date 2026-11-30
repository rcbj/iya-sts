// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/xacml_policy.tsp
//
// Written by hand (#1390). THIS IS THE SOURCE of this object's table:
// `models/tools/generate.mjs` compiles it during the image build and `xacml/xacml_store.ts`
// reads the result. The comments are the ones that sat on these rows there.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

@entry(#{
  id: "xacmlPolicy",
  source: "../xacml/xacml_store",
  container: "ou=policies",
  ownContainer: false,
  authored: true,
  objectClasses: #[
    #{
      name: "xacmlPolicy",
      what: "One XACML 3.0 Policy or PolicySet, stored as the document it was authored as. THIS CONTAINER IS THE POLICY REPOSITORY — an ldapmodify of xacmlPolicyDocument here changes what the PDP decides on the next request."
    }
  ]
})
model XacmlPolicy {
  @attr(#{
    kind: "single",
    what: "The PolicyId or PolicySetId inside the document. DERIVED at write time and used for listing and for resolving a PolicyIdReference; the document is the truth."
  })
  xacmlPolicyId?: string;
  @attr(#{
    kind: "single",
    what: "The XACML 3.0 XML. THIS IS THE POLICY. Everything else on the entry is derived from it."
  })
  xacmlPolicyDocument?: string;
  @attr(#{
    kind: "single",
    what: "The Version attribute of the document. Derived."
  })
  xacmlVersion?: string;
  @attr(#{
    kind: "single",
    what: "\"Policy\" or \"PolicySet\". Derived."
  })
  xacmlKind?: string;
  @attr(#{
    kind: "single",
    what: "The rule- or policy-combining algorithm the document names. Derived, and shown on the console because it is the single most consequential line in a policy."
  })
  xacmlCombiningAlgId?: string;
  @attr(#{
    kind: "single",
    what: "\"TRUE\" or \"FALSE\". A disabled policy stays in the repository and is not evaluated. NOT derived — it is the one thing here that is a fact about the deployment rather than about the document, which is why it is an attribute rather than a comment in the XML."
  })
  xacmlEnabled?: DirectoryBoolean;
  @attr(#{
    kind: "single",
    what: "\"TRUE\" on the policy the PDP starts from. A repository with no root decides nothing and says so; a repository with two is refused at write time rather than picking one."
  })
  xacmlIsRoot?: DirectoryBoolean;
  @attr(#{
    what: "The document's own <Description>, where it has one."
  })
  description?: (string)[];
  // #564: APPLICATION-SCOPED FINE-GRAINED AUTHORIZATION. Two facts about
  // the DEPLOYMENT, like xacmlEnabled, and neither derived from the
  // document — so an edit of the document through any door keeps them.
  @attr(#{
    kind: "single",
    what: "The identifier of the application that OWNS this policy, which decides the details of that application's authorization_details types. Such a policy is never the root, is never reached by a PolicyIdReference from the root, and is never sent to a remote PEP."
  })
  xacmlApplication?: string;
  @attr(#{
    kind: "single",
    what: "When the owning application was deleted. The policy is kept, disabled, for audit, until an administrator removes it."
  })
  xacmlOrphanedAt?: DirectoryTime;
  // #1760: THE REVERSE-PROXY ROUTE A POLICY WAS GENERATED FOR. A fact about
  // the deployment, like xacmlApplication, so an edit of the document
  // through any door keeps it.
  @attr(#{
    kind: "single",
    what: "The remote PEP and route, as the PEP's name, a slash and the route's id, this policy was GENERATED for by the route's Authorization choice (simple or public) on the reverse-proxy route forms or by the generate-pep-route-policy action (#1760). Such a policy is rewritten when the route is saved, renamed with the route and removed with it; it is never the root. It may be edited in the policy editor, and the next save of the route's simple or public choice writes it again — choose an existing policy on the route to keep a hand-written one."
  })
  xacmlPepRoute?: string;
  // #1072: THE DYNAMIC ROLE WHOSE ELIGIBILITY THIS POLICY DECIDES. A fact
  // about the deployment, like xacmlApplication, so an edit of the document
  // through any door keeps it.
  @attr(#{
    kind: "single",
    what: "The role (by its name in ou=roles) that OWNS this policy as its eligibility policy (#1072): the PDP decides it alone, for one person, to say whether they may be offered that dynamic selectable role at sign-in. Such a policy is never the root, is never reached by a PolicyIdReference from the root, and is never sent to a remote PEP."
  })
  xacmlRole?: string;
  // #2352: THE SERVER-ASSIGNED REVISION. Written by the store's reconcile
  // (`XacmlStore.settle()`), never by an author, and never
  // read as the truth about the document: it says WHEN, in the realm's
  // repository counter, this entry last changed.
  @attr(#{
    kind: "single",
    what: "The repository revision at which this policy last changed (#2352): a positive integer this service assigns from the realm's monotonic policy counter whenever the entry's document, its enabled or root flag, or its owner (application, route or role) changes, through any door; its description and orphan mark change no decision and are not changes. Never written by an author; an ldapmodify of it is overwritten at the next reconcile. A remote PEP keeps the highest revision of each document it holds."
  })
  xacmlRevision?: DirectoryInteger;
  @attr(#{
    kind: "single",
    what: "The digest of what xacmlRevision was assigned for (#2352): the name, the document, the enabled and root flags and the owner (application, route, role), not the description or the orphan mark. A change that leaves this digest behind — an ldapmodify, an LDIF restore, a write through the store — is given a new revision at the next reconcile."
  })
  xacmlRevisionDigest?: string;
}

// #2352: THE REPOSITORY'S OWN REVISION, ON THE CONTAINER. `ou=policies`
// is the repository, so what the repository as a whole last reached is
// said on it — persisted in every store mode, the ldif file included, so
// a restart never answers a lower revision than one a PEP already holds.
@entry(#{
  id: "xacmlPolicyRepository",
  source: "catalogue",
  container: "ou=policies",
  ownContainer: true,
  authored: true,
  section: "docs/v1.2.0/ldap-schema.md XACML: `ou=policies` and `ou=peps`",
  note: "The ou=policies container itself, which carries the repository's revision (#2352). Not a policy.",
  objectClasses: #[
    #{
      name: "xacmlPolicyRepository",
      standard: false,
    }
  ]
})
model XacmlPolicyRepository {
  @attr(#{
    kind: "single",
    what: "The realm's policy repository revision (#2352): the highest revision this service has assigned to a change of ou=policies — an add, an edit, an enable or disable, a deletion, a change of root. Assigned from a counter every node and process shares, so it never goes backwards and is never reused. GET /xacml/pep/policies answers it as revision."
  })
  xacmlRepositoryRevision?: DirectoryInteger;
  @attr(#{
    kind: "single",
    what: "The digest of the repository xacmlRepositoryRevision was assigned for (#2352): every entry's name and revision digest. A deletion moves it with no entry left to say so, which is how a deletion raises the revision."
  })
  xacmlRepositoryDigest?: string;
}
