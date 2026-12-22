// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1
//
// File: models/directory/operational.tsp
//
// Written by hand (#1390). THIS IS THE SOURCE of this object's table.

import "../lib/model_lib.tsp";

using IyaSts.ModelLib;

namespace IyaSts.Directory;

@entry(#{
  id: "operational",
  source: "catalogue",
  container: "",
  ownContainer: true,
  authored: true,
  section: "docs/v1.3.x/ldap-schema.md Operational attributes",
  note: "Returned or computed for an entry. Not a container.",
  objectClasses: #[]
})
model Operational {
  @attr(#{what: "RFC 4530. Assigned at creation and kept through a rename."})
  entryUUID?: string;
  @attr(#{what: "RFC 4512 generalized time."})
  createTimestamp?: string;
  @attr(#{what: "RFC 4512 generalized time."})
  modifyTimestamp?: string;
  @attr(#{what: "RFC 5020. Computed at search time."})
  entryDN?: string;
  @attr(#{kind: "multi", what: "The losing entryUUID of a two-process create race."})
  stsEntryUuidAlias?: (string)[];
  @protectedField(#{why: "The back-link of group membership (#1622). The directory writes it; no client may, administrator included."})
  @attr(#{kind: "multi", what: "The groups that list this entry (#1622): the DN of every group whose member, uniqueMember or memberUid names it, directly; nested groups are not expanded. Kept by the directory from the groups' own lists on every membership write, and read-only to clients: an LDAP add or modify naming it is refused in every mode."})
  memberOf?: (DirectoryDn)[];
  @protectedField(#{why: "The back-link of role membership (#1622). The directory writes it; no client may, administrator included."})
  @attr(#{kind: "multi", what: "The roles that name this entry (#1622): the DN of every role under ou=roles whose roleMemberUser names this person, whose roleMemberApplication names this application, or whose roleMemberGroup names this group. Direct only: a person holding a role through a group carries no value for it. Kept by the directory, read-only to clients."})
  stsMemberOfRole?: (DirectoryDn)[];
  @attr(#{kind: "single", what: "On a realm's base entry: the back-link scheme its directory has been brought to (#1622). Absent is before #1622, when memberOf was written by clients; the realm's first back-link repair drops every such value no group's member list backs, records each in the audit log (directory.memberof-dropped), and sets 1."})
  stsBackLinkVersion?: string;
}
