// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHAT A REGISTRATION MAY GIVE SOMEBODY (`common/registration_policy.ts`'s
//! `writeRule()`): the `selfService.*` defaults are judged when they are
//! written, so that nobody who registers is an administrator by a setting.
//!
//! Registration itself is not here. The rule about native registration and
//! mail (`nativeMailRule()`) comes with it.

use std::sync::{Arc, Weak};

use sts_core::errors::{codes, ErrorCode};
use sts_core::settings::{SettingValue, Settings, WriteRule};

use crate::roles::{Roles, NATIVE_ROLES};

const REFUSED_ROLES: [&str; 12] = [
    "ADMIN_READ",
    "ADMIN_WRITE",
    "SECURITY_ADMIN",
    "ADMIN_CONSOLE",
    "REPORT_ADMIN",
    "SSF_MANAGE",
    "REMOTE_PEPS",
    "XACML_USER",
    "AUTHZEN_PEPS",
    "PIV_KEY_RECOVERY",
    "OWNER_READ",
    "OWNER_WRITE",
];
/// Computed membership: nothing that a registration can write.
const NOT_ASSIGNABLE: [&str; 6] = [
    "EVERYBODY",
    "ALL_AUTHENTICATED_USERS",
    "ALL_UNAUTHENTICATED_USERS",
    "ALL_APPLICATIONS",
    "ALL_AUTHENTICATED_APPLICATIONS",
    "ALL_UNAUTHENTICATED_APPLICATIONS",
];
/// Named only where an administrator configured them.
const ALLOWED_ROLES: [&str; 3] =
    ["REPORT_USE", "SSF_READ", "DEVICE_COMPLIANCE"];
const REFUSED_PERMISSIONS: [&str; 10] = [
    "admin:read",
    "admin:write",
    "admin:security",
    "admin:console",
    "report:admin",
    "ssf.manage",
    "owner:read",
    "owner:write",
    "xacml:pep",
    "xacml:pep-audit",
];
const SEED_GROUPS: [&str; 9] = [
    "admin-read",
    "admin-write",
    "security-admin",
    "report-admins",
    "ssf-manage",
    "remote-peps",
    "xacml-users",
    "authzen-peps",
    "piv-key-recovery",
];
const GROUP_SETTINGS: [&str; 7] = [
    "admin.readGroup",
    "admin.writeGroup",
    "admin.securityGroup",
    "roles.remotePepGroup",
    "roles.xacmlUserGroup",
    "roles.authzenPepGroup",
    "roles.pivKeyRecoveryGroup",
];
/// `SELF_ASSERTED`, lower case: what a person says about themselves. The
/// rest of the catalogue somebody else vouches for, and a relying party
/// authorizes on it.
const SELF_ASSERTED: [&str; 16] = [
    "givenname",
    "sn",
    "cn",
    "displayname",
    "middlename",
    "mail",
    "telephonenumber",
    "mobile",
    "preferredlanguage",
    "timezone",
    "street",
    "l",
    "st",
    "postalcode",
    "c",
    "postaladdress",
];

fn refused_by_name(role: &str) -> bool {
    NOT_ASSIGNABLE.contains(&role) || REFUSED_ROLES.contains(&role)
}

fn administers<'a>(mut permissions: impl Iterator<Item = &'a str>) -> bool {
    permissions.any(|one| REFUSED_PERMISSIONS.contains(&one))
}

/// The rule, of the realm it is asked in.
pub struct RegistrationRules {
    settings: Weak<Settings>,
    roles: Weak<Roles>,
}

impl RegistrationRules {
    /// Judges every write of the defaults from now on.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn install(settings: &Arc<Settings>, roles: &Arc<Roles>) {
        settings.add_write_rule(Arc::new(RegistrationRules {
            settings: Arc::downgrade(settings),
            roles: Arc::downgrade(roles),
        }));
    }

    // `roleProblem()`: a role nobody can read is not taken for a harmless
    // one.
    fn refuses_role(&self, name: &str) -> bool {
        if refused_by_name(name) {
            return true;
        }
        if let Some(one) = NATIVE_ROLES.iter().find(|one| one.name == name) {
            return administers(std::iter::once(one.permission));
        }
        let Some(roles) = self.roles.upgrade() else {
            return true;
        };
        match roles.read(name) {
            Some(row) => {
                administers(row.permissions.iter().map(String::as_str))
            }
            None => !ALLOWED_ROLES.contains(&name),
        }
    }

    // `groupProblem()`: a group grants nothing by being one, and those of
    // an administrative role do.
    fn refuses_group(&self, name: &str) -> bool {
        let (Some(settings), Some(roles)) =
            (self.settings.upgrade(), self.roles.upgrade())
        else {
            return true;
        };
        let is = |one: &str| one.trim().to_lowercase() == name.to_lowercase();
        SEED_GROUPS.iter().any(|one| is(one))
            || GROUP_SETTINGS
                .iter()
                .any(|key| is(settings.value_of(key).as_str()))
            || NATIVE_ROLES.iter().any(|one| {
                (refused_by_name(one.name)
                    || administers(std::iter::once(one.permission)))
                    && one.seed_groups.iter().any(|group| is(group))
            })
            || roles.all().iter().any(|row| {
                (refused_by_name(&row.name)
                    || administers(row.permissions.iter().map(String::as_str)))
                    && row.groups.iter().any(|group| is(group))
            })
    }
}

impl WriteRule for RegistrationRules {
    fn problem(
        &self,
        key: &str,
        parsed: &SettingValue,
        _in_realm: bool,
    ) -> Option<(String, ErrorCode)> {
        let named = || {
            let all = parsed.as_list().iter().map(|one| one.trim());
            all.filter(|one| !one.is_empty())
        };
        match key.strip_prefix("selfService.")? {
            "defaultAccountStatus" => {
                let known = ["inactive", "active"].contains(&parsed.as_str());
                (!known).then(|| {
                    let said =
                        "The default account status is inactive or active.";
                    (said.to_string(), codes::STS_SREG_0025)
                })
            }
            "requiredAttributes" => {
                let all = parsed.as_list().iter();
                let mut other = all.filter(|one| {
                    let name = one.trim().to_lowercase();
                    !SELF_ASSERTED.contains(&name.as_str())
                });
                let one = other.next()?;
                let said = format!(
                    "\"{one}\" is not an attribute self-registration can \
                     require."
                );
                Some((said, codes::STS_SREG_0024))
            }
            "defaultRoles" => {
                let one = named().find(|one| self.refuses_role(one))?;
                let said = format!(
                    "Self-registration cannot grant the role \"{one}\"."
                );
                Some((said, codes::STS_SREG_0012))
            }
            "defaultGroups" => {
                let one = named().find(|one| self.refuses_group(one))?;
                let said = format!(
                    "Self-registration cannot put a person in the group \
                     \"{one}\"."
                );
                Some((said, codes::STS_SREG_0012))
            }
            _ => None,
        }
    }
}
