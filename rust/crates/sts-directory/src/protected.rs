// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! THE PROTECTED FIELDS (#2971, `common/protected_fields.ts`): a group's or
//! a role's members, a person's `uid`, `cn` and `sn`, the name of an entry.
//! A write that CHANGES one on an entry that exists needs a principal
//! holding Admin Write, in every mode; a create is the door's own rule.
//!
//! The fields are the model's (`@protectedField`), read from the crate's
//! generated bundle, so a new one is protected here without a line of Rust.
//!
//! **WHO IS WRITING IS AMBIENT, AS IT IS IN NODE.** A door states its
//! principal with [`ProtectedFields::enter`] and every write its handler
//! makes is asked of it; a write with no principal is the service's own (a
//! seed, a sign-in's projection). Node carries the principal in an
//! `AsyncLocalStorage`; here it is a thread's, because the management API's
//! handler runs from the gate to the answer on one thread without
//! suspending. The guard is `!Send`, so a handler that came to hold it
//! across an `.await` would not compile on the runtime's threads rather
//! than lose its principal quietly.
//!
//! **THE PRINCIPAL IS DATA, NOT A CALLBACK.** Node asks the roles again at
//! each write, because its handler may have waited since the gate decided.
//! This handler cannot have: it holds the one copy of the directory its
//! gate read, from before the gate until after the last write. A callback
//! would also deadlock, since it would read the tree the write has locked.

use std::cell::RefCell;
use std::marker::PhantomData;

use sts_core::errors::{codes, ErrorCode};
use sts_ldap::service_dn::normalize_dn;

use crate::entry::Attributes;
use crate::model::DirectoryModel;

/// A narrower grant a door states beside Admin Write (`mayChange`): this
/// principal may change these fields of this one entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grant {
    /// The entry's normalised DN.
    pub dn: String,
    /// The protected fields it may change, lower-cased.
    pub fields: Vec<String>,
}

impl Grant {
    /// A grant of `fields` on the entry at `dn`.
    #[tracing::instrument(level = "debug")]
    pub fn new(dn: &str, fields: &[&str]) -> Grant {
        Grant {
            dn: normalize_dn(Some(dn)),
            fields: fields.iter().map(|f| f.to_lowercase()).collect(),
        }
    }
}

/// Who is writing, as a door states it (`WritePrincipal`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WritePrincipal {
    /// Who, as the door names them, for the refusal. Empty for nobody.
    pub who: String,
    /// Whether they hold ADMIN_WRITE, and what they present carries it.
    pub admin_write: bool,
    /// What they may change without it.
    pub grants: Vec<Grant>,
}

/// One refusal: the fields the write would have changed, and the sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: ErrorCode,
    pub dn: String,
    pub fields: Vec<String>,
    pub sentence: String,
}

#[derive(Default)]
struct Current {
    principal: Option<WritePrincipal>,
    refused: Option<Refusal>,
}

thread_local! {
    static CURRENT: RefCell<Current> = RefCell::default();
    // The fields the door's own code filled where the entry held none.
    static FILLED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// The fields a door filled, until this is dropped.
#[must_use = "the fields are forgotten when the guard is dropped"]
pub struct Filling {
    before: Vec<String>,
    // The guard belongs to the thread whose write it is.
    _thread: PhantomData<*const ()>,
}

impl Drop for Filling {
    fn drop(&mut self) {
        FILLED.with(|f| *f.borrow_mut() = std::mem::take(&mut self.before));
    }
}

/// The principal of the writes made until this is dropped.
#[must_use = "the principal is withdrawn when the guard is dropped"]
pub struct Writing {
    before: Option<Current>,
    // The guard belongs to the thread whose principal it set.
    _thread: PhantomData<*const ()>,
}

impl Writing {
    /// The first refusal the directory made for this principal, so a door
    /// whose action folded it into its own answer can say what it was.
    #[tracing::instrument(level = "debug", skip(self))]
    pub fn refused(&self) -> Option<Refusal> {
        CURRENT.with(|c| c.borrow().refused.clone())
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        let before = self.before.take().unwrap_or_default();
        CURRENT.with(|c| *c.borrow_mut() = before);
    }
}

/// The protected fields, and the question each write is asked.
pub struct ProtectedFields;

impl ProtectedFields {
    /// `as()`: every write this thread makes until the guard is dropped is
    /// `principal`'s.
    #[tracing::instrument(level = "debug")]
    pub fn enter(principal: WritePrincipal) -> Writing {
        Self::set(Some(principal))
    }

    /// `asDirectory()`: the directory's own consequence of a door's act (a
    /// delete taking a DN out of its groups, a rename following it there),
    /// which has no principal.
    #[tracing::instrument(level = "debug")]
    pub fn enter_directory() -> Writing {
        Self::set(None)
    }

    /// `filling()`: the fields the door's own code derived for the writes
    /// made until the guard is dropped (SCIM's `cn` from the names). Giving
    /// an empty field its first value is not changing it, and nobody asked
    /// for it; a field that held a value is asked as ever.
    #[tracing::instrument(level = "debug")]
    pub fn filling(fields: &[&str]) -> Filling {
        let now = fields.iter().map(|f| f.to_lowercase()).collect();
        Filling {
            before: FILLED.with(|f| f.replace(now)),
            _thread: PhantomData,
        }
    }

    fn set(principal: Option<WritePrincipal>) -> Writing {
        let now = Current {
            principal,
            refused: None,
        };
        Writing {
            before: Some(CURRENT.with(|c| c.replace(now))),
            _thread: PhantomData,
        }
    }

    /// `namesFor()`: the protected attributes of the objects filed under an
    /// entry's container, lower-cased. An object with no container (the
    /// back links) is on every entry.
    ///
    /// A hot path (asked at every write), so it carries no span: each would
    /// be one more line per entry of a seed.
    pub fn names_for(dn: &str) -> Vec<String> {
        // The parent's first RDN: the text after the first comma no
        // backslash escapes (RFC 4514 section 2.4).
        let mut escaped = false;
        let cut = dn.char_indices().find(|(_, c)| {
            let here = *c == ',' && !escaped;
            escaped = *c == '\\' && !escaped;
            here
        });
        let rest = cut.map_or("", |(i, _)| &dn[i + 1..]);
        let parent: String = rest
            .split(',')
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_lowercase();
        let mut names: Vec<String> = Vec::new();
        for object in DirectoryModel::get().protected.values() {
            let container = object.container.to_lowercase();
            if !container.is_empty() && container != parent {
                continue;
            }
            for field in &object.fields {
                let lower = field.name.to_lowercase();
                if !names.contains(&lower) {
                    names.push(lower);
                }
            }
        }
        names
    }

    // A value as compared: neither the spaces after a DN's commas nor case
    // make it another value.
    fn comparable(value: &str) -> String {
        value
            .trim()
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(",")
            .to_lowercase()
    }

    /// `changed()`: each protected field whose SET of values differs.
    /// Writing back what an attribute holds, in another order or case,
    /// changes nothing. A hot path with no span, for
    /// [`ProtectedFields::names_for`]'s reason.
    pub fn changed(
        dn: &str,
        before: &Attributes,
        after: &Attributes,
    ) -> Vec<String> {
        let of = |held: &Attributes, name: &str| -> Vec<String> {
            held.get(name)
                .into_iter()
                .flatten()
                .filter(|v| !v.is_empty())
                .map(|v| Self::comparable(v))
                .collect()
        };
        Self::names_for(dn)
            .into_iter()
            .filter(|name| {
                let (was, now) = (of(before, name), of(after, name));
                was.len() != now.len()
                    || was.iter().any(|v| !now.contains(v))
                    || now.iter().any(|v| !was.contains(v))
            })
            .collect()
    }

    /// `sentence()`: what a refusal says, the same at every door.
    #[tracing::instrument(level = "debug")]
    pub fn sentence(who: &str, dn: &str, fields: &[String]) -> String {
        format!(
            "{} may not change {} on {}: {}, which only a principal holding \
             ADMIN_WRITE in this realm (or a token carrying admin:write) may \
             update. Creating an entry is not this rule.",
            if who.is_empty() {
                "This caller".to_string()
            } else {
                format!("\"{who}\"")
            },
            fields.join(", "),
            dn,
            if fields.len() > 1 {
                "they are protected fields"
            } else {
                "it is a protected field"
            }
        )
    }

    /// `refusal()`: why the principal in progress may not replace `before`
    /// with `after`, or `None`. The first one is kept for the door
    /// ([`Writing::refused`]). A hot path with no span, for
    /// [`ProtectedFields::names_for`]'s reason.
    pub fn refusal(
        dn: &str,
        before: &Attributes,
        after: &Attributes,
    ) -> Option<Refusal> {
        CURRENT.with(|current| {
            let mut current = current.borrow_mut();
            let principal = current.principal.as_ref()?;
            if principal.admin_write {
                return None;
            }
            let filled = FILLED.with(|f| f.borrow().clone());
            let fields: Vec<String> = Self::changed(dn, before, after)
                .into_iter()
                .filter(|name| {
                    !filled.contains(name)
                        || before
                            .get(name)
                            .is_some_and(|v| v.iter().any(|v| !v.is_empty()))
                })
                .collect();
            if fields.is_empty() {
                return None;
            }
            let key = normalize_dn(Some(dn));
            if principal.grants.iter().any(|g| {
                g.dn == key && fields.iter().all(|f| g.fields.contains(f))
            }) {
                return None;
            }
            let refused = Refusal {
                code: codes::STS_LDAP_0308,
                dn: dn.to_string(),
                sentence: Self::sentence(&principal.who, dn, &fields),
                fields,
            };
            tracing::info!("directory: {}", refused.sentence);
            current.refused.get_or_insert_with(|| refused.clone());
            Some(refused)
        })
    }
}
