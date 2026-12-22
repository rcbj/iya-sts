// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHETHER AN ACCOUNT IS DISABLED, WITH "COULD NOT TELL" KEPT APART
//! (#2865: `credentials.accountDisabledState()` and
//! `AccountState.disabledState()`).
//!
//! **A directory that exists and cannot be read answers DISABLED at a
//! door**: a door that cannot tell does not open, so everybody it asks
//! about is refused until the directory answers. A caller for whom
//! "disabled" is a reason to ACT — skip a write as already done, end a
//! session for good — must not read "could not tell" as disabled, and
//! matches on [`AccountLock::Unknown`] instead of asking
//! [`AccountLock::refuses`].

/// `'disabled' | 'enabled' | 'unknown'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountLock {
    /// Not locked, or nothing can be asked: no name, no store.
    Enabled,
    /// `pwdAccountLockedTime` is set on the entry.
    Disabled,
    /// The directory's read failed (logged, STS-AUTHN-0642).
    Unknown,
}

impl AccountLock {
    // A HOT PATH: asked at every door and every session read, so none of
    // these carries a span.

    /// A lock that was read.
    pub fn of(disabled: bool) -> AccountLock {
        if disabled {
            AccountLock::Disabled
        } else {
            AccountLock::Enabled
        }
    }

    /// `accountDisabled()`: whether a door refuses — anything but enabled.
    #[tracing::instrument(level = "debug")]
    pub fn refuses(self) -> bool {
        self != AccountLock::Enabled
    }

    /// Node's word for the state.
    #[tracing::instrument(level = "debug")]
    pub fn as_str(self) -> &'static str {
        match self {
            AccountLock::Enabled => "enabled",
            AccountLock::Disabled => "disabled",
            AccountLock::Unknown => "unknown",
        }
    }

    /// The state Node's word names; anything else could not be told.
    #[tracing::instrument(level = "debug")]
    pub fn named(word: &str) -> AccountLock {
        match word {
            "enabled" => AccountLock::Enabled,
            "disabled" => AccountLock::Disabled,
            _ => AccountLock::Unknown,
        }
    }

    /// `disabledState()`'s two questions: the name as given, and — unless
    /// that one is already disabled — the key it is filed under, whose
    /// answer wins where it is not `enabled`.
    #[tracing::instrument(level = "debug", skip_all)]
    pub fn or_keyed(self, keyed: impl FnOnce() -> AccountLock) -> AccountLock {
        if self == AccountLock::Disabled {
            return self;
        }
        match keyed() {
            AccountLock::Enabled => self,
            other => other,
        }
    }
}
