// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! The bundled list of the most common passwords (#3040), the half of
//! `common/breached_passwords.ts` that asks nobody: `tables/` holds
//! `common/common_passwords.txt` byte for byte, and `tests/` compares the
//! two. It is in the binary, so there is no list that cannot be read
//! (Node's STS-AUTHN-0647).

use std::collections::HashSet;
use std::sync::LazyLock;

static LIST: LazyLock<HashSet<String>> = LazyLock::new(|| {
    include_str!("../tables/common_passwords.txt")
        .lines()
        .filter(|line| !line.is_empty())
        .map(str::to_lowercase)
        .collect()
});

/// `BreachedPasswords.listed(password)`: compared in lower case.
#[tracing::instrument(level = "debug", skip_all)]
pub fn listed(password: &str) -> bool {
    !password.is_empty() && LIST.contains(&password.to_lowercase())
}
