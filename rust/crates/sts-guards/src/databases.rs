// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! WHERE A TEST'S DATABASE IS, asked here and nowhere else
//! (`tests/test_inputs.rs` holds that).
//!
//! A test that needs a database and is given none passes without having
//! checked anything, and says so on a stream nobody reads. With
//! `STS_TEST_REQUIRE_DATABASES=1` it fails: a run that is to prove the store
//! sets that, and one address for each of [`Database`].

use std::path::PathBuf;

/// Set to `1`: a database test without its address fails.
const REQUIRED: &str = "STS_TEST_REQUIRE_DATABASES";

/// The databases the tests know. Each is built from its engine's
/// `schema.sql` and is used by nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Database {
    /// PostgreSQL, as an account that may do anything.
    Postgres,
    /// MariaDB, the same.
    Mariadb,
    /// PostgreSQL again, for the tests of two whole services: a store opens
    /// only for the key-encryption key it was sealed under, and theirs is
    /// another.
    Services,
    /// PostgreSQL once more, for GNAP's two nodes, whose key is a third.
    Gnap,
    /// And PostgreSQL for federation's two nodes, with a key of its own.
    Federation,
    /// And one for OpenID Federation's two nodes, the same way.
    Oidfed,
    /// PostgreSQL for the test that makes its store one of a later version,
    /// which no other test may meet.
    Version,
    /// MariaDB, the same.
    VersionMariadb,
    /// PostgreSQL, empty and with nobody connected: a template each test of
    /// a restart copies for itself.
    Seed,
    /// MariaDB for the tests of two whole services, as [`Database::Services`].
    ServicesMariadb,
    /// MariaDB, where each test of a restart makes a database of its own.
    SeedMariadb,
}

impl Database {
    fn variable(self) -> &'static str {
        match self {
            Database::Postgres => "STS_TEST_DATABASE_URL",
            Database::Mariadb => "STS_TEST_MARIADB_URL",
            Database::Services => "STS_TEST_SSF_DATABASE_URL",
            Database::Gnap => "STS_TEST_GNAP_DATABASE_URL",
            Database::Federation => "STS_TEST_FEDERATION_DATABASE_URL",
            Database::Oidfed => "STS_TEST_OIDFED_DATABASE_URL",
            Database::Version => "STS_TEST_VERSION_DATABASE_URL",
            Database::VersionMariadb => "STS_TEST_VERSION_MARIADB_URL",
            Database::Seed => "STS_TEST_SEED_DATABASE_URL",
            Database::ServicesMariadb => "STS_TEST_SERVICES_MARIADB_URL",
            Database::SeedMariadb => "STS_TEST_SEED_MARIADB_URL",
        }
    }

    /// Its address, or `None` where the test is to end there.
    ///
    /// # Panics
    ///
    /// Where none is given and the run requires one.
    pub fn address(self) -> Option<String> {
        let name = self.variable();
        let given = std::env::var(name).ok().filter(|a| !a.is_empty());
        if given.is_none() {
            let required = std::env::var(REQUIRED).is_ok_and(|v| v == "1");
            assert!(!required, "{REQUIRED} is set and {name} is not");
            eprintln!("{name} is not set: not checked");
        }
        given
    }

    /// The file with the certificate its server is trusted by, which the
    /// run gives beside the address of either [`Database::Seed`].
    ///
    /// # Panics
    ///
    /// Where the run gives none.
    pub fn certificate(self) -> String {
        let name = match self {
            Database::SeedMariadb => "STS_TEST_SEED_MARIADB_CA",
            _ => "STS_TEST_SEED_DATABASE_CA",
        };
        let given = std::env::var(name).ok();
        assert!(given.is_some(), "{name} is not set beside its address");
        given.unwrap_or_default()
    }

    /// The address for an account with the application role's rights, where
    /// the run has one, or else [`Database::address`].
    pub fn address_of_the_role(self) -> Option<String> {
        let name = match self {
            Database::Mariadb => "STS_TEST_MARIADB_APP_URL",
            Database::Version => "STS_TEST_VERSION_DATABASE_APP_URL",
            Database::VersionMariadb => "STS_TEST_VERSION_MARIADB_APP_URL",
            _ => "STS_TEST_DATABASE_APP_URL",
        };
        std::env::var(name).ok().or_else(|| self.address())
    }

    /// The address for the account that owns it, for what a test does to
    /// the database itself. A run that gives a service's tests the
    /// application role's names it apart.
    pub fn address_of_the_owner(self) -> Option<String> {
        let owner = match self {
            Database::ServicesMariadb => {
                std::env::var("STS_TEST_SERVICES_MARIADB_OWNER_URL").ok()
            }
            _ => None,
        };
        owner.or_else(|| self.address())
    }
}

/// The command that is Node's own transaction registry: `node` and the path
/// of `tests/tools/transactions-interop.js`. By hand too.
pub fn node_transactions() -> Option<String> {
    let given = std::env::var("STS_TEST_NODE_TRANSACTIONS").ok();
    if given.is_none() {
        eprintln!("STS_TEST_NODE_TRANSACTIONS is not set: Node is not asked");
    }
    given
}

/// A command for the shell, told which database to use.
pub fn shell_over(command: &str, url: &str) -> std::process::Command {
    let mut shell = std::process::Command::new("sh");
    shell.arg("-c").arg(command);
    shell.env("STS_TEST_DATABASE_URL", url);
    shell
}

/// The database and the directory of a proof whose other half is Node's
/// (`tests/tools/*-interop.js`), either engine's by the address. It is run
/// by hand, so a run that requires its databases does not require this.
pub fn interop() -> Option<(String, PathBuf)> {
    let Ok(dir) = std::env::var("STS_INTEROP_DIR") else {
        eprintln!("STS_INTEROP_DIR is not set: not checked against Node");
        return None;
    };
    Some((Database::Postgres.address()?, PathBuf::from(dir)))
}
