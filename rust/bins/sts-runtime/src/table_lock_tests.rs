// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! A table of the tests' database that somebody else has locked, so that
//! what a node wants to read or store there fails.

#![allow(clippy::unwrap_used)] // tests

use mysql_async::prelude::Queryable as _;
use sts_guards::databases::Database;

/// Whom a lock keeps waiting.
#[derive(Clone, Copy)]
pub(crate) enum Keeps {
    /// Readers and writers.
    Everybody,
    Writers,
}

/// Held until it is let go.
pub(crate) enum Lock {
    Postgres(tokio_postgres::Client),
    Mariadb(Box<mysql_async::Conn>),
}

impl Lock {
    /// `which` is the store's mode and address.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn taken(
        which: (&str, &str),
        table: &str,
        keeps: Keeps,
    ) -> Lock {
        let lock = Lock::open(which).await;
        let sql = match (&lock, keeps) {
            (Lock::Postgres(_), Keeps::Everybody) => {
                format!("BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE")
            }
            (Lock::Postgres(_), Keeps::Writers) => {
                format!("BEGIN; LOCK TABLE {table} IN EXCLUSIVE MODE")
            }
            (Lock::Mariadb(_), Keeps::Everybody) => {
                format!("LOCK TABLES {table} WRITE")
            }
            (Lock::Mariadb(_), Keeps::Writers) => {
                format!("LOCK TABLES {table} READ")
            }
        };
        lock.run(&sql).await
    }

    async fn open((mode, url): (&str, &str)) -> Lock {
        if mode == "mariadb" {
            let ssl = mysql_async::SslOpts::default()
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true);
            // The application role may not lock a table there.
            let url = Database::ServicesMariadb.address_of_the_owner();
            let opts = mysql_async::Opts::from_url(&url.unwrap()).unwrap();
            let opts = mysql_async::OptsBuilder::from_opts(opts)
                .prefer_socket(false)
                .ssl_opts(ssl);
            let conn = mysql_async::Conn::new(opts).await.unwrap();
            return Lock::Mariadb(Box::new(conn));
        }
        use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
        let mut tls = SslConnector::builder(SslMethod::tls()).unwrap();
        tls.set_verify(SslVerifyMode::NONE);
        let tls = postgres_openssl::MakeTlsConnector::new(tls.build());
        let (client, link) = tokio_postgres::connect(url, tls).await.unwrap();
        tokio::spawn(link);
        Lock::Postgres(client)
    }

    async fn run(mut self, sql: &str) -> Lock {
        match &mut self {
            Lock::Postgres(client) => client.batch_execute(sql).await.unwrap(),
            Lock::Mariadb(conn) => conn.query_drop(sql).await.unwrap(),
        }
        self
    }

    /// Lets go of it, and runs a statement then.
    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn let_go_and(self, sql: &str) {
        let ends = match &self {
            Lock::Postgres(_) => "COMMIT",
            Lock::Mariadb(_) => "UNLOCK TABLES",
        };
        let mut done = self.run(ends).await;
        if !sql.is_empty() {
            done = done.run(sql).await;
        }
        if let Lock::Mariadb(conn) = done {
            conn.disconnect().await.unwrap();
        }
    }

    #[tracing::instrument(level = "debug", skip_all)]
    pub(crate) async fn let_go(self) {
        self.let_go_and("").await;
    }
}
