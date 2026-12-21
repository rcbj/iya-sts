-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
-- SPDX-License-Identifier: BUSL-1.1
--
-- File: mariadb/schema.sql
--
-- ---------------------------------------------------------------------------
-- THE STORE'S SCHEMA ON MARIADB 11.8, BUILT ONCE BY AN OWNER (#677).
--
-- PostgreSQL is and stays this service's primary store, and
-- `postgres/schema.sql` is its schema. This is the same schema translated for
-- MariaDB, the second engine the suite runs against: the same 41 tables of
-- `postgres/schema.sql`, plus `sts_ldap_entry_keys` (MariaDB has no GIN
-- index, so the directory's JSON lookup columns get a table the engine can
-- index), at the same schema version. `mariadb/CLAUDE.md` says what was
-- translated how, every size limit, and every PostgreSQL feature left out
-- and what replaces it.
--
-- THE SAME SPLIT AS POSTGRESQL'S: an OWNER runs this script, and the
-- APPLICATION account it creates at the bottom reads and writes rows and can
-- do nothing else — no CREATE, no ALTER, no DROP.
--
-- ---------------------------------------------------------------------------
-- RUNNING IT.
--
--   mariadb -u root -p sts < mariadb/schema.sql
--
-- runs it in the database `sts` with the defaults (`sts_app` / `sts_app`,
-- from any host, TLS not required). To name them, set the client variables
-- when the session opens — `--init-command` runs before the script:
--
--   mariadb -u root -p \
--     --init-command="SET @sts_app_user='iya_sts', \
--       @sts_app_password='...', @sts_app_host='%', @sts_app_require_ssl=1" \
--     sts < mariadb/schema.sql
--
-- IT IS IDEMPOTENT. Every object is `IF NOT EXISTS`, and the account's
-- privileges are revoked and granted again, so running it twice changes
-- nothing — except the password, which is set every time so that rotating it
-- is running this file again. MariaDB commits every DDL statement on its own,
-- so unlike PostgreSQL's script this one is NOT one transaction: a run that
-- stops half way is finished by running it again.
--
-- ---------------------------------------------------------------------------
-- IT IS WRITTEN DOWN TWICE. `persistence/schema_mariadb.js` holds every
-- CREATE below as `SCHEMA_OBJECTS`, statement for statement modulo
-- whitespace, for a driver that creates what is missing. EDIT BOTH, IN ONE
-- CHANGE.
-- ---------------------------------------------------------------------------

-- THE SERVICE'S OWN SESSION (`persistence/knex_store.js`, MARIADB_SESSION),
-- so the DDL is checked as strictly as the rows will be — PLUS
-- `NO_BACKSLASH_ESCAPES`, which the service's session leaves out (`mysql2`
-- escapes bound values with a backslash on the client) and this script needs:
-- the password below is quoted by doubling quotes, which is only the whole of
-- quoting when a backslash is an ordinary character. This script is run by
-- the `mariadb` client, which binds nothing.
SET NAMES utf8mb4 COLLATE utf8mb4_nopad_bin;
SET SESSION time_zone = '+00:00';
SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ENGINE_SUBSTITUTION,PIPES_AS_CONCAT,NO_BACKSLASH_ESCAPES,ERROR_FOR_DIVISION_BY_ZERO';

-- THE FOUR PARAMETERS. A user variable that was never set is NULL, so a value
-- given with `--init-command` wins and a run with none takes the default.
SET @sts_app_user := COALESCE(@sts_app_user, 'sts_app');
-- Whether a password was GIVEN (#2412): only then is an existing account's
-- password set, so a re-run against a service that rotates its own database
-- password does not put the default back.
SET @sts_app_password_given := @sts_app_password IS NOT NULL;
SET @sts_app_password := COALESCE(@sts_app_password, 'sts_app');
SET @sts_app_host := COALESCE(@sts_app_host, '%');
SET @sts_app_require_ssl := COALESCE(@sts_app_require_ssl, 0);

-- ---------------------------------------------------------------------------
-- EVERY TABLE IS `utf8mb4_nopad_bin`, NOT `utf8mb4_bin`. Both compare bytes,
-- so 'A' <> 'a' as in PostgreSQL — but `utf8mb4_bin` is a PAD SPACE
-- collation, under which 'uid=a' and 'uid=a ' are one primary key (tried on
-- 11.8: a duplicate-key error), and PostgreSQL holds them as two. The NO PAD
-- collation is the one that compares as PostgreSQL does. (A JSON column is
-- `utf8mb4_bin` whatever the table says: MariaDB fixes it for the type.)
-- ---------------------------------------------------------------------------

-- ---------------------------------------------------------------------------
-- THE DIRECTORY.
-- ---------------------------------------------------------------------------

--@table sts_ldap_entries

--@index sts_ldap_entries_realm
--@index sts_ldap_entries_parent
--@index sts_ldap_entries_rdn
-- PostgreSQL's are partial, on the children of `ou=users` only; these are
-- whole (`mariadb/CLAUDE.md`).
--@index sts_ldap_entries_created
--@index sts_ldap_entries_modified

-- WHAT POSTGRESQL'S GIN INDEXES OVER THE JSON LOOKUP COLUMNS ANSWER: one row
-- per (entry, kind, key) — `name_keys`, `mail_keys`, `uuid_keys`,
-- `class_keys`, `value_keys`, `attr_names` and the keys of `dek_keys` — that
-- the driver writes in the entry's own transaction.
--@table sts_ldap_entry_keys

--@index sts_ldap_entry_keys_entry

-- THE COUNTS, KEPT. PostgreSQL maintains these with statement triggers over
-- transition tables; MariaDB has row triggers only, so this script creates
-- NO trigger and NO function and the driver maintains them. `txid` is the
-- per-transaction id the driver generates, where PostgreSQL's is
-- `pg_current_xact_id()`.
--@table sts_ldap_dek_counts

--@table sts_ldap_dek_deltas

--@index sts_ldap_dek_deltas_txid

--@table sts_ldap_counts

--@table sts_ldap_count_deltas

--@index sts_ldap_count_deltas_txid

-- ---------------------------------------------------------------------------
-- REALMS, SETTINGS, KEYS, WHAT WAS MINTED, SESSIONS, THE CHANGE LOG.
-- ---------------------------------------------------------------------------

--@table sts_realms

--@table sts_appconfig

--@table sts_keys

--@table sts_minted

--@index sts_minted_handle
-- PostgreSQL's is the BRIN `sts_minted_written_brin`; this is the B-tree it
-- replaced there, under that B-tree's name.
--@index sts_minted_written
--@index sts_minted_expires

--@table sts_sessions

-- PostgreSQL's eight are partial (`WHERE … <> ''`, `chosen`, `IS NOT NULL`);
-- these are whole. `sts_sessions_subject_band` is still not among them.
-- `sts_sessions_started` is the eighth. Its marker follows `sts_schema`:
-- driver order 78 is the next free number, and this script's order is that.
--@index sts_sessions_subject
--@index sts_sessions_username
--@index sts_sessions_expires
--@index sts_sessions_parent
--@index sts_sessions_credential
--@index sts_sessions_partner
--@index sts_sessions_surface

--@table sts_minted_index

--@index sts_minted_index_key
--@index sts_minted_index_sort

--@table sts_changes

--@index sts_changes_at

-- THE WRITING TRANSACTION'S NUMBER (#1590 P5, schema version 35). On a store
-- an older build made, the table above already exists, so the column is
-- added here. A role that may not ALTER cannot add it at open
-- (STS-STORE-0029), and this script, run by the owner, does.
ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn BIGINT;

--@table sts_used_assertions

--@index sts_used_assertions_expiry

-- ---------------------------------------------------------------------------
-- THE CLUSTER.
-- ---------------------------------------------------------------------------

--@table sts_cluster_nodes

--@index sts_cluster_nodes_expiry

--@table sts_cluster_leases

--@table sts_cluster_claims

--@index sts_cluster_claims_expiry

--@table sts_cluster_secrets

--@table sts_cluster_locks

--@table sts_cluster_counters

--@table sts_cluster_windows

--@index sts_cluster_windows_expiry

--@table sts_cluster_budgets

--@index sts_cluster_budgets_expiry

--@table sts_node_snapshots

--@table sts_change_readers

-- ---------------------------------------------------------------------------
-- RISK SCORING.
-- ---------------------------------------------------------------------------

--@table sts_risk_datasets

--@table sts_risk_dataset_versions

--@table sts_risk_dataset_blobs

--@table sts_risk_geo_locations

--@table sts_risk_geo_ranges

--@table sts_risk_asn_ranges

--@table sts_risk_ip_lists

--@table sts_risk_fido_authenticators

--@index sts_risk_fido_by_key

--@table sts_risk_assessments

--@index sts_risk_assessments_subject
--@index sts_risk_assessments_session
--@index sts_risk_assessments_at

--@table sts_risk_feature_counts

--@index sts_risk_feature_counts_age

-- `id` is PostgreSQL's `bigserial`; InnoDB wants an AUTO_INCREMENT column
-- first in some index, and the primary key starts with `realm`, so the table
-- carries `KEY (id)` as well.
--@table sts_risk_failures

--@index sts_risk_failures_subject
--@index sts_risk_failures_name
--@index sts_risk_failures_prefix
--@index sts_risk_failures_at

--@table sts_risk_session_context

--@table sts_risk_subjects

--@table sts_risk_terms_acceptances

--@index sts_risk_terms_acceptances_provider

-- ---------------------------------------------------------------------------
-- CELLS, REPORTS, AND THE VERSION.
-- ---------------------------------------------------------------------------

--@table sts_cell_routing

--@table sts_report_artifacts

--@table sts_report_artifact_pieces

--@table sts_schema

-- #882. Driver order 78 follows `sts_schema`, so the index is here.
--@index sts_sessions_started

-- THE AUDIT LOG, APPEND-ONLY (#1616, schema version 33; ASVS 5.0.0 16.4.2),
-- after the session index because driver order 79 follows it:
-- PostgreSQL's table and its two functions, here procedures. Each is ONE
-- statement, so this file needs no DELIMITER. SQL SECURITY DEFINER: they run
-- as the account running this file, and the application account may call
-- them and may not DELETE from the table (the per-table grants below).
--@table sts_audit

--@index sts_audit_at

-- ---------------------------------------------------------------------------
-- THE TRANSACTION REGISTRY (#2447): PostgreSQL's `sts_transactions`, one row
-- per identifier so a protected account operation redeems it exactly once.
-- The primary key is the SHA-256 of the identifier. `status_hash` is the
-- SHA-256 of the status secret, rewritten to `tombstone:` plus the primary
-- key when the body is purged. The winner is one conditional UPDATE on this
-- table, which is why it is global: a copy per cell would accept one
-- identifier once per cell. Nothing stored is the identifier or the secret.
-- Times are milliseconds of the database clock. Widths match the values the
-- service stores, so a redeem compares the same text on either engine.
-- Driver order 81 follows `sts_audit_at` (80), so the marker is here: the
-- generated object list and this script are the same sequence.
-- ---------------------------------------------------------------------------
--@table sts_transactions

--@index sts_transactions_expiry

--@index sts_transactions_finished

--@index sts_transactions_pending

-- A create counts its own realm's live rows through `sts_transactions_live`
-- and stops at the cap; the tombstone sweep walks `sts_transactions_tombstoned`
-- to keep the newest `transactions.maxTombstones` (#2482).
--@index sts_transactions_live

--@index sts_transactions_tombstoned

-- WHEN A REALM WENT, BY THE DATABASE'S CLOCK (#2585): PostgreSQL's
-- `sts_audit_realm_gone`, argued there. The application account may read it
-- (its per-table grant is SELECT) and nothing more; the four triggers below
-- write it, as the account that ran this file — a trigger runs as its
-- DEFINER, and the application account holds no TRIGGER privilege to drop
-- one. `gone_at` is NULL while the realm is live.
--@table sts_audit_realm_gone

-- THE CLOCK IS SYSDATE() (#2585), never UNIX_TIMESTAMP() with no argument
-- or NOW(): those read the session's `timestamp`, which any account may SET
-- — measured on 11.8, an account holding SELECT and INSERT alone set it
-- thirty years ahead — and inside a SQL SECURITY DEFINER routine or a
-- trigger the session is still the caller's. SYSDATE() is the server's
-- clock whatever the session sets (unless the server runs with
-- --sysdate-is-now, which is the owner's to leave off). UNIX_TIMESTAMP()
-- reads the DATETIME back in the same session time zone, so the epoch is
-- right but for the hour a DST change repeats, far inside thirty days.
-- Each trigger is one statement, as every routine here is, so the file
-- needs no DELIMITER. A trigger, like a stored function, needs SUPER (or
-- log_bin_trust_function_creators) where binary logging is on.
CREATE OR REPLACE TRIGGER sts_realms_audit_gone_insert AFTER INSERT ON sts_realms FOR EACH ROW INSERT INTO sts_audit_realm_gone (realm, gone_at) VALUES (NEW.id, IF(NEW.retiring_at IS NULL, NULL, UNIX_TIMESTAMP(SYSDATE()) * 1000)) ON DUPLICATE KEY UPDATE gone_at = IF(VALUES(gone_at) IS NULL, NULL, COALESCE(gone_at, VALUES(gone_at)));

CREATE OR REPLACE TRIGGER sts_realms_audit_gone_update AFTER UPDATE ON sts_realms FOR EACH ROW INSERT INTO sts_audit_realm_gone (realm, gone_at) VALUES (NEW.id, IF(NEW.retiring_at IS NULL, NULL, UNIX_TIMESTAMP(SYSDATE()) * 1000)) ON DUPLICATE KEY UPDATE gone_at = IF(VALUES(gone_at) IS NULL, NULL, COALESCE(gone_at, VALUES(gone_at)));

CREATE OR REPLACE TRIGGER sts_realms_audit_gone_rename AFTER UPDATE ON sts_realms FOR EACH ROW INSERT INTO sts_audit_realm_gone (realm, gone_at) SELECT OLD.id, UNIX_TIMESTAMP(SYSDATE()) * 1000 FROM DUAL WHERE OLD.id <> NEW.id ON DUPLICATE KEY UPDATE gone_at = COALESCE(sts_audit_realm_gone.gone_at, VALUES(gone_at));

CREATE OR REPLACE TRIGGER sts_realms_audit_gone_delete AFTER DELETE ON sts_realms FOR EACH ROW INSERT INTO sts_audit_realm_gone (realm, gone_at) VALUES (OLD.id, UNIX_TIMESTAMP(SYSDATE()) * 1000) ON DUPLICATE KEY UPDATE gone_at = COALESCE(gone_at, VALUES(gone_at));

-- Everything in a realm older than its newest `p_keep` rows, keeping at
-- least 1000 whatever it is asked — the caller is the account this table is
-- protected from. (PostgreSQL's sts_audit_retain() argues it.) And, in both
-- procedures, only rows older than thirty days (2592000000 ms, #2403):
-- PostgreSQL's sts_audit_floor_age_ms() argues it, on SYSDATE() for the
-- reason above. Written into each
-- statement rather than a stored function, which MariaDB with binary
-- logging lets only a SUPER account create; an owner who wants another age
-- replaces both procedures. Each carries the COMMENT
-- 'sts-audit-floor-ms=<ms> sts-audit-clock=sysdate', and the purge
-- ' sts-audit-realm-gone' after it, which is how the service tells a store
-- that has this file's procedures: the application account cannot read a
-- procedure's body (information_schema shows it only to the definer) but
-- can read its comment, and cannot change it (ALTER ROUTINE). A
-- replacement keeps the comment, with its own age.
CREATE OR REPLACE PROCEDURE sts_audit_retain(IN p_realm VARCHAR(64), IN p_keep BIGINT) SQL SECURITY DEFINER COMMENT 'sts-audit-floor-ms=2592000000 sts-audit-clock=sysdate' DELETE a FROM sts_audit a JOIN (SELECT at, origin, seq FROM (SELECT at, origin, seq, ROW_NUMBER() OVER (ORDER BY at DESC, origin DESC, seq DESC) AS rn FROM sts_audit WHERE realm = p_realm) ranked WHERE rn = GREATEST(COALESCE(p_keep, 0), 1000)) edge ON a.realm = p_realm AND (a.at, a.origin, a.seq) < (edge.at, edge.origin, edge.seq) AND a.at < UNIX_TIMESTAMP(SYSDATE()) * 1000 - 2592000000;

-- A realm's rows only when it is not live in sts_realms and
-- sts_audit_realm_gone says it went more than thirty days ago (#2585), only
-- those older than thirty days, and never the default realm's.
CREATE OR REPLACE PROCEDURE sts_audit_purge_realm(IN p_realm VARCHAR(64)) SQL SECURITY DEFINER COMMENT 'sts-audit-floor-ms=2592000000 sts-audit-clock=sysdate sts-audit-realm-gone' DELETE FROM sts_audit WHERE realm = p_realm AND p_realm NOT IN ('', 'default') AND NOT EXISTS (SELECT 1 FROM sts_realms r WHERE r.id = p_realm AND r.retiring_at IS NULL) AND EXISTS (SELECT 1 FROM sts_audit_realm_gone g WHERE g.realm = p_realm AND g.gone_at < UNIX_TIMESTAMP(SYSDATE()) * 1000 - 2592000000) AND at < UNIX_TIMESTAMP(SYSDATE()) * 1000 - 2592000000;

-- The same number as PostgreSQL's, so there is one SCHEMA_VERSION.
INSERT IGNORE INTO sts_schema (version) VALUES (35);

-- ---------------------------------------------------------------------------
-- THE APPLICATION ACCOUNT: SELECT, INSERT, UPDATE AND DELETE ON THIS
-- DATABASE'S TABLES — SELECT AND INSERT ON THE AUDIT LOG — AND NOTHING ELSE.
--
-- MariaDB's client has no psql `\gexec`, so each statement is built as text
-- and run with EXECUTE IMMEDIATE. Names and the password are quoted by
-- doubling their quotes, which means the same under NO_BACKSLASH_ESCAPES
-- (set above) whatever the server's default mode is.
--
-- WHAT IT HELD IS REVOKED FIRST — every GLOBAL privilege (`*.*`, where
-- CREATE USER, SUPER and a CREATE on every database live) and everything on
-- THIS database — so a run leaves the account holding the four verbs here
-- and no fifth: the MariaDB form of PostgreSQL's NOSUPERUSER NOCREATEDB
-- NOCREATEROLE and its REVOKE CREATE. The grant before the revokes is there
-- because revoking a database grant the account does not hold is an error,
-- and GRANT OPTION goes before ALL for the same reason: ALL removes the row.
-- Grants on OTHER databases are left alone, as PostgreSQL's script leaves
-- another database's CONNECT alone, so one account may serve two stores.
-- An AUTO_INCREMENT needs no grant of its own, where a PostgreSQL sequence
-- does.
--
-- **ONE GRANT PER TABLE SINCE #1616 (schema version 33)**, where it was
-- one grant on `<db>.*`: MariaDB cannot take one table out of a database
-- grant, and the audit log's must be SELECT and INSERT alone (ASVS 5.0.0
-- 16.4.2). `--@grant-tables` is every table of the model, so a table the
-- model gains is granted with it; the database-wide grant is given and taken
-- away first, so a run on an older store does not leave it behind. The
-- audit table's grant is taken away and given again, narrower, for the same
-- reason a table-level grant from an earlier run could otherwise outlive it.
--
-- TLS. PostgreSQL's decision is that the database connection is TLS at BOTH
-- ends and cannot be relaxed (`persistence/CLAUDE.md`, *TLS TO THE DATABASE,
-- REQUIRED AT BOTH ENDS*: `hostssl` on the server, `sslmode` refused below
-- `require` in the client). `@sts_app_require_ssl = 1` is the server half
-- here — `REQUIRE SSL` on the account — and is an option rather than the
-- default because a test container may have no certificate. It is never
-- turned OFF by a later run: a run with 0 leaves the account as it was.
-- ---------------------------------------------------------------------------
SET @sts_app_account := CONCAT('''', REPLACE(@sts_app_user, '''', ''''''), '''@''', REPLACE(@sts_app_host, '''', ''''''), '''');
SET @sts_app_database := CONCAT('`', REPLACE(DATABASE(), '`', '``'), '`');

EXECUTE IMMEDIATE CONCAT('CREATE USER IF NOT EXISTS ', @sts_app_account, ' IDENTIFIED BY ''', REPLACE(@sts_app_password, '''', ''''''), '''');
EXECUTE IMMEDIATE IF(@sts_app_password_given, CONCAT('ALTER USER ', @sts_app_account, ' IDENTIFIED BY ''', REPLACE(@sts_app_password, '''', ''''''), ''''), 'DO 0');
EXECUTE IMMEDIATE CONCAT('REVOKE ALL PRIVILEGES ON *.* FROM ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('REVOKE GRANT OPTION ON *.* FROM ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.* TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('REVOKE GRANT OPTION ON ', @sts_app_database, '.* FROM ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('REVOKE ALL PRIVILEGES ON ', @sts_app_database, '.* FROM ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_audit` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('REVOKE ALL PRIVILEGES ON ', @sts_app_database, '.`sts_audit` FROM ', @sts_app_account);
--@grant-tables
EXECUTE IMMEDIATE CONCAT('GRANT EXECUTE ON PROCEDURE ', @sts_app_database, '.`sts_audit_retain` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT EXECUTE ON PROCEDURE ', @sts_app_database, '.`sts_audit_purge_realm` TO ', @sts_app_account);
EXECUTE IMMEDIATE IF(@sts_app_require_ssl = 1, CONCAT('ALTER USER ', @sts_app_account, ' REQUIRE SSL'), 'DO 0');

SELECT CONCAT('sts-schema: done in ', DATABASE(), '. ', @sts_app_account, ' may read and write the rows and cannot change the schema.') AS result;
