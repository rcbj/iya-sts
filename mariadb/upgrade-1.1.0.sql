-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
-- SPDX-License-Identifier: BUSL-1.1
--
-- File: mariadb/upgrade-1.1.0.sql
--
-- ---------------------------------------------------------------------------
-- RELEASE 1.1.x TO RELEASE 1.2.0, ON A LIVE STORE.
--
-- Release 1.1.x is schema version 32; 1.2.0 is 35. The steps, each
-- idempotent, are postgres/upgrade-1.1.0.sql's, argued there in full.
-- Version 34's step there (#1328, #2662) rebuilds PostgreSQL's asked-names
-- index, which MariaDB has no copy of: the key table's `attr` rows answer
-- that question, and the 1.2.0 driver writes them for every asked name,
-- `stslocalizedclaims` included, as it writes an entry. So here 34 is the
-- version row alone, written beside 33 at the end, and a store says one
-- version on either engine (persistence/schema_mariadb.js):
--
--   * THE APPEND-ONLY AUDIT LOG (#1616): `sts_audit`, its index, the two SQL
--     SECURITY DEFINER procedures rows leave it through (on the server's
--     clock, with the realm purge waiting on `sts_audit_realm_gone` and the
--     owner's four triggers on `sts_realms` that write it, #2585), and the
--     version row
--     — and THE APPLICATION ACCOUNT'S GRANTS MADE PER TABLE, where 1.1.x gave
--     one on `<db>.*`: MariaDB cannot take one table out of a database
--     grant, and the audit log's must be SELECT and INSERT alone. The grant
--     list is mariadb/schema.sql's, and tests/mariadb_schema.js holds the
--     two to each other. The account is named as schema.sql names it:
--     @sts_app_user (default sts_app) and @sts_app_host (default %), set
--     with --init-command as there;
--   * THE OUTBOUND HOST LIST (#2474, #2481): the marker
--     security.outboundEmptyMeansAny, so an empty list still means any
--     host name, as it did in 1.1.x;
--   * THE WRITING TRANSACTION'S NUMBER (#1590 P5, schema version 35): the
--     nullable `sts_changes.txn`, the one ALTER here, and the version row;
--   * ONE DATA STEP: 1.2.0
-- makes oauth2.undeclaredClientScopes default to `openid` (#1589, ASVS
-- 5.0.0 10.4.11), and every client a 1.1.x store holds that declares no
-- scopes was given the old, wider set. So a store holding any application
-- (a row of sts_ldap_entries whose parent_key starts `ou=applications,`)
-- is given `legacy` — the default realm's sts_appconfig row
-- {"raw": "legacy"}, every realm's fallback — only where no value is
-- stored, and a change-log row (origin `upgrade-1.1.0`) follows the write
-- when ROW_COUNT() says it changed something. keys.peerRsaMinBits is kept
-- at 2048, the floor 1.1.x applied, the same way and only where nothing
-- is stored (#2479). transactions.enforce is kept
-- at warn, where 1.2.0's default is on in product, the same way and only
-- where nothing is stored (#2491).
--
-- THIS FILE IS HAND-WRITTEN. tests/mariadb_schema.js holds it to that step.
--
-- ---------------------------------------------------------------------------
-- RUNNING IT, in the service's database, as the table owner:
--
--   mariadb --abort-source-on-error -u root -p sts \
--     < mariadb/upgrade-1.1.0.sql
--
-- BEFORE starting the 1.2.0 image, as an account that may CREATE and
-- GRANT (root on the compose stack): the application account cannot create
-- the audit table. A second run changes nothing. A
-- store with no sts_schema version of 32 or later is refused: run
-- upgrade-1.0.0.sql first. A cell or tier database without sts_appconfig,
-- sts_ldap_entries or sts_changes is skipped, saying so; set the value by
-- hand there (POST /admin-api/config/set).
-- ---------------------------------------------------------------------------

-- EXECUTE IMMEDIATE does not accept a subquery, so each check is a user
-- variable first. A missing sts_schema makes the version read fail, which
-- is a refusal.
SET @sts_upgrade_version := (
  SELECT COUNT(*) FROM sts_schema WHERE version >= 32
);

EXECUTE IMMEDIATE IF(@sts_upgrade_version > 0,
  'DO 0',
  'SIGNAL SQLSTATE ''45000'' SET MESSAGE_TEXT = ''upgrade-1.1.0: sts_schema has no version >= 32; run upgrade-1.0.0.sql first''');

SET @sts_upgrade_scope_tables := (
  SELECT COUNT(*) FROM information_schema.tables
   WHERE table_schema = DATABASE()
     AND table_name IN ('sts_appconfig', 'sts_ldap_entries', 'sts_changes')
);

EXECUTE IMMEDIATE IF(
  @sts_upgrade_version > 0 AND @sts_upgrade_scope_tables = 3,
  'INSERT IGNORE INTO sts_appconfig (`key`, value) SELECT ''oauth2.undeclaredClientScopes'', JSON_OBJECT(''raw'', ''legacy'') FROM DUAL WHERE EXISTS (SELECT 1 FROM sts_ldap_entries WHERE parent_key LIKE ''ou=applications,%'')',
  'DO 0');
SET @sts_upgrade_scope_written := ROW_COUNT();
EXECUTE IMMEDIATE IF(@sts_upgrade_scope_tables = 3 AND @sts_upgrade_scope_written > 0,
  'INSERT INTO sts_changes (origin, kind) VALUES (''upgrade-1.1.0'', ''appconfig'')',
  'DO 0');

EXECUTE IMMEDIATE IF(
  @sts_upgrade_scope_tables = 3,
  'SELECT COALESCE((SELECT JSON_UNQUOTE(JSON_EXTRACT(value, ''$.raw'')) FROM sts_appconfig WHERE `key` = ''oauth2.undeclaredClientScopes''), ''(default)'') AS undeclared_client_scopes',
  'SELECT ''sts_appconfig, sts_ldap_entries or sts_changes is not in this database; oauth2.undeclaredClientScopes was not written'' AS undeclared_client_scopes');

-- THE PEER RSA FLOOR OF AN UPGRADED STORE (#2479): keys.peerRsaMinBits
-- kept at 2048, the floor 1.1.x applied, in the default realm's
-- sts_appconfig row {"raw": "2048"} only where no value is stored, with a
-- change-log row when it wrote. postgres/upgrade-1.1.0.sql argues it.
SET @sts_upgrade_floor_tables := (
  SELECT COUNT(*) FROM information_schema.tables
   WHERE table_schema = DATABASE()
     AND table_name IN ('sts_appconfig', 'sts_changes')
);

EXECUTE IMMEDIATE IF(
  @sts_upgrade_version > 0 AND @sts_upgrade_floor_tables = 2,
  'INSERT IGNORE INTO sts_appconfig (`key`, value) SELECT ''keys.peerRsaMinBits'', JSON_OBJECT(''raw'', ''2048'') FROM DUAL',
  'DO 0');
SET @sts_upgrade_floor_written := ROW_COUNT();
EXECUTE IMMEDIATE IF(@sts_upgrade_floor_tables = 2 AND @sts_upgrade_floor_written > 0,
  'INSERT INTO sts_changes (origin, kind) VALUES (''upgrade-1.1.0'', ''appconfig'')',
  'DO 0');

EXECUTE IMMEDIATE IF(
  @sts_upgrade_floor_tables = 2,
  'SELECT COALESCE((SELECT JSON_UNQUOTE(JSON_EXTRACT(value, ''$.raw'')) FROM sts_appconfig WHERE `key` = ''keys.peerRsaMinBits''), ''(default)'') AS peer_rsa_min_bits',
  'SELECT ''sts_appconfig or sts_changes is not in this database; keys.peerRsaMinBits was not written'' AS peer_rsa_min_bits');

-- THE SIGNING ALGORITHMS OF AN UPGRADED STORE (#2529): ten signer settings
-- kept at the 1.1.x defaults (RS256, ES256, ec-p256) where no value is
-- stored, in the default realm's sts_appconfig rows {"raw": ...}, with a
-- change-log row when it wrote; pki.keyAlgorithm is not kept.
-- postgres/upgrade-1.1.0.sql argues it.
SET @sts_upgrade_alg_tables := (
  SELECT COUNT(*) FROM information_schema.tables
   WHERE table_schema = DATABASE()
     AND table_name IN ('sts_appconfig', 'sts_changes')
);

EXECUTE IMMEDIATE IF(
  @sts_upgrade_version > 0 AND @sts_upgrade_alg_tables = 2,
  'INSERT IGNORE INTO sts_appconfig (`key`, value) SELECT ''oauth2.accessTokenSigningAlg'', JSON_OBJECT(''raw'', ''default'') UNION ALL SELECT ''oauth2.signedMetadataAlgorithm'', JSON_OBJECT(''raw'', ''RS256'') UNION ALL SELECT ''wstrust.jwtAlgorithm'', JSON_OBJECT(''raw'', ''RS256'') UNION ALL SELECT ''ssf.signingAlgorithm'', JSON_OBJECT(''raw'', ''RS256'') UNION ALL SELECT ''pki.policyExportAlgorithm'', JSON_OBJECT(''raw'', ''RS256'') UNION ALL SELECT ''oid4vci.credentialSigningAlgorithm'', JSON_OBJECT(''raw'', ''RS256'') UNION ALL SELECT ''oid4vp.requestObjectSigningAlgorithm'', JSON_OBJECT(''raw'', ''RS256'') UNION ALL SELECT ''oidfed.signingAlg'', JSON_OBJECT(''raw'', ''ES256'') UNION ALL SELECT ''did.personKeyAlgorithm'', JSON_OBJECT(''raw'', ''ES256'') UNION ALL SELECT ''krb5.pkinitKdcKeyAlgorithm'', JSON_OBJECT(''raw'', ''ec-p256'')',
  'DO 0');
SET @sts_upgrade_alg_written := ROW_COUNT();
EXECUTE IMMEDIATE IF(@sts_upgrade_alg_tables = 2 AND @sts_upgrade_alg_written > 0,
  'INSERT INTO sts_changes (origin, kind) VALUES (''upgrade-1.1.0'', ''appconfig'')',
  'DO 0');

EXECUTE IMMEDIATE IF(
  @sts_upgrade_alg_tables = 2,
  'SELECT GROUP_CONCAT(CONCAT(`key`, ''='', JSON_UNQUOTE(JSON_EXTRACT(value, ''$.raw''))) ORDER BY `key` SEPARATOR '', '') AS signing_algorithms_kept FROM sts_appconfig WHERE `key` IN (''oauth2.accessTokenSigningAlg'', ''oauth2.signedMetadataAlgorithm'', ''wstrust.jwtAlgorithm'', ''ssf.signingAlgorithm'', ''pki.policyExportAlgorithm'', ''oid4vci.credentialSigningAlgorithm'', ''oid4vp.requestObjectSigningAlgorithm'', ''oidfed.signingAlg'', ''did.personKeyAlgorithm'', ''krb5.pkinitKdcKeyAlgorithm'')',
  'SELECT ''sts_appconfig or sts_changes is not in this database; the 1.1.x signing algorithms were not written'' AS signing_algorithms_kept');

-- THE TRANSACTION ENFORCEMENT OF AN UPGRADED STORE (#2491):
-- transactions.enforce kept at warn, which 1.1.x clients need since none
-- sends Iya-Transaction-ID, in the default realm's sts_appconfig row
-- {"raw": "warn"} only where no value is stored, with a change-log row
-- when it wrote. postgres/upgrade-1.1.0.sql argues it.
SET @sts_upgrade_txn_tables := (
  SELECT COUNT(*) FROM information_schema.tables
   WHERE table_schema = DATABASE()
     AND table_name IN ('sts_appconfig', 'sts_changes')
);

EXECUTE IMMEDIATE IF(
  @sts_upgrade_version > 0 AND @sts_upgrade_txn_tables = 2,
  'INSERT IGNORE INTO sts_appconfig (`key`, value) SELECT ''transactions.enforce'', JSON_OBJECT(''raw'', ''warn'') FROM DUAL',
  'DO 0');
SET @sts_upgrade_txn_written := ROW_COUNT();
EXECUTE IMMEDIATE IF(@sts_upgrade_txn_tables = 2 AND @sts_upgrade_txn_written > 0,
  'INSERT INTO sts_changes (origin, kind) VALUES (''upgrade-1.1.0'', ''appconfig'')',
  'DO 0');

EXECUTE IMMEDIATE IF(
  @sts_upgrade_txn_tables = 2,
  'SELECT COALESCE((SELECT JSON_UNQUOTE(JSON_EXTRACT(value, ''$.raw'')) FROM sts_appconfig WHERE `key` = ''transactions.enforce''), ''(default)'') AS transactions_enforce',
  'SELECT ''sts_appconfig or sts_changes is not in this database; transactions.enforce was not written'' AS transactions_enforce');

-- ---------------------------------------------------------------------------
-- THE HOSTS THIS SERVICE MAY DIAL (#2474, #2481): postgres/upgrade-1.1.0.sql
-- argues it. 1.1.x's empty security.outboundAllowedHosts meant any public
-- host, and 1.2.0's empty list dials none, so the default realm gets the
-- marker security.outboundEmptyMeansAny = {"raw": "true"} where nothing is
-- stored: a list naming no host is then read as `*`, a list naming hosts
-- but no internal address admits every internal address (#2587: 1.2.0's
-- list names those too, and 1.1.x dialled an administrator's internal
-- destinations unasked), and a list naming both is used as written. Never
-- a stored `*`
-- list, which as a runtime override would replace a narrower list set in
-- the environment or an appconfig file. A change-log row follows when it
-- wrote.
-- ---------------------------------------------------------------------------
SET @sts_upgrade_outbound_tables := (
  SELECT COUNT(*) FROM information_schema.tables
   WHERE table_schema = DATABASE()
     AND table_name IN ('sts_appconfig', 'sts_changes')
);

EXECUTE IMMEDIATE IF(
  @sts_upgrade_version > 0 AND @sts_upgrade_outbound_tables = 2,
  'INSERT IGNORE INTO sts_appconfig (`key`, value) SELECT ''security.outboundEmptyMeansAny'', JSON_OBJECT(''raw'', ''true'') FROM DUAL',
  'DO 0');
SET @sts_upgrade_outbound_written := ROW_COUNT();
EXECUTE IMMEDIATE IF(@sts_upgrade_outbound_tables = 2 AND @sts_upgrade_outbound_written > 0,
  'INSERT INTO sts_changes (origin, kind) VALUES (''upgrade-1.1.0'', ''appconfig'')',
  'DO 0');

EXECUTE IMMEDIATE IF(
  @sts_upgrade_outbound_tables = 2,
  'SELECT COALESCE((SELECT JSON_UNQUOTE(JSON_EXTRACT(value, ''$.raw'')) FROM sts_appconfig WHERE `key` = ''security.outboundEmptyMeansAny''), ''(default)'') AS outbound_empty_means_any',
  'SELECT ''sts_appconfig or sts_changes is not in this database; security.outboundEmptyMeansAny was not written'' AS outbound_empty_means_any');

-- ---------------------------------------------------------------------------
-- THE AUDIT LOG, APPEND-ONLY (#1616, ASVS 5.0.0 16.4.2; schema version 33).
-- The statements are mariadb/schema.sql's. Gated on the version check above:
-- a store this file refuses gets nothing.
-- ---------------------------------------------------------------------------
SET @sts_app_user := COALESCE(@sts_app_user, 'sts_app');
SET @sts_app_host := COALESCE(@sts_app_host, '%');
SET @sts_app_account := CONCAT('''', REPLACE(@sts_app_user, '''', ''''''), '''@''', REPLACE(@sts_app_host, '''', ''''''), '''');
SET @sts_app_database := CONCAT('`', REPLACE(DATABASE(), '`', '``'), '`');

CREATE TABLE IF NOT EXISTS sts_audit (
  realm  VARCHAR(64)  NOT NULL,
  origin VARCHAR(255) NOT NULL DEFAULT '',
  seq    BIGINT       NOT NULL,
  at     BIGINT       NOT NULL,
  body   LONGTEXT     NOT NULL,
  PRIMARY KEY (realm, origin, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_audit_at ON sts_audit (realm, at, origin, seq);;

-- WHEN A REALM WENT, BY THE DATABASE'S CLOCK (#2585): PostgreSQL's
-- `sts_audit_realm_gone`, argued there. The application account may read it
-- (its per-table grant is SELECT) and nothing more; the four triggers below
-- write it, as the account that ran this file — a trigger runs as its
-- DEFINER, and the application account holds no TRIGGER privilege to drop
-- one. `gone_at` is NULL while the realm is live.
CREATE TABLE IF NOT EXISTS sts_audit_realm_gone (
  realm   VARCHAR(64) NOT NULL,
  gone_at BIGINT,
  PRIMARY KEY (realm)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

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

-- THE TRANSACTION REGISTRY (#2447, #2482): mariadb/schema.sql's
-- `sts_transactions` and its indexes, which a 1.1.x store does not have.
-- Until #2482 this file granted on the table below without creating it, and
-- stopped at that grant. Each statement is IF NOT EXISTS, so a store that
-- has the table already changes nothing.
CREATE TABLE IF NOT EXISTS sts_transactions (
  id_hash       VARCHAR(80)  NOT NULL,
  status_hash   VARCHAR(80)  NOT NULL,
  type          VARCHAR(16)  NOT NULL,
  realm         VARCHAR(64)  NOT NULL,
  client_id     VARCHAR(128) NOT NULL,
  subject       VARCHAR(256) NOT NULL,
  session_id    VARCHAR(128) NOT NULL DEFAULT '',
  operation     VARCHAR(256) NOT NULL,
  resource      VARCHAR(256) NOT NULL DEFAULT '',
  redemption    VARCHAR(16)  NOT NULL,
  outcome       VARCHAR(16)  NOT NULL DEFAULT '',
  redemption_id VARCHAR(32)  NOT NULL DEFAULT '',
  created_at    BIGINT       NOT NULL,
  expires_at    BIGINT       NOT NULL,
  redeemed_at   BIGINT       NOT NULL DEFAULT 0,
  finished_at   BIGINT       NOT NULL DEFAULT 0,
  revoked_at    BIGINT       NOT NULL DEFAULT 0,
  tombstoned_at BIGINT       NOT NULL DEFAULT 0,
  origin        VARCHAR(255) NOT NULL DEFAULT '',
  PRIMARY KEY (id_hash),
  UNIQUE (status_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_transactions_expiry ON sts_transactions (redemption, expires_at);
CREATE INDEX IF NOT EXISTS sts_transactions_finished ON sts_transactions (redemption, finished_at);
CREATE INDEX IF NOT EXISTS sts_transactions_pending ON sts_transactions (redemption, outcome, redeemed_at);
CREATE INDEX IF NOT EXISTS sts_transactions_live ON sts_transactions (realm, redemption, outcome, expires_at);
CREATE INDEX IF NOT EXISTS sts_transactions_tombstoned ON sts_transactions (redemption, tombstoned_at);

-- THE GRANTS, PER TABLE. The database-wide grant 1.1.x gave is given (so
-- the revoke cannot fail on an account that lacks it) and taken away, the
-- audit table's likewise, and then each table's own.
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.* TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('REVOKE ALL PRIVILEGES ON ', @sts_app_database, '.* FROM ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_audit` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('REVOKE ALL PRIVILEGES ON ', @sts_app_database, '.`sts_audit` FROM ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_ldap_entries` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_ldap_entry_keys` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_ldap_dek_counts` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_ldap_dek_deltas` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_ldap_counts` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_ldap_count_deltas` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_realms` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_appconfig` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_keys` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_minted` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_sessions` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_minted_index` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_changes` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_used_assertions` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_nodes` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_leases` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_claims` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_secrets` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_locks` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_counters` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_windows` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cluster_budgets` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_node_snapshots` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_change_readers` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_datasets` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_dataset_versions` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_dataset_blobs` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_geo_locations` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_geo_ranges` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_asn_ranges` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_ip_lists` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_fido_authenticators` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_assessments` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_feature_counts` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_failures` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_session_context` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_subjects` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_risk_terms_acceptances` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_cell_routing` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_report_artifacts` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_report_artifact_pieces` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_transactions` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT ON ', @sts_app_database, '.`sts_audit_realm_gone` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT ON ', @sts_app_database, '.`sts_audit` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_schema` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT EXECUTE ON PROCEDURE ', @sts_app_database, '.`sts_audit_retain` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT EXECUTE ON PROCEDURE ', @sts_app_database, '.`sts_audit_purge_realm` TO ', @sts_app_account);

INSERT IGNORE INTO sts_schema (version) VALUES (33);
INSERT IGNORE INTO sts_schema (version) VALUES (34);

-- THE WRITING TRANSACTION'S NUMBER (#1590 P5, schema version 35):
-- PostgreSQL's step, the one ALTER in this file. Nullable; on MariaDB an
-- added nullable column is instant and rewrites nothing.
ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn BIGINT;
INSERT IGNORE INTO sts_schema (version) VALUES (35);

SELECT CONCAT('upgrade-1.1.0: sts_audit is in place (schema version 34); ', @sts_app_account, ' holds a grant per table, and SELECT and INSERT alone on the audit log.') AS audit_log;
