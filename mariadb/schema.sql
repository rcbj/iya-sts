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

CREATE TABLE IF NOT EXISTS sts_ldap_entries (
  realm       VARCHAR(64)  NOT NULL,
  dn_key      VARCHAR(352) NOT NULL,
  dn          LONGTEXT     NOT NULL,
  attrs       JSON         NOT NULL,
  origin      LONGTEXT,
  created_at  VARCHAR(32),
  modified_at VARCHAR(32),
  parent_key  VARCHAR(352) GENERATED ALWAYS AS (CASE WHEN LOCATE(',', dn_key) > 0 THEN SUBSTRING(dn_key, LOCATE(',', dn_key) + 1) ELSE '' END) STORED,
  rdn_value   VARCHAR(352) GENERATED ALWAYS AS (SUBSTRING(SUBSTRING_INDEX(dn_key, ',', 1), LOCATE('=', SUBSTRING_INDEX(dn_key, ',', 1)) + 1)) STORED,
  name_keys   JSON         NOT NULL DEFAULT '[]',
  mail_keys   JSON         NOT NULL DEFAULT '[]',
  uuid_keys   JSON         NOT NULL DEFAULT '[]',
  class_keys  JSON         NOT NULL DEFAULT '[]',
  value_keys  JSON         NOT NULL DEFAULT '[]',
  attr_names  JSON         NOT NULL DEFAULT '[]',
  dek_keys    JSON,
  PRIMARY KEY (realm, dn_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_ldap_entries_realm ON sts_ldap_entries (realm);
CREATE INDEX IF NOT EXISTS sts_ldap_entries_parent ON sts_ldap_entries (realm, parent_key, dn_key);
CREATE INDEX IF NOT EXISTS sts_ldap_entries_rdn ON sts_ldap_entries (realm, parent_key, rdn_value);
-- PostgreSQL's are partial, on the children of `ou=users` only; these are
-- whole (`mariadb/CLAUDE.md`).
CREATE INDEX IF NOT EXISTS sts_ldap_entries_created ON sts_ldap_entries (realm, parent_key, created_at);
CREATE INDEX IF NOT EXISTS sts_ldap_entries_modified ON sts_ldap_entries (realm, parent_key, modified_at);

-- WHAT POSTGRESQL'S GIN INDEXES OVER THE JSON LOOKUP COLUMNS ANSWER: one row
-- per (entry, kind, key) — `name_keys`, `mail_keys`, `uuid_keys`,
-- `class_keys`, `value_keys`, `attr_names` and the keys of `dek_keys` — that
-- the driver writes in the entry's own transaction.
CREATE TABLE IF NOT EXISTS sts_ldap_entry_keys (
  realm  VARCHAR(64)  NOT NULL,
  kind   VARCHAR(8)   NOT NULL,
  k      VARCHAR(344) NOT NULL,
  dn_key VARCHAR(352) NOT NULL,
  PRIMARY KEY (realm, kind, k, dn_key),
  CONSTRAINT sts_ldap_entry_keys_kind CHECK (kind IN ('name', 'mail', 'uuid', 'class', 'value', 'attr', 'dek'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_ldap_entry_keys_entry ON sts_ldap_entry_keys (realm, dn_key);

-- THE COUNTS, KEPT. PostgreSQL maintains these with statement triggers over
-- transition tables; MariaDB has row triggers only, so this script creates
-- NO trigger and NO function and the driver maintains them. `txid` is the
-- per-transaction id the driver generates, where PostgreSQL's is
-- `pg_current_xact_id()`.
CREATE TABLE IF NOT EXISTS sts_ldap_dek_counts (
  dek_id VARCHAR(255) NOT NULL,
  shard  SMALLINT     NOT NULL DEFAULT 0,
  n      BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (dek_id, shard)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_ldap_dek_deltas (
  txid   VARCHAR(64) NOT NULL,
  dek_id LONGTEXT    NOT NULL,
  n      BIGINT      NOT NULL,
  fold   BOOLEAN     NOT NULL DEFAULT false
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_ldap_dek_deltas_txid ON sts_ldap_dek_deltas (txid);

CREATE TABLE IF NOT EXISTS sts_ldap_counts (
  realm     VARCHAR(64)  NOT NULL,
  base_key  VARCHAR(352) NOT NULL,
  attribute VARCHAR(64)  NOT NULL,
  shard     SMALLINT     NOT NULL DEFAULT 0,
  n         BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (realm, base_key, attribute, shard)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_ldap_count_deltas (
  txid       VARCHAR(64) NOT NULL,
  realm      LONGTEXT    NOT NULL,
  parent_key LONGTEXT    NOT NULL,
  n          BIGINT      NOT NULL,
  holding    BIGINT      NOT NULL,
  fold       BOOLEAN     NOT NULL DEFAULT false
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_ldap_count_deltas_txid ON sts_ldap_count_deltas (txid);

-- ---------------------------------------------------------------------------
-- REALMS, SETTINGS, KEYS, WHAT WAS MINTED, SESSIONS, THE CHANGE LOG.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sts_realms (
  id          VARCHAR(64) NOT NULL,
  name        LONGTEXT,
  description LONGTEXT,
  created_at  BIGINT,
  overrides   JSON        NOT NULL DEFAULT '{}',
  domain      LONGTEXT,
  retiring_at BIGINT,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_appconfig (
  `key` VARCHAR(255) NOT NULL,
  value JSON         NOT NULL,
  PRIMARY KEY (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_keys (
  realm      VARCHAR(64) NOT NULL,
  material   LONGTEXT    NOT NULL,
  written_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (realm)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_minted (
  handle     VARCHAR(64)  NOT NULL,
  realm      VARCHAR(64)  NOT NULL,
  `key`      VARCHAR(512) NOT NULL,
  body       LONGTEXT     NOT NULL,
  written_at DATETIME(6)  NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  expires_at BIGINT,
  key_sealed LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (handle, realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_minted_handle ON sts_minted (handle, realm);
-- PostgreSQL's is the BRIN `sts_minted_written_brin`; this is the B-tree it
-- replaced there, under that B-tree's name.
CREATE INDEX IF NOT EXISTS sts_minted_written ON sts_minted (written_at);
CREATE INDEX IF NOT EXISTS sts_minted_expires ON sts_minted (expires_at);

CREATE TABLE IF NOT EXISTS sts_sessions (
  realm                VARCHAR(64)  NOT NULL,
  `key`                VARCHAR(512) NOT NULL,
  expires_at           BIGINT,
  last_seen_at         BIGINT       NOT NULL,
  started_at           BIGINT       NOT NULL,
  subject_key          VARCHAR(255) NOT NULL DEFAULT '',
  username_key         VARCHAR(255) NOT NULL DEFAULT '',
  chosen               BOOLEAN      NOT NULL,
  authenticated        BOOLEAN      NOT NULL,
  kind                 LONGTEXT     NOT NULL,
  rp_surface           VARCHAR(255) NOT NULL DEFAULT '',
  parent_key           VARCHAR(512) NOT NULL DEFAULT '',
  backs_console        BOOLEAN      NOT NULL DEFAULT false,
  credential_key       VARCHAR(255) NOT NULL DEFAULT '',
  partner_relationship VARCHAR(255) NOT NULL DEFAULT '',
  PRIMARY KEY (realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

-- PostgreSQL's eight are partial (`WHERE … <> ''`, `chosen`, `IS NOT NULL`);
-- these are whole. `sts_sessions_subject_band` is still not among them.
-- `sts_sessions_started` is the eighth. Its marker follows `sts_schema`:
-- driver order 78 is the next free number, and this script's order is that.
CREATE INDEX IF NOT EXISTS sts_sessions_subject ON sts_sessions (realm, subject_key, last_seen_at);
CREATE INDEX IF NOT EXISTS sts_sessions_username ON sts_sessions (realm, username_key);
CREATE INDEX IF NOT EXISTS sts_sessions_expires ON sts_sessions (realm, expires_at);
CREATE INDEX IF NOT EXISTS sts_sessions_parent ON sts_sessions (realm, parent_key);
CREATE INDEX IF NOT EXISTS sts_sessions_credential ON sts_sessions (realm, credential_key);
CREATE INDEX IF NOT EXISTS sts_sessions_partner ON sts_sessions (realm, partner_relationship);
CREATE INDEX IF NOT EXISTS sts_sessions_surface ON sts_sessions (realm, rp_surface);

CREATE TABLE IF NOT EXISTS sts_minted_index (
  handle    VARCHAR(64)  NOT NULL,
  realm     VARCHAR(64)  NOT NULL,
  index_key VARCHAR(128) NOT NULL,
  `key`     VARCHAR(512) NOT NULL,
  sort_at   BIGINT,
  PRIMARY KEY (handle, realm, index_key, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_minted_index_key ON sts_minted_index (handle, realm, `key`);
CREATE INDEX IF NOT EXISTS sts_minted_index_sort ON sts_minted_index (handle, realm, sort_at DESC, `key` DESC);

CREATE TABLE IF NOT EXISTS sts_changes (
  seq    BIGINT      NOT NULL AUTO_INCREMENT,
  origin LONGTEXT    NOT NULL,
  kind   LONGTEXT    NOT NULL,
  realm  LONGTEXT    NOT NULL DEFAULT '',
  `key`  LONGTEXT    NOT NULL DEFAULT '',
  at     DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  txn    BIGINT,
  PRIMARY KEY (seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_changes_at ON sts_changes (at);

-- THE WRITING TRANSACTION'S NUMBER (#1590 P5, schema version 35). On a store
-- an older build made, the table above already exists, so the column is
-- added here. A role that may not ALTER cannot add it at open
-- (STS-STORE-0029), and this script, run by the owner, does.
ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn BIGINT;

CREATE TABLE IF NOT EXISTS sts_used_assertions (
  realm       VARCHAR(64)  NOT NULL,
  `key`       VARCHAR(512) NOT NULL,
  format      LONGTEXT     NOT NULL,
  used_as     LONGTEXT     NOT NULL,
  issuer      LONGTEXT     NOT NULL,
  identifier  LONGTEXT     NOT NULL,
  client_id   LONGTEXT     NOT NULL DEFAULT '',
  subject     LONGTEXT     NOT NULL DEFAULT '',
  state       LONGTEXT     NOT NULL,
  reservation LONGTEXT     NOT NULL,
  origin      LONGTEXT     NOT NULL DEFAULT '',
  used_at     BIGINT       NOT NULL,
  spent_at    BIGINT       NOT NULL DEFAULT 0,
  expires_at  BIGINT       NOT NULL,
  PRIMARY KEY (realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_used_assertions_expiry ON sts_used_assertions (realm, expires_at);

-- ---------------------------------------------------------------------------
-- THE CLUSTER.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sts_cluster_nodes (
  node_id      VARCHAR(255) NOT NULL,
  name         LONGTEXT     NOT NULL DEFAULT '',
  mode         LONGTEXT     NOT NULL,
  version      LONGTEXT     NOT NULL DEFAULT '',
  fingerprint  LONGTEXT     NOT NULL DEFAULT '',
  started_at   BIGINT       NOT NULL,
  heartbeat_at BIGINT       NOT NULL,
  expires_at   BIGINT       NOT NULL,
  left_at      BIGINT       NOT NULL DEFAULT 0,
  info         JSON         NOT NULL DEFAULT '{}',
  PRIMARY KEY (node_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_cluster_nodes_expiry ON sts_cluster_nodes (expires_at);

CREATE TABLE IF NOT EXISTS sts_cluster_leases (
  name        VARCHAR(255) NOT NULL,
  holder      LONGTEXT     NOT NULL,
  token       BIGINT       NOT NULL,
  acquired_at BIGINT       NOT NULL,
  expires_at  BIGINT       NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_cluster_claims (
  scope       VARCHAR(128) NOT NULL,
  realm       VARCHAR(64)  NOT NULL,
  `key`       VARCHAR(512) NOT NULL,
  reservation LONGTEXT     NOT NULL,
  origin      LONGTEXT     NOT NULL DEFAULT '',
  claimed_at  BIGINT       NOT NULL,
  expires_at  BIGINT       NOT NULL,
  PRIMARY KEY (scope, realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_cluster_claims_expiry ON sts_cluster_claims (expires_at);

CREATE TABLE IF NOT EXISTS sts_cluster_secrets (
  name       VARCHAR(255) NOT NULL,
  material   LONGTEXT     NOT NULL,
  created_by LONGTEXT     NOT NULL DEFAULT '',
  created_at BIGINT       NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_cluster_locks (
  name VARCHAR(255) NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_cluster_counters (
  scope      VARCHAR(128) NOT NULL,
  realm      VARCHAR(64)  NOT NULL,
  `key`      VARCHAR(512) NOT NULL,
  value      BIGINT       NOT NULL,
  origin     LONGTEXT     NOT NULL DEFAULT '',
  updated_at BIGINT       NOT NULL,
  PRIMARY KEY (scope, realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_cluster_windows (
  scope          VARCHAR(128) NOT NULL,
  realm          VARCHAR(64)  NOT NULL,
  `key`          VARCHAR(512) NOT NULL,
  count          BIGINT       NOT NULL,
  window_ends_at BIGINT       NOT NULL,
  origin         LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (scope, realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_cluster_windows_expiry ON sts_cluster_windows (window_ends_at);

CREATE TABLE IF NOT EXISTS sts_cluster_budgets (
  scope      VARCHAR(128) NOT NULL,
  realm      VARCHAR(64)  NOT NULL,
  `key`      VARCHAR(512) NOT NULL,
  period     BIGINT       NOT NULL,
  amount     BIGINT       NOT NULL,
  count      BIGINT       NOT NULL,
  origin     LONGTEXT     NOT NULL DEFAULT '',
  expires_at BIGINT       NOT NULL,
  updated_at BIGINT       NOT NULL,
  PRIMARY KEY (scope, realm, `key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_cluster_budgets_expiry ON sts_cluster_budgets (expires_at);

CREATE TABLE IF NOT EXISTS sts_node_snapshots (
  name     VARCHAR(255) NOT NULL,
  node_id  LONGTEXT     NOT NULL DEFAULT '',
  taken_at BIGINT       NOT NULL,
  body     JSON         NOT NULL DEFAULT '{}',
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_change_readers (
  origin      VARCHAR(255) NOT NULL,
  node_id     LONGTEXT     NOT NULL DEFAULT '',
  applied     BIGINT       NOT NULL,
  started_at  BIGINT       NOT NULL,
  reported_at BIGINT       NOT NULL,
  PRIMARY KEY (origin)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

-- ---------------------------------------------------------------------------
-- RISK SCORING.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sts_risk_datasets (
  realm            VARCHAR(64)  NOT NULL DEFAULT '',
  dataset          VARCHAR(128) NOT NULL,
  kind             LONGTEXT     NOT NULL,
  active_version   LONGTEXT     NOT NULL DEFAULT '',
  previous_version LONGTEXT     NOT NULL DEFAULT '',
  state            LONGTEXT     NOT NULL,
  updated_at       BIGINT       NOT NULL,
  PRIMARY KEY (realm, dataset)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_dataset_versions (
  realm           VARCHAR(64)  NOT NULL DEFAULT '',
  dataset         VARCHAR(128) NOT NULL,
  version         VARCHAR(128) NOT NULL,
  format          LONGTEXT     NOT NULL,
  provider        LONGTEXT     NOT NULL,
  licence         LONGTEXT     NOT NULL,
  attribution     LONGTEXT     NOT NULL DEFAULT '',
  source          LONGTEXT     NOT NULL,
  source_uri      LONGTEXT     NOT NULL DEFAULT '',
  sha256          LONGTEXT     NOT NULL,
  byte_count      BIGINT       NOT NULL,
  row_count       BIGINT       NOT NULL DEFAULT 0,
  parameters      JSON         NOT NULL DEFAULT '{}',
  verification    LONGTEXT     NOT NULL,
  published_at    BIGINT       NOT NULL,
  next_update_at  BIGINT       NOT NULL DEFAULT 0,
  fetched_at      BIGINT       NOT NULL,
  loaded_at       BIGINT       NOT NULL DEFAULT 0,
  activated_at    BIGINT       NOT NULL DEFAULT 0,
  superseded_at   BIGINT       NOT NULL DEFAULT 0,
  rows_deleted_at BIGINT       NOT NULL DEFAULT 0,
  state           LONGTEXT     NOT NULL,
  refusal         LONGTEXT     NOT NULL DEFAULT '',
  error_code      LONGTEXT     NOT NULL DEFAULT '',
  origin          LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (realm, dataset, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_dataset_blobs (
  realm   VARCHAR(64)  NOT NULL DEFAULT '',
  dataset VARCHAR(128) NOT NULL,
  version VARCHAR(128) NOT NULL,
  part    INT          NOT NULL,
  content LONGBLOB     NOT NULL,
  PRIMARY KEY (realm, dataset, version, part)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_geo_locations (
  dataset     VARCHAR(128) NOT NULL,
  version     VARCHAR(128) NOT NULL,
  location_id BIGINT       NOT NULL,
  continent   LONGTEXT     NOT NULL DEFAULT '',
  country     LONGTEXT     NOT NULL DEFAULT '',
  subdivision LONGTEXT     NOT NULL DEFAULT '',
  city        LONGTEXT     NOT NULL DEFAULT '',
  time_zone   LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (dataset, version, location_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_geo_ranges (
  dataset            VARCHAR(128) NOT NULL,
  version            VARCHAR(128) NOT NULL,
  range_start        INET6        NOT NULL,
  range_end          INET6        NOT NULL,
  location_id        BIGINT       NOT NULL DEFAULT 0,
  continent          LONGTEXT     NOT NULL DEFAULT '',
  country            LONGTEXT     NOT NULL DEFAULT '',
  subdivision        LONGTEXT     NOT NULL DEFAULT '',
  city               LONGTEXT     NOT NULL DEFAULT '',
  registered_country LONGTEXT     NOT NULL DEFAULT '',
  latitude           DOUBLE,
  longitude          DOUBLE,
  accuracy_km        INT          NOT NULL DEFAULT 0,
  anonymous_proxy    BOOLEAN      NOT NULL DEFAULT false,
  satellite          BOOLEAN      NOT NULL DEFAULT false,
  PRIMARY KEY (dataset, version, range_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_asn_ranges (
  dataset     VARCHAR(128) NOT NULL,
  version     VARCHAR(128) NOT NULL,
  range_start INET6        NOT NULL,
  range_end   INET6        NOT NULL,
  asn         BIGINT       NOT NULL,
  as_org      LONGTEXT     NOT NULL DEFAULT '',
  as_domain   LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (dataset, version, range_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_ip_lists (
  realm       VARCHAR(64)  NOT NULL DEFAULT '',
  dataset     VARCHAR(128) NOT NULL,
  version     VARCHAR(128) NOT NULL,
  range_start INET6        NOT NULL,
  range_end   INET6        NOT NULL,
  category    LONGTEXT     NOT NULL,
  note        LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (realm, dataset, version, range_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_fido_authenticators (
  dataset             VARCHAR(128) NOT NULL,
  version             VARCHAR(128) NOT NULL,
  key_kind            VARCHAR(32)  NOT NULL,
  authenticator_key   VARCHAR(255) NOT NULL,
  description         LONGTEXT     NOT NULL DEFAULT '',
  protocol_family     LONGTEXT     NOT NULL DEFAULT '',
  certification_level LONGTEXT     NOT NULL DEFAULT '',
  latest_status       LONGTEXT     NOT NULL DEFAULT '',
  latest_status_at    BIGINT       NOT NULL DEFAULT 0,
  compromised         BOOLEAN      NOT NULL DEFAULT false,
  status_reports      JSON         NOT NULL DEFAULT '[]',
  metadata_statement  JSON         NOT NULL DEFAULT '{}',
  PRIMARY KEY (dataset, version, key_kind, authenticator_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_risk_fido_by_key ON sts_risk_fido_authenticators (key_kind, authenticator_key);

CREATE TABLE IF NOT EXISTS sts_risk_assessments (
  realm              VARCHAR(64)  NOT NULL,
  id                 VARCHAR(255) NOT NULL,
  at                 BIGINT       NOT NULL,
  phase              LONGTEXT     NOT NULL,
  door               LONGTEXT     NOT NULL,
  subject            VARCHAR(255) NOT NULL DEFAULT '',
  session_id         VARCHAR(255) NOT NULL DEFAULT '',
  client_id          LONGTEXT     NOT NULL DEFAULT '',
  address_sealed     LONGTEXT     NOT NULL,
  address_prefix     VARCHAR(50)  NOT NULL,
  asn                BIGINT       NOT NULL DEFAULT 0,
  as_org             LONGTEXT     NOT NULL DEFAULT '',
  country            LONGTEXT     NOT NULL DEFAULT '',
  subdivision        LONGTEXT     NOT NULL DEFAULT '',
  city               LONGTEXT     NOT NULL DEFAULT '',
  latitude           DOUBLE,
  longitude          DOUBLE,
  accuracy_km        INT          NOT NULL DEFAULT 0,
  ip_lists           JSON         NOT NULL DEFAULT '[]',
  ua_hash            LONGTEXT     NOT NULL DEFAULT '',
  ua_family          LONGTEXT     NOT NULL DEFAULT '',
  ua_os              LONGTEXT     NOT NULL DEFAULT '',
  ua_platform        LONGTEXT     NOT NULL DEFAULT '',
  bot                BOOLEAN      NOT NULL DEFAULT false,
  ja4                LONGTEXT     NOT NULL DEFAULT '',
  credential_kind    LONGTEXT     NOT NULL DEFAULT '',
  credential_hash    LONGTEXT     NOT NULL DEFAULT '',
  aaguid             LONGTEXT     NOT NULL DEFAULT '',
  authenticator_cert LONGTEXT     NOT NULL DEFAULT '',
  backup_eligible    BOOLEAN,
  backup_state       BOOLEAN,
  jkt                LONGTEXT     NOT NULL DEFAULT '',
  cert_fingerprint   LONGTEXT     NOT NULL DEFAULT '',
  datasets           JSON         NOT NULL DEFAULT '{}',
  signals            JSON         NOT NULL DEFAULT '[]',
  score              FLOAT        NOT NULL,
  level              LONGTEXT     NOT NULL,
  decision           LONGTEXT     NOT NULL,
  policy_id          LONGTEXT     NOT NULL DEFAULT '',
  error_code         LONGTEXT     NOT NULL DEFAULT '',
  origin             LONGTEXT     NOT NULL DEFAULT '',
  feedback           LONGTEXT     NOT NULL DEFAULT '',
  feedback_at        BIGINT       NOT NULL DEFAULT 0,
  PRIMARY KEY (realm, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_risk_assessments_subject ON sts_risk_assessments (realm, subject, at);
CREATE INDEX IF NOT EXISTS sts_risk_assessments_session ON sts_risk_assessments (realm, session_id);
CREATE INDEX IF NOT EXISTS sts_risk_assessments_at ON sts_risk_assessments (at);

CREATE TABLE IF NOT EXISTS sts_risk_feature_counts (
  realm    VARCHAR(64)  NOT NULL,
  subject  VARCHAR(255) NOT NULL,
  feature  VARCHAR(64)  NOT NULL,
  value    VARCHAR(255) NOT NULL,
  count    BIGINT       NOT NULL,
  first_at BIGINT       NOT NULL,
  last_at  BIGINT       NOT NULL,
  PRIMARY KEY (realm, subject, feature, value)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_risk_feature_counts_age ON sts_risk_feature_counts (realm, last_at);

-- `id` is PostgreSQL's `bigserial`; InnoDB wants an AUTO_INCREMENT column
-- first in some index, and the primary key starts with `realm`, so the table
-- carries `KEY (id)` as well.
CREATE TABLE IF NOT EXISTS sts_risk_failures (
  realm          VARCHAR(64)  NOT NULL,
  id             BIGINT       NOT NULL AUTO_INCREMENT,
  at             BIGINT       NOT NULL,
  door           LONGTEXT     NOT NULL,
  subject        VARCHAR(255) NOT NULL DEFAULT '',
  name_hmac      VARCHAR(255) NOT NULL DEFAULT '',
  address_sealed LONGTEXT     NOT NULL,
  address_prefix VARCHAR(50)  NOT NULL,
  asn            BIGINT       NOT NULL DEFAULT 0,
  error_code     LONGTEXT     NOT NULL,
  origin         LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (realm, id),
  KEY sts_risk_failures_id (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_risk_failures_subject ON sts_risk_failures (realm, subject, at);
CREATE INDEX IF NOT EXISTS sts_risk_failures_name ON sts_risk_failures (realm, name_hmac, at);
CREATE INDEX IF NOT EXISTS sts_risk_failures_prefix ON sts_risk_failures (realm, address_prefix, at);
CREATE INDEX IF NOT EXISTS sts_risk_failures_at ON sts_risk_failures (at);

CREATE TABLE IF NOT EXISTS sts_risk_session_context (
  realm          VARCHAR(64)  NOT NULL,
  session_id     VARCHAR(255) NOT NULL,
  subject        LONGTEXT     NOT NULL,
  address_prefix VARCHAR(50)  NOT NULL,
  asn            BIGINT       NOT NULL DEFAULT 0,
  country        LONGTEXT     NOT NULL DEFAULT '',
  ua_hash        LONGTEXT     NOT NULL DEFAULT '',
  ja4            LONGTEXT     NOT NULL DEFAULT '',
  jkt            LONGTEXT     NOT NULL DEFAULT '',
  score          FLOAT        NOT NULL,
  level          LONGTEXT     NOT NULL,
  updated_at     BIGINT       NOT NULL,
  PRIMARY KEY (realm, session_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_subjects (
  realm           VARCHAR(64)  NOT NULL,
  subject         VARCHAR(255) NOT NULL,
  score           FLOAT        NOT NULL,
  level           LONGTEXT     NOT NULL,
  previous_level  LONGTEXT     NOT NULL DEFAULT '',
  reason          LONGTEXT     NOT NULL DEFAULT '',
  last_assessment LONGTEXT     NOT NULL DEFAULT '',
  crossed_at      BIGINT       NOT NULL DEFAULT 0,
  actions         JSON         NOT NULL DEFAULT '{}',
  feedback        LONGTEXT     NOT NULL DEFAULT '',
  updated_at      BIGINT       NOT NULL,
  PRIMARY KEY (realm, subject)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_risk_terms_acceptances (
  id           BIGINT       NOT NULL AUTO_INCREMENT,
  provider     VARCHAR(128) NOT NULL,
  terms_digest LONGTEXT     NOT NULL,
  terms_text   LONGTEXT     NOT NULL,
  accepted_by  LONGTEXT     NOT NULL,
  accepted_via LONGTEXT     NOT NULL,
  deployment   LONGTEXT     NOT NULL DEFAULT '',
  page_digest  LONGTEXT     NOT NULL DEFAULT '',
  accepted_at  BIGINT       NOT NULL,
  origin       LONGTEXT     NOT NULL DEFAULT '',
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_risk_terms_acceptances_provider ON sts_risk_terms_acceptances (provider, accepted_at);

-- ---------------------------------------------------------------------------
-- CELLS, REPORTS, AND THE VERSION.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sts_cell_routing (
  realm      VARCHAR(64)  NOT NULL,
  kind       VARCHAR(64)  NOT NULL,
  digest     VARCHAR(255) NOT NULL,
  cell       LONGTEXT     NOT NULL,
  written_at BIGINT       NOT NULL,
  PRIMARY KEY (realm, kind, digest)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_report_artifacts (
  realm      VARCHAR(64)  NOT NULL,
  job_id     VARCHAR(255) NOT NULL,
  bytes      LONGBLOB     NOT NULL,
  sha256     LONGTEXT     NOT NULL,
  media_type LONGTEXT     NOT NULL,
  created_at BIGINT       NOT NULL,
  PRIMARY KEY (realm, job_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_report_artifact_pieces (
  realm  VARCHAR(64)  NOT NULL,
  job_id VARCHAR(255) NOT NULL,
  seq    INT          NOT NULL,
  bytes  LONGBLOB     NOT NULL,
  PRIMARY KEY (realm, job_id, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE TABLE IF NOT EXISTS sts_schema (
  version    INT         NOT NULL,
  applied_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

-- #882. Driver order 78 follows `sts_schema`, so the index is here.
CREATE INDEX IF NOT EXISTS sts_sessions_started ON sts_sessions (realm, started_at DESC, `key`);

-- THE AUDIT LOG, APPEND-ONLY (#1616, schema version 33; ASVS 5.0.0 16.4.2),
-- after the session index because driver order 79 follows it:
-- PostgreSQL's table and its two functions, here procedures. Each is ONE
-- statement, so this file needs no DELIMITER. SQL SECURITY DEFINER: they run
-- as the account running this file, and the application account may call
-- them and may not DELETE from the table (the per-table grants below).
CREATE TABLE IF NOT EXISTS sts_audit (
  realm  VARCHAR(64)  NOT NULL,
  origin VARCHAR(255) NOT NULL DEFAULT '',
  seq    BIGINT       NOT NULL,
  at     BIGINT       NOT NULL,
  body   LONGTEXT     NOT NULL,
  PRIMARY KEY (realm, origin, seq)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_nopad_bin;

CREATE INDEX IF NOT EXISTS sts_audit_at ON sts_audit (realm, at, origin, seq);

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

-- A create counts its own realm's live rows through `sts_transactions_live`
-- and stops at the cap; the tombstone sweep walks `sts_transactions_tombstoned`
-- to keep the newest `transactions.maxTombstones` (#2482).
CREATE INDEX IF NOT EXISTS sts_transactions_live ON sts_transactions (realm, redemption, outcome, expires_at);

CREATE INDEX IF NOT EXISTS sts_transactions_tombstoned ON sts_transactions (redemption, tombstoned_at);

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
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT ON ', @sts_app_database, '.`sts_audit` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_transactions` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT ON ', @sts_app_database, '.`sts_audit_realm_gone` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT SELECT, INSERT, UPDATE, DELETE ON ', @sts_app_database, '.`sts_schema` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT EXECUTE ON PROCEDURE ', @sts_app_database, '.`sts_audit_retain` TO ', @sts_app_account);
EXECUTE IMMEDIATE CONCAT('GRANT EXECUTE ON PROCEDURE ', @sts_app_database, '.`sts_audit_purge_realm` TO ', @sts_app_account);
EXECUTE IMMEDIATE IF(@sts_app_require_ssl = 1, CONCAT('ALTER USER ', @sts_app_account, ' REQUIRE SSL'), 'DO 0');

SELECT CONCAT('sts-schema: done in ', DATABASE(), '. ', @sts_app_account, ' may read and write the rows and cannot change the schema.') AS result;
