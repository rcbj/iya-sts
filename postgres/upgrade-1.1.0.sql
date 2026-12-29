-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
-- SPDX-License-Identifier: BUSL-1.1
--
-- File: postgres/upgrade-1.1.0.sql
--
-- ---------------------------------------------------------------------------
-- RELEASE 1.1.x TO RELEASE 1.2.0, ON A LIVE STORE.
--
-- Release 1.1.x is schema version 32; 1.2.0 is 35. This file does these
-- things, each idempotent:
--
--   * ONE DATA STEP, which keeps a 1.1.x deployment's OAuth clients
--     working across a changed default — THE DEFAULT SCOPES OF A CLIENT
--     THAT DECLARES NONE, below (#1589);
--   * THE PEER RSA FLOOR OF AN UPGRADED STORE: keys.peerRsaMinBits kept at
--     2048, the floor 1.1.x applied, where nothing is stored (#2479);
--   * THE HOSTS THIS SERVICE MAY DIAL: the marker
--     security.outboundEmptyMeansAny, so an empty list still means any
--     host name, and an internal destination is still dialled, as in
--     1.1.x (#2474, #2481, #2587);
--   * THE TRANSACTION ENFORCEMENT OF AN UPGRADED STORE: transactions.enforce
--     kept at warn, where nothing is stored (#2491);
--   * THE APPEND-ONLY AUDIT LOG (#1616, schema version 33): the table
--     `sts_audit`, its index, the two SECURITY DEFINER functions rows leave
--     it through, the application role's INSERT and SELECT on it and
--     nothing more, and the version row 33 — THE AUDIT LOG, below. The
--     rows already held move into it when the 1.2.0 service first starts:
--     they are sealed, and this file cannot open them. Neither function
--     deletes a row younger than `sts_audit_floor_age_ms()`, thirty days
--     (#2403), and the realm purge deletes only after the realm has been
--     gone that long by `sts_audit_realm_gone`, which the owner's trigger on
--     `sts_realms` writes with the server's clock (#2585), so a store that
--     ran an earlier copy of this file takes both by running it again. A
--     realm already removed when it runs has no row there, and its audit
--     rows stay until the table owner deletes them;
--   * THE TRANSACTION REGISTRY (#2447, #2482): `sts_transactions` and its
--     indexes;
--   * THE ASKED-NAMES INDEX (#1328, #2662; schema version 34):
--     `sts_ldap_entries_asked_names` rebuilt with `stslocalizedclaims`
--     among the asked names, where its definition lacks it, and the
--     version row 34 — THE ASKED-NAMES INDEX, at the end;
--   * THE WRITING TRANSACTION'S NUMBER (#1590 P5, schema version 35):
--     the nullable `sts_changes.txn`, and the version row 35, last.
--
-- THIS FILE IS HAND-WRITTEN. regenerate-model-docs.sh does not emit it.
-- tests/postgres_schema.js holds it to the step below.
--
-- ---------------------------------------------------------------------------
-- RUNNING IT.
--
--   psql -v ON_ERROR_STOP=1 -f postgres/upgrade-1.1.0.sql \
--        "postgres://owner@host:5432/sts"
--
-- As the table owner — the role `postgres/schema.sql` was run as — and
-- BEFORE starting the 1.2.0 image: its application role cannot create the
-- audit table, and the service refuses to start without it
-- (STS-STORE-0029, naming this file). The scope value is read by a 1.2.0
-- process already running at its next change-log pull. A 1.1.x process ignores the key (config.js's
-- applyPersistedOverrides() logs STS-CORE-0008 and leaves the value in the
-- store). A second run writes nothing. A store from 1.0.0 runs
-- upgrade-1.0.0.sql first, then this file.
--
-- -v sts_schema=sts and -v sts_app_role=sts_app are the defaults, the
-- names postgres/schema.sql uses. A store with no sts_schema version of
-- 32 or later is refused: it is older than release 1.1.0, and
-- upgrade-1.0.0.sql is its first step.
--
-- MariaDB's twin is mariadb/upgrade-1.1.0.sql.
-- ---------------------------------------------------------------------------
\set ON_ERROR_STOP on
\if :{?sts_schema}
\else
\set sts_schema sts
\endif
\if :{?sts_app_role}
\else
\set sts_app_role sts_app
\endif
SET search_path TO :"sts_schema", public;

SELECT (to_regclass('sts_schema') IS NOT NULL)::int AS schema_present
\gset
\if :schema_present
\else
-- \quit ignores an exit code in this psql, so a refused store would
-- otherwise look like success. RAISE makes ON_ERROR_STOP return non-zero.
\echo 'upgrade-1.1.0: no sts_schema on search_path' :'sts_schema' '(then public). This script upgrades a release 1.1.x store. It does not build one.'
DO $refuse$ BEGIN
  RAISE EXCEPTION
    'upgrade-1.1.0: no sts_schema on that search_path. This script does not build a store.';
END $refuse$;
\endif

-- 0 and 1, never t/f. psql's \if treats the letters f as true.
SELECT (EXISTS (
          SELECT 1 FROM sts_schema WHERE version >= 32
       ))::int AS at_least_32
\gset
\if :at_least_32
\else
DO $refuse$ BEGIN
  RAISE EXCEPTION
    'upgrade-1.1.0: sts_schema has no version >= 32. Release 1.1.0 is version 32. Run upgrade-1.0.0.sql first.';
END $refuse$;
\endif

-- ---------------------------------------------------------------------------
-- THE DEFAULT SCOPES OF A CLIENT THAT DECLARES NONE (#1589; rcbj
-- 2026-11-24: option 1, "openid only", with the compatibility step).
--
-- 1.2.0 makes oauth2.undeclaredClientScopes default to `openid`: in product
-- mode a client whose oauthAllowedScope lists nothing — typically one that
-- registered itself (RFC 7591) without a `scope` member — is issued
-- `openid` alone (ASVS 5.0.0 10.4.11). Every release before it gave such a
-- client OpenID Connect's six scopes, offline_access among them, and the
-- realm's OpenID4VCI scopes; on the new default every such client a 1.1.x
-- store holds would be refused invalid_scope (STS-OAUTH-0578) at its next
-- request for profile, email or a refresh token. So an upgraded store is
-- given `legacy`, the old set, and the operator moves it to `openid` once
-- each client declares what it needs — /admin/mode reports the requirement
-- as NOT MET while it is `legacy`, and each such client's page names the
-- default it is given (docs/v1.3.x/release-notes.md, "Behaviour change: a
-- client that declares no scopes is issued openid alone"). A new install
-- gets the default.
--
-- WHAT IS READ. Whether the store holds any application: a row of
-- sts_ldap_entries whose parent_key starts `ou=applications,` (dn_key is the
-- normalized DN and parent_key is generated from it; neither is sealed).
-- Whether a client declares scopes is on the entry's attributes, which may
-- be sealed, so it is not read: every store with an application keeps the
-- old set, which is what each of its clients had.
--
-- WHAT IS WRITTEN, and only where NO value is stored already, so a value an
-- operator set wins and a second run writes nothing: the default realm's
-- sts_appconfig row {"raw": "legacy"}. That row is PROCESS-WIDE — config.js
-- reads the default realm's overrides as every realm's fallback — so every
-- realm keeps the old set too, and a realm created after the upgrade
-- inherits it until the operator sets the default realm to `openid`. A
-- realm storing a value of its own keeps it.
--
-- A CHANGE-LOG ROW (sts_changes, kind `appconfig`, origin `upgrade-1.1.0`)
-- is written beside the write when it changed something, so a running 1.2.0
-- process reads the value at its next change-log pull.
--
-- A CELL OR TIER DATABASE without sts_appconfig, sts_ldap_entries or
-- sts_changes is skipped, saying so: the step needs the directory and the
-- settings in ONE database. Where they are split, set the value by hand
-- (POST /admin-api/config/set, oauth2.undeclaredClientScopes = legacy).
-- ---------------------------------------------------------------------------
SELECT (to_regclass('sts_appconfig') IS NOT NULL
        AND to_regclass('sts_ldap_entries') IS NOT NULL
        AND to_regclass('sts_changes') IS NOT NULL)::int
       AS scope_tables_present
\gset
\if :scope_tables_present
WITH written AS (
  INSERT INTO sts_appconfig (key, value)
  SELECT 'oauth2.undeclaredClientScopes', '{"raw": "legacy"}'::jsonb
   WHERE EXISTS (SELECT 1 FROM sts_ldap_entries
                  WHERE parent_key LIKE 'ou=applications,%')
  ON CONFLICT (key) DO NOTHING
  RETURNING 1)
INSERT INTO sts_changes (origin, kind)
SELECT 'upgrade-1.1.0', 'appconfig' WHERE EXISTS (SELECT 1 FROM written);

SELECT COALESCE((SELECT value->>'raw' FROM sts_appconfig
                  WHERE key = 'oauth2.undeclaredClientScopes'), '(default)')
         AS undeclared_client_scopes
\gset
\echo 'upgrade-1.1.0: oauth2.undeclaredClientScopes stored for the default realm, the fallback of every realm:' :'undeclared_client_scopes'
\else
\echo 'upgrade-1.1.0: sts_appconfig, sts_ldap_entries or sts_changes is not in this database, so oauth2.undeclaredClientScopes was not written. Set it to legacy by hand while any client declares no scopes.'
\endif

-- ---------------------------------------------------------------------------
-- THE PEER RSA FLOOR OF AN UPGRADED STORE (#2479, the compatibility review
-- of #2461).
--
-- 1.2.0 holds a new peer RSA key to keys.peerRsaMinBits, 3072 bits in
-- product (ASVS 5.0.0 11.2.3). Every release before it took 2048, and a
-- partner whose 2048-bit key 1.1.x verified (a client assertion, a DPoP
-- proof, a request object, a federation statement, a PKINIT client's MODP
-- group 14) would be refused at its next request. So an upgraded store is
-- given 2048, the floor it had, and the operator raises it once the
-- partners hold 3072-bit keys. A new install gets the default.
--
-- WHAT IS WRITTEN, only where NO value is stored, so a value an operator
-- set wins and a second run writes nothing: the default realm's
-- sts_appconfig row {"raw": "2048"}, every realm's fallback. A change-log
-- row follows when it wrote. A database without sts_appconfig or
-- sts_changes is skipped, saying so: set the value by hand there
-- (POST /admin-api/config/set, keys.peerRsaMinBits = 2048).
-- ---------------------------------------------------------------------------
SELECT (to_regclass('sts_appconfig') IS NOT NULL
        AND to_regclass('sts_changes') IS NOT NULL)::int
       AS rsa_floor_tables_present
\gset
\if :rsa_floor_tables_present
WITH written AS (
  INSERT INTO sts_appconfig (key, value)
  SELECT 'keys.peerRsaMinBits', '{"raw": "2048"}'::jsonb
  ON CONFLICT (key) DO NOTHING
  RETURNING 1)
INSERT INTO sts_changes (origin, kind)
SELECT 'upgrade-1.1.0', 'appconfig' WHERE EXISTS (SELECT 1 FROM written);

SELECT COALESCE((SELECT value->>'raw' FROM sts_appconfig
                  WHERE key = 'keys.peerRsaMinBits'), '(default)')
         AS peer_rsa_min_bits
\gset
\echo 'upgrade-1.1.0: keys.peerRsaMinBits stored for the default realm, the fallback of every realm:' :'peer_rsa_min_bits'
\else
\echo 'upgrade-1.1.0: sts_appconfig or sts_changes is not in this database, so keys.peerRsaMinBits was not written. Set it to 2048 by hand to keep 1.1.x partners verifying.'
\endif

-- ---------------------------------------------------------------------------
-- THE SIGNING ALGORITHMS OF AN UPGRADED STORE (#2529).
--
-- 1.2.0 makes ES384 the default classical signature (NSA's CNSA 1.0 names
-- ECDSA P-384) for ten settings that signed with RS256, ES256 or a P-256 key
-- in every release before it: access and refresh tokens, signed_metadata,
-- the WS-Trust JWT, Security Event Tokens, policy exports, OpenID4VCI
-- credentials and status lists, OpenID4VP request objects, OpenID Federation
-- statements, realm-made person DID keys, and the KDC's PKINIT key
-- (ec-p384). A relying party, receiver, wallet or federation member that
-- pinned the old algorithm would refuse what an upgraded 1.1.x signs next,
-- so an upgraded store keeps the value 1.1.x used, and the operator moves
-- each when its partners are ready. A new install gets the defaults
-- (rcbj, 2026-12-08: "new installs only").
--
-- pki.keyAlgorithm (now ec-p384) is NOT kept: it is read only when a
-- certificate authority is BUILT, so an upgraded store's authorities keep
-- their keys whatever it says, and a stored value would read as an
-- operator's choice and switch off each use case's own preference (an EC
-- P-256 SPIFFE authority; pki.js's algorithmsForUseCase()). A realm created
-- after the upgrade gets an EC P-384 branch under the existing Root.
--
-- WHAT IS WRITTEN, only where NO value is stored, so a value an operator
-- set wins and a second run writes nothing: the default realm's
-- sts_appconfig row {"raw": "<1.1.x default>"} for each, every realm's
-- fallback. A change-log row follows when it wrote. A database without
-- sts_appconfig or sts_changes is skipped, saying so.
-- ---------------------------------------------------------------------------
SELECT (to_regclass('sts_appconfig') IS NOT NULL
        AND to_regclass('sts_changes') IS NOT NULL)::int
       AS signing_alg_tables_present
\gset
\if :signing_alg_tables_present
WITH kept (key, raw) AS (VALUES
  ('oauth2.accessTokenSigningAlg', 'default'),
  ('oauth2.signedMetadataAlgorithm', 'RS256'),
  ('wstrust.jwtAlgorithm', 'RS256'),
  ('ssf.signingAlgorithm', 'RS256'),
  ('pki.policyExportAlgorithm', 'RS256'),
  ('oid4vci.credentialSigningAlgorithm', 'RS256'),
  ('oid4vp.requestObjectSigningAlgorithm', 'RS256'),
  ('oidfed.signingAlg', 'ES256'),
  ('did.personKeyAlgorithm', 'ES256'),
  ('krb5.pkinitKdcKeyAlgorithm', 'ec-p256')),
written AS (
  INSERT INTO sts_appconfig (key, value)
  SELECT key, jsonb_build_object('raw', raw) FROM kept
  ON CONFLICT (key) DO NOTHING
  RETURNING 1)
INSERT INTO sts_changes (origin, kind)
SELECT 'upgrade-1.1.0', 'appconfig' WHERE EXISTS (SELECT 1 FROM written);

SELECT string_agg(key || '=' || (value->>'raw'), ', ' ORDER BY key)
         AS signing_algorithms_kept
  FROM sts_appconfig
 WHERE key IN ('oauth2.accessTokenSigningAlg', 'oauth2.signedMetadataAlgorithm', 'wstrust.jwtAlgorithm', 'ssf.signingAlgorithm', 'pki.policyExportAlgorithm', 'oid4vci.credentialSigningAlgorithm', 'oid4vp.requestObjectSigningAlgorithm', 'oidfed.signingAlg', 'did.personKeyAlgorithm', 'krb5.pkinitKdcKeyAlgorithm')
\gset
\echo 'upgrade-1.1.0: the signing algorithms stored for the default realm, the fallback of every realm:' :'signing_algorithms_kept'
\else
\echo 'upgrade-1.1.0: sts_appconfig or sts_changes is not in this database, so the 1.1.x signing algorithms were not written. Set them by hand (docs/v1.3.x/release-notes.md) to keep signing as 1.1.x did.'
\endif

-- ---------------------------------------------------------------------------
-- THE HOSTS THIS SERVICE MAY DIAL (#2474, #2481).
--
-- 1.2.0 makes security.outboundAllowedHosts default to `private,loopback`
-- in product mode — no host at all — and a list that names no host dials
-- no public IP address and no domain name (the three risk-download hosts
-- still need no entry). Release 1.1.x read the same setting the other
-- way round: its default was empty, and EMPTY MEANT ANY PUBLIC HOST. So a 1.1.x deployment
-- that never wrote the setting — or wrote it empty, in the store, the
-- environment or an appconfig file (1.1.x's env/defaults.js carries "") —
-- would dial none of its partners at its first 1.2.0 start.
--
-- WHAT IS WRITTEN IS A MARKER, NOT A LIST: the default realm's sts_appconfig
-- row security.outboundEmptyMeansAny = {"raw": "true"}, every realm's
-- fallback, only where no value is stored. With it, the effective list —
-- the value after every level config.js resolves, a realm's own included
-- — is read as 1.1.x read it, and the service warns once per realm
-- (STS-FED-0254): a list that names no host (empty, or only the product
-- default's groups `private,loopback`) is read as `*`, any host name and
-- every internal address; a list that names hosts but no internal address
-- admits every internal address, since 1.2.0's list names internal
-- destinations too (#2587) and 1.1.x dialled an administrator's private
-- relay, database or PEP without asking it. A list that names both is used
-- exactly as written.
--
-- WHY NOT STORE `*` IN THE LIST, as this file did until 2026-12-08: a
-- stored value is a runtime override, the FIRST level resolve() asks, so a
-- stored `*` won over STS_SECURITY_OUTBOUND_ALLOWED_HOSTS and the appconfig
-- files, and widened a narrow list a 1.1.x install took from either of
-- them to every host. The marker widens only what was empty. A stored list,
-- empty or naming hosts, and a realm's own value are left as they are.
--
-- A new install builds its store with schema.sql, never with this file,
-- stores no marker and keeps the strict empty reading. `*` still does not
-- name a public IP literal (1.1.x refused those in product anyway). An
-- operator tightens an upgraded install by naming the hosts, or by turning
-- the marker off (POST /admin-api/config/set); a reset of the marker puts
-- the default, off, back, and nothing here runs again. An install upgraded
-- on a 1.2.0 development build before 2026-12-08 holds a stored `*` list
-- instead; 1.2.0 is unreleased, so nothing converts it.
--
-- WHY HERE AND NOT AT THE FIRST START: this file is the one step every
-- database upgrade takes exactly once (the 1.2.0 service refuses to start
-- without the audit table it creates), it runs before any 1.2.0 process
-- has dialled anything, and it is the one place that knows the store came
-- from 1.1.x. A change-log row (origin `upgrade-1.1.0`) follows the write
-- when it wrote, so a running process reads it at its next pull. An ldif
-- store has no upgrade script; its operator sets the marker, or the list,
-- by hand (docs/v1.3.x/configuration.md).
-- ---------------------------------------------------------------------------
SELECT (to_regclass('sts_appconfig') IS NOT NULL
        AND to_regclass('sts_changes') IS NOT NULL)::int
       AS outbound_tables_present
\gset
\if :outbound_tables_present
WITH written AS (
  INSERT INTO sts_appconfig (key, value)
  SELECT 'security.outboundEmptyMeansAny', '{"raw": "true"}'::jsonb
  ON CONFLICT (key) DO NOTHING
  RETURNING 1)
INSERT INTO sts_changes (origin, kind)
SELECT 'upgrade-1.1.0', 'appconfig' WHERE EXISTS (SELECT 1 FROM written);

SELECT COALESCE((SELECT value->>'raw' FROM sts_appconfig
                  WHERE key = 'security.outboundEmptyMeansAny'), '(default)')
         AS outbound_empty_means_any
\gset
\echo 'upgrade-1.1.0: security.outboundEmptyMeansAny stored for the default realm, the fallback of every realm:' :'outbound_empty_means_any'
\else
\echo 'upgrade-1.1.0: sts_appconfig or sts_changes is not in this database, so security.outboundEmptyMeansAny was not written. Set it to true by hand, or set security.outboundAllowedHosts to the hosts this service dials.'
\endif

-- ---------------------------------------------------------------------------
-- THE TRANSACTION ENFORCEMENT OF AN UPGRADED STORE (#2491; rcbj
-- 2026-12-08: `on` in product and `warn` in development for a new install,
-- `warn` kept for an upgraded one).
--
-- 1.2.0 marks the sensitive operations of /admin-api, /account-api,
-- /authn-api, /report-api and /gnap-api as redeeming an Iya-Transaction-ID,
-- and transactions.enforce defaults to `on` in product: a marked call
-- without one is refused 400. No 1.1.x client sends the header, so every script and
-- integration a 1.1.x store serves that calls one of those operations
-- would be refused at its next call. So an upgraded store is given `warn`
-- — the call runs and the audit log records transaction.missing
-- (STS-TXN-0027), which is how the operator finds each caller — and the
-- operator moves it to `on` once they send the header. In development the
-- write changes nothing, `warn` being that mode's default already, and it
-- keeps a store that later moves to product at `warn`. A new install gets
-- the default.
--
-- WHAT IS WRITTEN, only where NO value is stored, so a value an operator
-- set wins and a second run writes nothing: the default realm's
-- sts_appconfig row {"raw": "warn"}, every realm's fallback. A realm
-- storing a value of its own keeps it. A change-log row follows when it
-- wrote, so a running 1.2.0 process reads it at its next pull. A database
-- without sts_appconfig or sts_changes is skipped, saying so: set the value
-- by hand there (POST /admin-api/config/set, transactions.enforce = warn).
-- ---------------------------------------------------------------------------
SELECT (to_regclass('sts_appconfig') IS NOT NULL
        AND to_regclass('sts_changes') IS NOT NULL)::int
       AS txn_tables_present
\gset
\if :txn_tables_present
WITH written AS (
  INSERT INTO sts_appconfig (key, value)
  SELECT 'transactions.enforce', '{"raw": "warn"}'::jsonb
  ON CONFLICT (key) DO NOTHING
  RETURNING 1)
INSERT INTO sts_changes (origin, kind)
SELECT 'upgrade-1.1.0', 'appconfig' WHERE EXISTS (SELECT 1 FROM written);

SELECT COALESCE((SELECT value->>'raw' FROM sts_appconfig
                  WHERE key = 'transactions.enforce'), '(default)')
         AS transactions_enforce
\gset
\echo 'upgrade-1.1.0: transactions.enforce stored for the default realm, the fallback of every realm:' :'transactions_enforce'
\else
\echo 'upgrade-1.1.0: sts_appconfig or sts_changes is not in this database, so transactions.enforce was not written. Set it to warn by hand to keep 1.1.x clients working.'
\endif

-- ---------------------------------------------------------------------------
-- THE AUDIT LOG, APPEND-ONLY (#1616, ASVS 5.0.0 16.4.2; schema version 33).
--
-- Until 1.2.0 the audit ring was sealed segments in `sts_minted`, which the
-- application role may UPDATE and DELETE like every other row there: its
-- keyed chain showed a change, and nothing prevented one. 1.2.0 writes one
-- sealed row per event into `sts_audit`, where that role holds INSERT and
-- SELECT and nothing else, and rows leave through two functions owned by the
-- role running this file. The statements are postgres/schema.sql's, and
-- tests/postgres_schema.js holds the two to each other.
--
-- THE ROWS ALREADY HELD are copied in by the 1.2.0 service at its first
-- start (they are sealed under keys this file does not hold), with their
-- chain checksums, and the old segments removed — common/audit.js.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sts_audit (
  realm text NOT NULL,
  origin text NOT NULL DEFAULT '',
  seq bigint NOT NULL,
  at bigint NOT NULL,
  body text NOT NULL,
  PRIMARY KEY (realm, origin, seq)
);
CREATE INDEX IF NOT EXISTS sts_audit_at ON sts_audit (realm, at, origin, seq);

-- PG_TEMP LAST ON THE PATH OF EVERY FUNCTION BELOW (#2585). A SECURITY
-- DEFINER function's fixed search_path is searched AFTER the caller's
-- temporary schema unless `pg_temp` is named, and named last: the
-- application role keeps TEMPORARY (see the revocations at the bottom), so
-- without this it could create a temporary `sts_realms` or
-- `sts_audit_realm_gone` of its own and the purge would read that one. Set
-- here rather than at the top because only the functions that capture it
-- with `SET search_path FROM CURRENT` need it.
SET search_path TO :"sts_schema", public, pg_temp;

-- RETENTION: everything in a realm older than its newest `p_keep` rows, in
-- (at, origin, seq) order — the audit page's order. **The function keeps
-- at least 1000 whatever it is asked**, because the caller is the role this
-- table is protected FROM: a service that could pass 1 could empty the log
-- one call at a time. `audit.maxEvents` below that is honoured by the
-- reader, which shows no more than it says. SECURITY DEFINER with its
-- search_path fixed where it is created (this schema, then `public`, where
-- nobody may create, then `pg_temp`), so a
-- caller cannot redirect `sts_audit` to a table of its own.
-- THE AGE BELOW WHICH NO AUDIT ROW LEAVES (#2403): thirty days, in
-- milliseconds. Both functions below delete only rows older than this,
-- whatever they are asked, because the role that calls them is the role
-- the table is protected FROM: it can pass any `p_keep`, so without this
-- floor it could cut a live realm's log to its newest 1000 rows. With it,
-- the last thirty days stay whatever that role does, which is the window
-- audit export has to copy them out. An owner who wants another age
-- replaces this one function, and does so again after running this file.
CREATE OR REPLACE FUNCTION sts_audit_floor_age_ms()
  RETURNS bigint LANGUAGE sql STABLE AS $$ SELECT 2592000000::bigint $$;

-- WHEN A REALM WENT, BY THE DATABASE'S CLOCK (#2585; ASVS 5.0.0 16.4.2).
-- The purge below deletes a realm's rows only once the realm has been gone
-- or retiring for the floor's age, and that time is written HERE, by the
-- trigger after it, never by the application role: that role may write
-- `sts_realms` (the service retires and removes realms through it), so a
-- time it wrote — `retiring_at`, or the absence of a row — is a time it
-- could backdate or make up on the spot. Until #2585 the purge believed
-- `sts_realms`, and whoever held the service's credential could mark a live
-- realm retiring, or delete its row, and erase its log past thirty days at
-- once. The role may read this table and nothing more (the REVOKE after
-- the grants below). `gone_at` is NULL while the realm is live.
CREATE TABLE IF NOT EXISTS sts_audit_realm_gone (
  realm   text   NOT NULL,
  gone_at bigint,
  PRIMARY KEY (realm)
);

-- The trigger: every row written to `sts_realms`, as the role that ran this
-- file, with `clock_timestamp()` — the server's clock, which no session can
-- set. A realm deleted, or renamed away from its id, is gone from that
-- instant; a row written with `retiring_at` set is retiring from the first
-- such write (a later one keeps the earlier time); a row written with it
-- NULL — a realm defined again, or retirement undone by hand — clears the
-- claim, so a realm that comes back is not purged. TRUNCATE is not
-- watched: the application role holds none on `sts_realms`.
CREATE OR REPLACE FUNCTION sts_audit_realm_note()
  RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
DECLARE
  now_ms bigint := (extract(epoch FROM clock_timestamp()) * 1000)::bigint;
  mark bigint;
BEGIN
  IF TG_OP = 'DELETE' THEN
    INSERT INTO sts_audit_realm_gone AS g (realm, gone_at)
    VALUES (OLD.id, now_ms)
    ON CONFLICT (realm) DO UPDATE SET gone_at = COALESCE(g.gone_at, EXCLUDED.gone_at);
    RETURN NULL;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF OLD.id IS DISTINCT FROM NEW.id THEN
      INSERT INTO sts_audit_realm_gone AS g (realm, gone_at)
      VALUES (OLD.id, now_ms)
      ON CONFLICT (realm) DO UPDATE SET gone_at = COALESCE(g.gone_at, EXCLUDED.gone_at);
    END IF;
  END IF;
  IF NEW.retiring_at IS NOT NULL THEN
    mark := now_ms;
  END IF;
  INSERT INTO sts_audit_realm_gone AS g (realm, gone_at)
  VALUES (NEW.id, mark)
  ON CONFLICT (realm) DO UPDATE SET gone_at = CASE WHEN EXCLUDED.gone_at IS NULL THEN NULL ELSE COALESCE(g.gone_at, EXCLUDED.gone_at) END;
  RETURN NULL;
END $$;

CREATE OR REPLACE TRIGGER sts_realms_audit_gone AFTER INSERT OR UPDATE OR DELETE ON sts_realms FOR EACH ROW EXECUTE FUNCTION sts_audit_realm_note();

CREATE OR REPLACE FUNCTION sts_audit_retain(p_realm text, p_keep bigint)
  RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
DECLARE
  keep bigint := GREATEST(COALESCE(p_keep, 0), 1000);
  cutoff bigint := (extract(epoch FROM clock_timestamp()) * 1000)::bigint
                   - sts_audit_floor_age_ms();
  edge record;
  gone bigint;
BEGIN
  SELECT a.at, a.origin, a.seq INTO edge FROM sts_audit a
   WHERE a.realm = p_realm
   ORDER BY a.at DESC, a.origin DESC, a.seq DESC OFFSET keep - 1 LIMIT 1;
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  DELETE FROM sts_audit a
   WHERE a.realm = p_realm AND (a.at, a.origin, a.seq) < (edge.at, edge.origin, edge.seq)
     AND a.at < cutoff;
  GET DIAGNOSTICS gone = ROW_COUNT;
  RETURN gone;
END $$;

-- A REALM'S ROWS, ONLY WHEN THE REALM HAS BEEN GONE OR GOING FOR THE
-- FLOOR'S AGE: not live in `sts_realms`, and `sts_audit_realm_gone` saying,
-- on the database's clock, that it went more than
-- `sts_audit_floor_age_ms()` ago (#2585) — and then only its rows older
-- than that age (#2403); the rest go at a later run, once they are that
-- old. A realm with no row there (one removed before the trigger existed,
-- or in a database that is not the realm registry) is never purged here.
-- Never the default realm, which has no row in `sts_realms` and is never
-- removed.
CREATE OR REPLACE FUNCTION sts_audit_purge_realm(p_realm text)
  RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $$
DECLARE
  cutoff bigint := (extract(epoch FROM clock_timestamp()) * 1000)::bigint
                   - sts_audit_floor_age_ms();
  gone bigint;
BEGIN
  IF p_realm IS NULL OR p_realm = '' OR p_realm = 'default' THEN
    RETURN 0;
  END IF;
  IF EXISTS (SELECT 1 FROM sts_realms r
              WHERE r.id = p_realm AND r.retiring_at IS NULL) THEN
    RETURN 0;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM sts_audit_realm_gone g
                  WHERE g.realm = p_realm AND g.gone_at < cutoff) THEN
    RETURN 0;
  END IF;
  DELETE FROM sts_audit a WHERE a.realm = p_realm AND a.at < cutoff;
  GET DIAGNOSTICS gone = ROW_COUNT;
  RETURN gone;
END $$;

REVOKE ALL ON FUNCTION sts_audit_floor_age_ms() FROM PUBLIC;
REVOKE ALL ON FUNCTION sts_audit_realm_note() FROM PUBLIC;
REVOKE ALL ON FUNCTION sts_audit_retain(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION sts_audit_purge_realm(text) FROM PUBLIC;

-- The default privileges postgres/schema.sql set hand a new table all four
-- verbs; the two it may keep are granted outright in case they were not,
-- and the rest taken away.
GRANT SELECT, INSERT ON sts_audit TO :"sts_app_role";
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON sts_audit FROM :"sts_app_role";
GRANT EXECUTE ON FUNCTION sts_audit_retain(text, bigint)
  TO :"sts_app_role";
GRANT EXECUTE ON FUNCTION sts_audit_purge_realm(text) TO :"sts_app_role";
GRANT SELECT ON sts_audit_realm_gone TO :"sts_app_role";
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON sts_audit_realm_gone FROM :"sts_app_role";

-- ---------------------------------------------------------------------------
-- THE TRANSACTION REGISTRY (#2447, #2482).
--
-- 1.2.0 redeems a transaction identifier in one conditional UPDATE on
-- `sts_transactions`, which a 1.1.x store does not have. Until #2482 this
-- file left it out, and a 1.2.0 process whose role may not create tables
-- refused to open the store (STS-STORE-0029). The statements are
-- postgres/schema.sql's, and tests/postgres_schema.js holds the two to each
-- other. Each is IF NOT EXISTS, so a store that already has the table (one
-- a 1.2.0 process or a later schema.sql built) changes nothing. The two
-- last indexes are what a create counts a realm's live rows through and
-- what the tombstone sweep walks (#2482).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sts_transactions (
  id_hash       text   NOT NULL,
  status_hash   text   NOT NULL,
  type          text   NOT NULL,
  realm         text   NOT NULL,
  client_id     text   NOT NULL,
  subject       text   NOT NULL,
  session_id    text   NOT NULL DEFAULT '',
  operation     text   NOT NULL,
  resource      text   NOT NULL DEFAULT '',
  redemption    text   NOT NULL,
  outcome       text   NOT NULL DEFAULT '',
  redemption_id text   NOT NULL DEFAULT '',
  created_at    bigint NOT NULL,
  expires_at    bigint NOT NULL,
  redeemed_at   bigint NOT NULL DEFAULT 0,
  finished_at   bigint NOT NULL DEFAULT 0,
  revoked_at    bigint NOT NULL DEFAULT 0,
  tombstoned_at bigint NOT NULL DEFAULT 0,
  origin        text   NOT NULL DEFAULT '',
  PRIMARY KEY (id_hash),
  UNIQUE (status_hash)
);
CREATE INDEX IF NOT EXISTS sts_transactions_expiry ON sts_transactions (redemption, expires_at);
CREATE INDEX IF NOT EXISTS sts_transactions_finished ON sts_transactions (redemption, finished_at);
CREATE INDEX IF NOT EXISTS sts_transactions_pending ON sts_transactions (redemption, outcome, redeemed_at);
CREATE INDEX IF NOT EXISTS sts_transactions_live ON sts_transactions (realm, redemption, outcome, expires_at);
CREATE INDEX IF NOT EXISTS sts_transactions_tombstoned ON sts_transactions (redemption, tombstoned_at);

-- The default privileges postgres/schema.sql set give a table this role
-- creates the four verbs; they are granted outright as well, in case this
-- file is run by a role those defaults do not name.
GRANT SELECT, INSERT, UPDATE, DELETE ON sts_transactions
  TO :"sts_app_role";

INSERT INTO sts_schema (version) VALUES (33) ON CONFLICT (version) DO NOTHING;

-- ---------------------------------------------------------------------------
-- THE ASKED-NAMES INDEX (#1328, schema version 34; #2662).
--
-- 1.2.0 asks the directory who holds `stslocalizedclaims` (a person's
-- language documents) through `sts_ldap_entries_asked_names`, whose
-- expression and predicate spell every asked name. A 1.1.x store's index
-- predates that name, so through it the question answers "nobody". The
-- driver's step for it, `sts_ldap_entries_asked_names_v31`, is ADVISORY —
-- the application role does not own the table and only logs STS-STORE-0083
-- — so until #2662 a store upgraded with this file kept the old index, and
-- said version 33 where 1.2.0 is 34, until somebody ran schema.sql.
--
-- WHAT IS READ: the index's definition in pg_indexes, in this schema. It is
-- rebuilt only when it is missing or lacks one of the names the driver's
-- step looks for, so a second run (or a store schema.sql already brought
-- to 34) builds nothing. The DROP and the CREATE are schema.sql's, and
-- tests/postgres_schema.js holds the CREATE to that file's. Outside a
-- transaction, deliberately: the CREATE holds directory WRITES off while it
-- reads the whole table (reads go on), where a transaction around both would
-- hold the DROP's exclusive lock, and so every read, for the build. Between
-- the two a holder question reads the table without the index: slower, the
-- same answer. On a large store run this at a quiet time.
-- ---------------------------------------------------------------------------
SELECT (NOT EXISTS (
          SELECT 1 FROM pg_indexes
           WHERE schemaname = :'sts_schema'
             AND indexname = 'sts_ldap_entries_asked_names'
             AND position('stsbackupcodes' in indexdef) > 0
             AND position('pwdaccountlockedtime' in indexdef) > 0
             AND position('stsassertionkeypair' in indexdef) > 0
             AND position('stslocalizedclaims' in indexdef) > 0
       ))::int AS asked_names_owed
\gset
\if :asked_names_owed
\echo 'upgrade-1.1.0: rebuilding sts_ldap_entries_asked_names with stslocalizedclaims among the asked names (#1328). Directory writes wait until it is built.'
DROP INDEX IF EXISTS sts_ldap_entries_asked_names;
CREATE INDEX IF NOT EXISTS sts_ldap_entries_asked_names ON sts_ldap_entries USING gin ((jsonb_path_query_array(attr_names, '$[*] ? (@ == "federationlink" || @ == "hobapublickey" || @ == "memberof" || @ == "oauthconsent" || @ == "pwdaccountlockedtime" || @ == "stsacmeeabkey" || @ == "stsandroidattestedcredential" || @ == "stsassertionissuer" || @ == "stsassertionkeypair" || @ == "stsbackupcodes" || @ == "stscertificatehostname" || @ == "stsclaimsourcetokens" || @ == "stsdefaultdelegationsemantics" || @ == "stsdelegationsemantics" || @ == "stsdeviceandroidkey" || @ == "stsdevicekey" || @ == "stsenrolledcertificate" || @ == "stsenrolledprivatekey" || @ == "stskrb5keyinfo" || @ == "stskrb5keys" || @ == "stslocalizedclaims" || @ == "stsmailfactor" || @ == "stsmayact" || @ == "stsnotdelegated" || @ == "stssamlassertionissuer" || @ == "stssamlassertionkeypair" || @ == "stsscepchallenge" || @ == "stsselfissuedsubject" || @ == "stsserviceaccount" || @ == "ststotpcredential" || @ == "stswebauthncredential" || @ == "stswebauthnuserhandle")'))) WITH (fastupdate = off) WHERE attr_names ?| ARRAY['federationlink', 'hobapublickey', 'memberof', 'oauthconsent', 'pwdaccountlockedtime', 'stsacmeeabkey', 'stsandroidattestedcredential', 'stsassertionissuer', 'stsassertionkeypair', 'stsbackupcodes', 'stscertificatehostname', 'stsclaimsourcetokens', 'stsdefaultdelegationsemantics', 'stsdelegationsemantics', 'stsdeviceandroidkey', 'stsdevicekey', 'stsenrolledcertificate', 'stsenrolledprivatekey', 'stskrb5keyinfo', 'stskrb5keys', 'stslocalizedclaims', 'stsmailfactor', 'stsmayact', 'stsnotdelegated', 'stssamlassertionissuer', 'stssamlassertionkeypair', 'stsscepchallenge', 'stsselfissuedsubject', 'stsserviceaccount', 'ststotpcredential', 'stswebauthncredential', 'stswebauthnuserhandle'];
\else
\echo 'upgrade-1.1.0: sts_ldap_entries_asked_names already asks for stslocalizedclaims; not rebuilt.'
\endif

INSERT INTO sts_schema (version) VALUES (34) ON CONFLICT (version) DO NOTHING;

-- ---------------------------------------------------------------------------
-- THE WRITING TRANSACTION'S NUMBER (#1590 P5, schema version 35). Nullable,
-- so a 1.1.x row reads as "no transaction recorded"; adding it rewrites
-- nothing. The driver adds it itself when its role may, and the application
-- role may not, which is why it is here.
-- ---------------------------------------------------------------------------
ALTER TABLE sts_changes ADD COLUMN IF NOT EXISTS txn bigint;

INSERT INTO sts_schema (version) VALUES (35) ON CONFLICT (version) DO NOTHING;

\echo 'upgrade-1.1.0: done. sts_audit and sts_transactions are in place and the application role may only add to the audit log and read it; sts_ldap_entries_asked_names asks for stslocalizedclaims (schema version 34); sts_changes records its writing transaction (schema version 35). schema.sql was not run. The 1.2.0 image can start.'
