---
title: "The service rotates its own database password"
kind: added
issue: 2412
pr: 2417
---

The service now rotates the password of its own database login (ASVS 5.0.0
13.3.4). It uses the [service-account rotation](service-accounts.md#the-services-own-database-login).
The login is the service account `sts-database-login` in the default realm,
with the rotation target `database-login`. Every 30 days by default (its
profile `database-login`), it pushes a new password to the location the
service reads it from first, with the one it replaces beside it
(`databasePasswordPrevious`). Then the database role changes its own
password: PostgreSQL gets a SCRAM-SHA-256 verifier and MariaDB a
`mysql_native_password` hash. Both are computed by the service, so the
password is in no statement the database sees. Open connections keep
working. A new connection that the database refuses for its login reads the
password again and is tried once more. If the database does not take the new
password, the one it accepts is pushed back. If a node stops between the push
and the change, every process falls back to the previous password beside the
new one, and the next run repairs the store. **Monitoring → Secret store** and
`GET /admin-api/secrets` (`databaseLogin`) show the state, the last rotation
and the next one due, and say what to do when it is off. See
[Persistence](persistence.md#rotating-the-database-password).

It is on when `persistence.databasePasswordWriteCredential` is set, the
password comes from `vault`, `aws`, `gcp` or `azure`, and it has a secret of
its own. It is off while the service runs as cells. In the compose stack the
OpenBao seeder provides it: it moves the password to `secret/sts-database`,
leaves a pointer in `secret/sts`, and mints a token that may only read and
update `secret/sts-database` (`openbao/database-password.hcl`).

**Upgrading.** Nothing to run, and a bare image is unchanged (rotation off,
and the page says why). A compose store seeded before this release keeps its
old policies and its password in `secret/sts`, so rotation stays off there
until the seeder is run once with `STS_BAO_TOKEN` set to a root token, or the
stack is recreated (`docker compose down -v`). See
[Docker Compose](docker-compose.md#things-to-know-before-relying-on-it).

**Re-running the schema script.** `postgres/schema.sql` and
`mariadb/schema.sql` now set the application role's password only when one
is given (`-v sts_app_password=`, `@sts_app_password`); run again without
one, they leave an existing role's password alone, so a re-run cannot undo a
rotation. A run that relied on the default `sts_app` being put back now
passes it. See [Persistence](persistence.md#building-it-and-the-role-that-cannot-rebuild-it).
