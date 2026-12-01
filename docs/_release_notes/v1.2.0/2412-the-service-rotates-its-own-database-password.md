---
title: "the service rotates its own database password"
kind: added
issue: 2412
---

The service now rotates the password of its own database login (ASVS 5.0.0
13.3.4). It uses the [service-account rotation](service-accounts.md#the-services-own-database-login).
The login is the service account `sts-database-login` in the default realm,
with the rotation target `database-login`. Every 30 days by default (its
profile `database-login`), it pushes a new password to the location the
service reads it from first. For Vault, only that field is replaced, and the
rest of the secret is kept. Then the database role changes its own password:
PostgreSQL gets a SCRAM-SHA-256 verifier and MariaDB a `mysql_native_password`
hash. Both are computed by the service, so the password is in no statement the
database sees. Open connections keep working. A new connection that the
database refuses for its login reads the password again and is tried once
more. If the database does not take the new password, the old one is pushed
back. **Monitoring → Secret store** and `GET /admin-api/secrets`
(`databaseLogin`) show the state, the last rotation and the next one due. See
[Persistence](persistence.md#rotating-the-database-password).

It is on when `persistence.databasePasswordWriteCredential` is set and the
password comes from `vault`, `aws`, `gcp` or `azure`. In the compose stack the
OpenBao seeder provides it: a token of its own that may only read and update
`secret/sts` (`openbao/database-password.hcl`).

**Upgrading.** Nothing to run, and a bare image is unchanged (rotation off,
and the page says why). A compose store seeded before this release keeps its
old policies, so rotation stays off there until the seeder is run once with
`STS_BAO_TOKEN` set to a root token, or the stack is recreated
(`docker compose down -v`). See
[Docker Compose](docker-compose.md#things-to-know-before-relying-on-it).
