---
title: "Keys in memory: OpenSSL's secure heap, no core dumps, idle data keys dropped"
kind: security
issue: 2321
---
The service now starts with OpenSSL's secure heap (`--secure-heap`), so the
private keys OpenSSL parses are held in a guard-paged arena that is left out
of a core dump and zeroed when freed: `keys.secureHeapBytes`, 64 MiB by
default, 0 to turn it off, restart to apply. A full arena refuses the next key
parse, so the service warns at 80 % (`STS-KEYS-0222`), and says at start when
it has no secure heap (`STS-KEYS-0221`). It also sets its own core-dump limit
to 0, and the compose files and the AWS, GCP and Azure deployments start the
container with `ulimits: core: 0` (`STS-KEYS-0223` when neither took effect).
The key-encryption key, every data key and every parsed private key are held
as node `KeyObject`s rather than as text, and a realm's decrypted key set is
no longer kept between uses. A data key unused for `keys.dataKeyIdleS` (300
seconds; 0 keeps them) is dropped and unwrapped again at its next use, by the
per-process `keys.memory-residency` job (`STS-KEYS-0220` if one will not
unwrap again). The key-encryption key stays in memory unless it is in a key
management service or an HSM. Monitoring → Encryption shows all of it. See
[Keys in memory](key-management.md#keys-in-memory).
