---
title: "Keys in memory: OpenSSL's secure heap, no core dumps, idle data keys dropped"
kind: security
issue: 2321
pr: 2350
backport: "none — hardening beyond what 1.1.0 promised, not a fault in it"
---
The service now starts with OpenSSL's secure heap (`--secure-heap`), so the
private keys OpenSSL parses are held in a guard-paged arena that is left out
of a core dump and zeroed when freed: `keys.secureHeapBytes`, 64 MiB by
default, 0 to turn it off, restart to apply. A full arena refuses the next key
parse, so the service warns at 80 % (`STS-KEYS-0250`), and says at start when
it has no secure heap (`STS-KEYS-0249`) or one that is not locked in memory
(`STS-KEYS-0252`: the locked-memory limit is below its size). The compose
files and the GCP and Azure deployments raise that limit to 128 MiB (on AWS
Fargate it stays `unlocked`). It also sets its own core-dump limit
to 0, and the compose files and the GCP and Azure deployments start the
container with `ulimits: core: 0` (`STS-KEYS-0251` when neither took effect;
on AWS Fargate the task sets no such limit and the service's own setting
holds). The key-encryption key, every data key and a realm's signing keys
while they are decrypted for use are held as node `KeyObject`s rather than as
text (the certificate authority's own keys too since #2361), and a realm's
decrypted key set is no longer kept between uses. A data key unused for `keys.dataKeyIdleS` (300
seconds; 0 keeps them) is dropped and unwrapped again at its next use, by the
per-process `keys.memory-residency` job (`STS-KEYS-0248` if one will not
unwrap again). The key-encryption key stays in memory unless it is in a key
management service or an HSM. Monitoring → Encryption shows all of it. See
[Keys in memory](key-management.md#keys-in-memory).
