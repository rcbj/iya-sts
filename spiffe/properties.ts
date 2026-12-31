// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

'use strict';
//
// File: properties.ts
//
// The fixed numeric bounds of spiffe/. One leaf
// class, static fields, requiring nothing, so a require of it
// moves no route and closes no cycle. It has no function, so
// it has no Entering/Leaving pair: one would be a debug line
// nothing calls.
//
// A field is a number the source used to spell at the use. It
// is not a setting (those stay rows of common/config.js) and
// not an error code (those stay common/error_codes.js).
// 0, 1, -1 and a numeric radix stay at the use. The module that
// published a name keeps publishing it, assigned from here.
//

class SpiffeProperties {
  // spiffe/spiffe_attestor_aws_iid.ts
  static readonly MAX_ATTACH_SECONDS = 60;
  // spiffe/spiffe_attestor_aws_iid.ts
  static readonly ORG_DEFAULT_TTL_SECONDS = 180;
  // spiffe/spiffe_attestor_aws_iid.ts
  static readonly ORG_MIN_TTL_SECONDS = 60;
  // spiffe/spiffe_attestor_aws_iid.ts
  static readonly EKS_TTL_SECONDS = 30;
  // spiffe/spiffe_attestor_aws_iid.ts
  static readonly REFRESH_RETRIES = 5;
  // spiffe/spiffe_attestor_gcp_iit.ts
  static readonly LEEWAY_SECONDS = 60;
  // spiffe/spiffe_attestor_sshpop.ts and others
  static readonly NONCE_LENGTH = 32;
  // spiffe/spiffe_attestor_tpm_devid.ts
  static readonly DEVID_NONCE_LENGTH = 32;
  // spiffe/spiffe_ca.ts
  static readonly SPIFFE_BRANCH_WAIT_MS = 20000;
  // spiffe/spiffe_ca.ts
  static readonly ESTABLISH_CLAIM_MS = 60000;
  // spiffe/spiffe_ca.ts
  static readonly ESTABLISH_WAIT_MS = 120000;
  // spiffe/spiffe_ca.ts
  static readonly ESTABLISH_POLL_MS = 250;
  // spiffe/spiffe_ca.ts
  static readonly MAX_RETAINED_AUTHORITIES = 4;
  // spiffe/spiffe_grpc.ts
  static readonly PRIVATE_DIRECTORY_MODE = 0o700;
  // spiffe/spiffe_grpc.ts
  static readonly PUBLIC_DIRECTORY_MODE = 0o755;
  // spiffe/spiffe_grpc.ts
  static readonly PRIVATE_SOCKET_MODE = 0o600;
  // spiffe/spiffe_model.ts
  static readonly GAPS_KEPT = 100;
  // spiffe/spiffe_sigstore_tuf.ts
  static readonly MAX_ROOT_ROTATIONS = 32;
  // spiffe/spiffe_sigstore_tuf.ts
  static readonly MAX_DOCUMENT_BYTES = 4 * 1024 * 1024;
  // spiffe/spiffe_tpm.ts
  static readonly ATTRIBUTE_SIGN = 0x00040000;
  // spiffe/spiffe_tpm.ts
  static readonly ATTRIBUTE_FIXED_TPM = 0x00000002;
  // spiffe/spiffe_tpm.ts
  static readonly ATTRIBUTE_FIXED_PARENT = 0x00000010;
  // spiffe/spiffe_tpm.ts
  static readonly ATTRIBUTE_RESTRICTED = 0x00010000;
  // spiffe/spiffe_tpm.ts
  static readonly GENERATED = 0xff544347;
  // spiffe/spiffe_tpm.ts
  static readonly ST_ATTEST_CERTIFY = 0x8017;
  // spiffe/spiffe_workload_attestor_k8s.ts
  static readonly DEFAULT_SECURE_PORT = 10250;
  // spiffe/workload_agent.ts
  static readonly ATTEST_PAUSE_MS = 500;
  // spiffe/spiffe_server.ts: how often a process asks whether a listener's
  // certificate is past half its life.
  static readonly LISTENER_CHECK_MS = 300000;
  // spiffe/spiffe_api.ts: the lock of an agent attesting with evidence that
  // is good once, and how long a second call for that agent waits for it.
  static readonly ATTEST_LOCK_MS = 120000;
  static readonly ATTEST_LOCK_SAFETY_MS = 10000;
  static readonly ATTEST_WAIT_MS = 5000;
  // spiffe/spiffe_tpm.ts: the shortest RSA key product relies on (ASVS
  // 5.0.0 11.4.3)
  static readonly RSA_MIN_BITS = 2048;
}
export = SpiffeProperties;
