<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: BUSL-1.1
-->

# sts-pdp

The service's own policy decisions, as Node 1.2.0 makes them (#444,
phase 4). The XACML engine is `sts-xacml` and is only called here. This
crate is what surrounds it: which policy is asked, what it is told, and what
its answer does. It is a library: nothing in it is wired into `sts-runtime`.

## The survey, and the order taken

Engine-facing pieces first. The sizes are Node's lines, comments included.

| | Node | Lines | Rust | What it calls |
|---|---|---|---|---|
| 1 | the attribute tables of `xacml/xacml_templates.ts` | | `vocabulary` | |
| 2 | the five built-in documents of `xacml_templates.ts` | | `builtin`, `policies/` | |
| 3 | `xacml/xacml_store.ts`, reading | 1846 | `store`, `pattern_safety` | the directory |
| 3b | `xacml/xacml_store.ts`, the repository's revision | | `revisions` | the cluster's counters and claims |
| 4 | `xacml/xacml_pip.ts` | 757 | `pip` | the directory, ownership, roles |
| 5 | `xacml/xacml_request.js` | | `request` | |
| 6 | the scope, exchange, transfer and passkey verdicts | 870 | `verdicts`, `passkey_rules` | 2, 5 |
| 7 | `xacml/xacml_role_pep.ts` | 2182 | `role_pep` | 3 to 6, the registers |
| 8 | `xacml/xacml_access_pep.ts`, `common/access_gate.ts` | 1444 | `access` | 3 to 5, the registers |
| 9 | `xacml/xacml_{risk,signal}_pep.ts` | 575 | `reactions` | 3, 5 |
| 9b | `xacml/role_eligibility.ts` | 863 | `eligibility` | 3, 4, the registers |
| 10 | `common/issuance_gate.js` | 1874 | `issuance` | 7, 11, accounts, devices, risk |
| 11 | `conditional-access/` | 6085 | `ca` | the engine, its own rows, people |

**There is no decision cache to port.** Node keeps parsed policies, the
built-in documents by name and conditional access's compiled documents by
revision, and decides anew each time. The same three are kept here, each
under a key that changes when what it was made of does, so there is nothing
to invalidate.

**A decision sees one repository.** `PolicyStore` hands a decision a
snapshot, and conditional access reads its documents once and makes its
request, its answer and the caps it stores from that reading.

## What is left

| Node | Why |
|---|---|
| `xacml/fga_{map,pep,policies}.ts` | Fine-grained authorization: 2432 lines nothing here calls |
| `role_eligibility.ts`'s ALFA source for a role's policy | ALFA is administration |
| `xacml_monitor.ts` | `Journal::record` is told of each decision; the counters are the wiring's |
| the template catalogue, the editor and ALFA | Administration |
| the policy enforcement point control plane, AuthZEN, UMA, GNAP | Phase 8 |

## What the wiring fills

| Trait | From |
|---|---|
| `ports::Environment` | the realm's settings and `mode` |
| `ports::PolicyDirectory` | `ou=policies`, as one consistent read |
| `revisions::Stamps`, `revisions::Numbers` | the revision attributes of `ou=policies`; counters and claims |
| `ports::Registers` | applications and roles |
| `eligibility::EligibleRoles` | dynamic roles and the applications they are offered for |
| `ports::Information` | entries and ownership, for the information point |
| `ports::SignInFacts` | a person's factors, the passkey profile |
| `ports::Journal` | the audit log and the decision counters |
| `issuance::IssuanceFacts` | accounts, devices, risk, mechanisms, hardware tokens |
| `ca::facts::People`, `ca::service::Surroundings` | people, sessions, cells, the clock |
| `ca::store::Rows` | the four `conditionalAccess.*` stores |

`CaService::sweep` is a scheduler job's body, per realm, and
`CaService::receive_signal` is the cell operation `ca::names::SIGNAL_OP`.
`ca::store::merge_signals` and `merge_restrictions` are what the store does
with another cell's copy of a row.

## Where it differs from Node on purpose

* **A port that fails says so.** A fact that cannot be read ends the
  information point's part of a decision as Indeterminate.
* **The realm and the address of the request are arguments**, the address as
  the member `requestAddress` of the question. Node reads both ambiently.
* **A session cap is kept with the revisions its decision was made from.**
* **An import is one write.** Node clears the set and writes each document,
  and puts the old set back if that fails.
* **Conditional access's limit on documents is checked under a lock**, in
  the process.
* **A policy that cannot be parsed is logged once per repository read.**
* **Conditional access lists its documents by id**, Node as they were
  written.
* **What the engine does not say.** Its status carries no missing attribute,
  and why a document does not load is in its XML parser's words.
* **Time zones are `chrono-tz`'s**, not ICU's. Names are taken in any case,
  and offsets such as `+05:30` as `Intl` takes them.

## Tests

`tests/pdp_vectors.rs` and `tests/conditional_vectors.rs` compare with
Node's recorded answers, made by `tests/tools/pdp-vectors.js`:

```bash
STS_ONLY=pdp node tests/tools/crypto-vectors.js <dir>     # in the tests image
STS_CRYPTO_VECTORS=<dir> cargo test -p sts-pdp
```

`tests/access_vectors.rs` compares the access questions of
`tests/tools/xacml-vectors.js` (`STS_ONLY=xacml`), and with
`STS_WRITE_VECTORS=1` writes what `tests/rust_crypto_vectors.js` holds to
Node's PDP.

The rest need no vectors: what is refused when it cannot be decided, and a
policy that changes while decisions are made.
