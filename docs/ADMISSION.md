# Admission (skgate Decision Contract v1)

skpm refuses to materialize a skill that skgate has not admitted. Admission is **always on**; there is no non-enforcing mode.

## What is checked, per skill, before anything is extracted

1. The lockfile pin is a valid lowercase hex `sha256` (an entry without a digest is refused).
2. The signed security evidence for exactly that digest is **fetched from the registry by digest and verified locally** (SkillForge evidence contract):
   1. the pinned version is resolved by the registry's `verified-evidence` policy (`GET /api/v1/skills/{ns}/{name}/resolve?constraint=<pinned version>`):
      the registry must answer with that version, the lockfile's package sha256 and an evidence reference (`evidence_digest`); an ineligible version
      (unsigned, no accepted evidence, yanked, signer revoked) is refused, never replaced by another one; `latest` is never used as a pointer;
   2. `GET .../versions/{version}/evidence/{evidence_digest}` with the registry credentials (the consumer token; role `consumer` in the namespace);
   3. `sha256(body) == evidence_digest` (replaced or tampered evidence is refused), the body is a DSSE envelope of payload type
      `application/vnd.skil.security-evidence.v1+json`, a signature verifies against a key in `SKPM_EVIDENCE_TRUSTED_KEYS_FILE` (the registry is a transport,
      not a root of trust), the signed subject digest is the lockfile pin, `expires_at` is present and in the future;
   4. the **unchanged bytes** are forwarded to skgate, which repeats the authoritative verification with its own trust roots.
   5. the signed provenance of the same version (`current.provenance` of `GET .../versions/{version}/evidence`) is fetched by digest the same
      way (`sha256(body) == digest`, DSSE of payload type `application/vnd.in-toto+json`) and forwarded as `evidence.dsse_envelope`; skgate
      verifies it against its builder keys (the policy's signature and provenance requirement). A registry without that index forwards none,
      and a policy that requires provenance then denies.
   Every HTTP answer of the registry (401, 403, 404, 409, 410, 5xx) is final. Only a registry without the evidence capability yields "no evidence",
   and only a transport failure may fall under the offline policy below. `SKPM_EVIDENCE_DIR` is **not** a production path: see "Evidence directory".
3. `POST {SKPM_ADMISSION_URL}/api/v1/evaluate` with
   `{"subject":{"name","version","digest":"sha256:<hex>"},"environment":"<env>","evidence":{"subject_digest":"sha256:<hex>","security_evidence":<envelope>[,"dsse_envelope":<provenance>][,"verified_evaluation":<skeval Verified Evaluation>]}}`
   and `Authorization: Bearer <token>`. skpm does not claim any assurance fact itself; skgate derives them from the signed evidence.
4. The answer is decoded strictly (unknown or duplicate members, trailing data: refuse). The additive members of newer skgate versions
   (`tenant`, `evaluation_check`, `evaluation_record_digest`, `approval_digests`, `approver_key_ids`, `evidence_key_id`,
   `signed_decision_v1_1`) are known and accepted; they are unsigned and skpm decides nothing on them. When `signed_decision_v1_1`
   (Decision Contract v1.1) is present it is verified exactly like the v1 envelope (trusted key, strict payload, ALLOW, audience, validity)
   and must describe the same decision; a tampered or inconsistent v1.1 envelope refuses, and for a production environment a v1.1
   `production: false` (a non-production gate) refuses. The signed v1 payload may carry `tenant`. `decision` must be one of `ALLOW`, `DENY`,
   `REVIEW_REQUIRED`, `REASSESS_REQUIRED`; anything else (including the old skpm names `REVIEW` / `REASSESS`) is an error. Only `ALLOW` continues.
5. The `signed_decision` DSSE envelope (`application/vnd.skgate.decision.v1+json`, Ed25519 over the PAE of the raw payload) must verify against a
   key in the configured trusted key set; the payload is parsed strictly; `schema_version`, `decision == ALLOW`, `audience == skrun`,
   `issued_at` not in the future (5 min skew), `expires_at` in the future and at most 7 days away, `runtime_policy.artifact_digest ==
   artifact_digest`.
6. The decision is bound to the exact package digest and the requested environment, and its `decision_id` equals the one in the response.
7. `GET {SKPM_ADMISSION_URL}/api/v1/decisions/{id}/status` must answer `valid` for the same decision, digest and environment
   (`revoked`/`quarantined` purge the cached package; any other state, HTTP error or timeout refuses).

All skills of a lockfile are admitted first; if one fails nothing is installed.

Every failure aborts with exit code 3 (`AdmissionError`) and a message. Network errors, timeouts, HTTP errors, undecodable bodies, unsigned,
expired or mismatched decisions, missing evidence, missing configuration and unknown states are all refusals. The token is never logged; redirects
are never followed; plain `http://` is accepted only for loopback hosts.

Digest note: the digest admitted is the sha256 of the package archive pinned in the lockfile. skgate compares it with the subject digest inside
the signed evidence, so the evidence must be produced for that same digest.

## Paths

| Path | Behaviour |
|---|---|
| `install`, `ci`, `update --install`, `bulk-update --install`, `upgrade --install` (all go through `install`); lockfile-only edits (`rollback`, `copy`, `move`, ...) change pins but materialize nothing | gated in `installer.Install` (mandatory `Options.Admission`) |
| `add <name>` (registry) | gated after download and before extraction and before the lockfile pin is written |
| `import <zip>` | gated; there is no registry for a local bundle, so evidence must come from the explicit `SKPM_EVIDENCE_DIR` test/offline option (non-production only) |
| `add ./dir`, `add --ref`, `unpack <tarball>` | cannot be admitted (no digest, no signed evidence): refused unless `--dev-skip-admission` (development only) |
| `fetch` | fills the cache only; requires a digest pin; the cache is never trusted by itself (see below) |
| `clone`, `diff` | download for inspection/editing, do not install |
| `publish` | not an admission point: a package being published has no registry evidence yet. skgate gates consumption. |
| promote | skpm has no promote command (promotion lives in SkillForge/skgate) |

Lockfile pins must carry a digest: `lock-add` validates it, `update`/`lock` resolution refuses a registry answer without a sha256, and the installer
refuses entries without one.

### Cache

The cache is keyed by sha256 and every hit is re-hashed (a corrupted entry is purged and re-downloaded against the pin). A cached package is
served only after the full admission above succeeded **in this run**, i.e. the decision is verified, unexpired, bound to the digest, and the status
endpoint says valid. A revoked or quarantined status removes the cached archive.

Offline use: `SKPM_ADMISSION_OFFLINE_MAX_AGE` (default `0`, off). With e.g. `24h`, if skgate or the evidence source is **unreachable (transport
error)**, a previously verified decision stored under `<cache>/admission/` may be reused when it re-verifies (signature, digest, environment,
unexpired) and its last successful status check is at most that old. HTTP errors, denials and revocations are never served from the record; a
revocation deletes it. The record file is not trusted: only the signed envelope and the time of the last check are read from it.

## Evidence directory

`SKPM_EVIDENCE_DIR` (files `<sha256-hex>.json`, optionally `<sha256-hex>.provenance.json` and `<sha256-hex>.verified-evaluation.json`, forwarded as
`evidence.dsse_envelope` / `evidence.verified_evaluation`) used to be the only way to feed evidence. It is now an explicit test/offline option: it needs
`SKPM_ALLOW_EVIDENCE_DIR=1`, prints a warning, is consulted only when the registry cannot serve evidence at all (never to override a registry answer),
and is **refused** (`AdmissionError`, before any network call) when the environment is `production`/`prod` (flag, `SKPM_ENVIRONMENT` or `ci --production`).

## Packages: tgz and zip, tree digest

skil builds deterministic `.tgz` packages and SkillForge serves exactly those bytes. The installer reads `.tgz` and `.zip` packages with the
skillspec tree-digest rules (regular files only, safe paths, no collisions, packaging root stripped only for `<root>/SKILL.md`). The digest
pinned and admitted is the sha256 of the archive; the decision additionally binds the tree digest of its unpacked content, and the installer
verifies the installed directory against it, the evidence and the lockfile `tree_digest`, rolling back on any mismatch. See
[TREE_DIGEST.md](TREE_DIGEST.md).

## Configuration

| Variable | Meaning |
|---|---|
| `SKPM_ADMISSION_URL` | skgate **base** URL (e.g. `https://skgate.internal:8081`). A legacy value ending in `/api/v1/evaluate` is trimmed. Required. |
| `SKPM_ADMISSION_TOKEN_FILE` / `SKPM_ADMISSION_TOKEN` | bearer token (file preferred). Required. |
| `SKPM_ADMISSION_TRUSTED_KEYS_FILE` | hex Ed25519 public keys of skgate's decision key(s), one per line, `#` comments (the `.pub` file of `skgate keygen`). Required. Rotation: add the new key first, remove the old one after its last decision expired. |
| `SKPM_ADMISSION_TIMEOUT` | request timeout, default `10s`, max `2m`. |
| `SKPM_ADMISSION_OFFLINE_MAX_AGE` | see above, default off. |
| `SKPM_EVIDENCE_TRUSTED_KEYS_FILE` | Ed25519 public keys (hex or base64, one per line) evidence may be signed by (the evidence signing key skgate and the SkillForge namespace trust). Required for registry delivery. |
| `SKPM_EVIDENCE_DIR` + `SKPM_ALLOW_EVIDENCE_DIR=1` | explicit test/offline option, see below. Refused when the environment is production. |
| `SKPM_ENVIRONMENT` / `--environment` | environment the decision must be bound to; default `development`. |

Known limit: skgate stamps `audience: "skrun"` into every decision; skpm requires exactly that value because skgate issues no other audience.

## Development bypass

`--dev-skip-admission` (global flag) skips the gate, prints `WARNING: admission bypassed ...` for every skill, and **refuses to run** when the
environment flag or `SKPM_ENVIRONMENT` names `production`/`prod` (also with `ci --production`). It is the only way to use local directories, git refs
or bundles. Do not use it in CI.

## Migration (breaking changes)

* `SKPM_ADMISSION_ENFORCE` is removed. `1`/`true` is ignored; any other value is an error (it used to switch enforcement off).
* Without `SKPM_ADMISSION_URL`, token and trusted keys, install/ci/add/import now **fail** (they used to continue as if allowed, unless
  `--require-admission` or `production`). `--require-admission` is a deprecated no-op (always on).
* `SKPM_ADMISSION_URL` is now the skgate base URL (the old full endpoint form is still accepted).
* Evidence is fetched from SkillForge by digest and verified with `SKPM_EVIDENCE_TRUSTED_KEYS_FILE` (new, required); the registry credentials must hold the `consumer` role.
* `SKPM_EVIDENCE_DIR` needs `SKPM_ALLOW_EVIDENCE_DIR=1` and is refused in production; the registry attestation list is no longer used as an evidence source (it is not digest-bound).
* New required: `SKPM_ADMISSION_TOKEN_FILE` or `SKPM_ADMISSION_TOKEN`, `SKPM_ADMISSION_TRUSTED_KEYS_FILE`, and signed evidence per package.
* `--environment` default is `$SKPM_ENVIRONMENT` or `development` (flag added to `add` and `import`).
* Request body changed from `{name,version,package_digest,...}` to skgate's `{subject,environment,evidence}`; decision names `REVIEW`/`REASSESS` are
  `REVIEW_REQUIRED`/`REASSESS_REQUIRED`.
* `skpm publish` no longer calls admission (`--require-admission`, `--environment` are deprecated no-ops there).
* Lockfile entries without a valid lowercase hex `sha256` are refused (install, fetch, lock resolution, `lock-add`).
* `add ./dir`, `add --ref` and `unpack` now require `--dev-skip-admission`.
* Go API: `internal/admission` was rewritten (`admission.Client/Gate/Admitter`); `installer.Options.AdmissionDecisionID` is replaced by the mandatory
  `installer.Options.Admission`.

## Trust registry and revocation (production)

In production (`--environment production` or `SKPM_ENVIRONMENT=production`) skpm takes the keys evidence may be signed with **only** from skgate's
root-signed trust registry (skgate `docs/TRUST_REGISTRY.md`); `SKPM_EVIDENCE_TRUSTED_KEYS_FILE` is refused there, and so is running without a registry.

| Variable | Meaning |
|---|---|
| `SKPM_TRUST_BUNDLE` | the signed registry (DSSE `application/vnd.skgate.trust-registry.v1+json`) |
| `SKPM_TRUST_ROOT_KEYS_FILE` | the pinned root public key(s), hex, one per line (the only out-of-band trust anchor) |
| `SKPM_TRUST_STATE` | persistent state (version and digest of the installed registry, written atomically) |
| `SKPM_TRUST_GENESIS=1` | install the FIRST registry; only valid while there is no state |

A registry is accepted only if a pinned root signed it, it is not expired, its version is greater than the installed one (rollback refused), its
`previous_digest` is the installed digest (no fork or skipped update), and only keys of purpose `evidence-provider` inside their validity window are used.
**Revoking a signer = publishing the next registry version without its key**: evidence signed by it is refused at the next `install`/`ci`, and an old,
still validly signed registry that trusts it again is refused as a rollback. Non-production environments may still use the plain key file.

Revocation of evidence, of a signer key or of a package is also checked online at every `install`/`ci`: SkillForge refuses a revoked/withdrawn version at
resolution (and flags it in its version listing), and skgate answers `revoked` on the decision status for revoked packages, evidence and keys, which
refuses and purges the cached package.

## Artifact kind

skgate signs the kind of the admitted package into the decision (`artifact_kind`: absent for a skill, `"hook"` for a hook; skillspec
`docs/artifact-kinds.md`). skpm admits packages in order to install them as skills:

- a decision whose signed `artifact_kind` is `"hook"` is refused for an install, although it is a valid ALLOW;
- any other value of the member, a v1.1 envelope that names another kind than the v1 envelope, or an unsigned response member that differs
  from the signed one is refused;
- independently of the decision, the installer reads the kind from every contract file of the verified package tree and refuses a hook or
  an ambiguous kind before it writes anything.

