# Admission (skgate Decision Contract v1)

skpm refuses to materialize a skill that skgate has not admitted. Admission is **always on**; there is no non-enforcing mode.

## What is checked, per skill, before anything is extracted

1. The lockfile pin is a valid lowercase hex `sha256` (an entry without a digest is refused).
2. The signed security evidence for exactly that digest is obtained: a DSSE envelope of payload type
   `application/vnd.skil.security-evidence.v1+json` that was delivered with the package, either as a registry attestation of the version
   (`AttestationRegistry.ListAttestations`; the record's predicate must be the envelope and its signed subject must name the pinned digest) or
   out of band as `$SKPM_EVIDENCE_DIR/<sha256-hex>.json`. No evidence: refuse.
3. `POST {SKPM_ADMISSION_URL}/api/v1/evaluate` with
   `{"subject":{"name","version","digest":"sha256:<hex>"},"environment":"<env>","evidence":{"subject_digest":"sha256:<hex>","security_evidence":<envelope>}}`
   and `Authorization: Bearer <token>`. skpm does not claim any assurance fact itself; skgate derives them from the signed evidence.
4. The answer is decoded strictly (unknown or duplicate members, trailing data: refuse). `decision` must be one of `ALLOW`, `DENY`,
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
| `import <zip>` | gated; evidence must be in `$SKPM_EVIDENCE_DIR` |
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

## Configuration

| Variable | Meaning |
|---|---|
| `SKPM_ADMISSION_URL` | skgate **base** URL (e.g. `https://skgate.internal:8081`). A legacy value ending in `/api/v1/evaluate` is trimmed. Required. |
| `SKPM_ADMISSION_TOKEN_FILE` / `SKPM_ADMISSION_TOKEN` | bearer token (file preferred). Required. |
| `SKPM_ADMISSION_TRUSTED_KEYS_FILE` | hex Ed25519 public keys of skgate's decision key(s), one per line, `#` comments (the `.pub` file of `skgate keygen`). Required. Rotation: add the new key first, remove the old one after its last decision expired. |
| `SKPM_ADMISSION_TIMEOUT` | request timeout, default `10s`, max `2m`. |
| `SKPM_ADMISSION_OFFLINE_MAX_AGE` | see above, default off. |
| `SKPM_EVIDENCE_DIR` | directory with `<sha256-hex>.json` evidence envelopes. |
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
* New required: `SKPM_ADMISSION_TOKEN_FILE` or `SKPM_ADMISSION_TOKEN`, `SKPM_ADMISSION_TRUSTED_KEYS_FILE`, and signed evidence per package.
* `--environment` default is `$SKPM_ENVIRONMENT` or `development` (flag added to `add` and `import`).
* Request body changed from `{name,version,package_digest,...}` to skgate's `{subject,environment,evidence}`; decision names `REVIEW`/`REASSESS` are
  `REVIEW_REQUIRED`/`REASSESS_REQUIRED`.
* `skpm publish` no longer calls admission (`--require-admission`, `--environment` are deprecated no-ops there).
* Lockfile entries without a valid lowercase hex `sha256` are refused (install, fetch, lock resolution, `lock-add`).
* `add ./dir`, `add --ref` and `unpack` now require `--dev-skip-admission`.
* Go API: `internal/admission` was rewritten (`admission.Client/Gate/Admitter`); `installer.Options.AdmissionDecisionID` is replaced by the mandatory
  `installer.Options.Admission`.
