# Changelog

## Unreleased: artifact kind `hook`

* `skill.yaml` may declare `kind: skill` (the default when absent) or `kind: hook` with the `hook` contract (`events`, `input_contracts`,
  `output_contract`, `command`, `timeout_seconds`; skillspec `docs/artifact-kinds.md`, decision D3). `skpm validate` and `skpm package`
  accept a hook package whose contract is complete and whose `command[0]` is a regular file of the package (clean relative path, no link).
  The native skil contract form carries the same two members.
* Kind errors are errors in every validation profile: `hook` without `kind: hook`, `kind: hook` without `hook`, an unknown kind, a
  malformed contract, unknown members in `hook`, a repeated `kind`. Before, the default profile ignored `kind`/`hook` (the package was
  treated as a skill) and the strict profile refused them as unknown fields.
* skpm installs skills only. `skpm install` refuses, before anything is written, a package that declares a hook in any of its contract
  files (`skill.yaml`, `skill.yml`, `skil.yaml`, `skil.yml`, `.skil/contract.yaml`) or whose kind cannot be read unambiguously
  (`installer.ErrNotASkill`); `skpm link` refuses a hook directory.
* Admission: the decision's signed `artifact_kind` (absent for a skill, `"hook"` for a hook, skgate `docs/DECISION_CONTRACT.md`) is
  verified in the v1 and v1.1 envelopes; any other value, a v1.1 envelope naming another kind, or a response member that differs from the
  signed one is refused. A decision that admits the package as a hook is refused for a skill install.
* `skpm format` keeps `kind` and `hook` (they were dropped as unknown members before).
* Tests: `tests/unit/skill/artifact_kind_test.go`, `tests/unit/admission/artifact_kind_test.go`, `internal/installer/artifact_kind_test.go`.

## Unreleased: Verified Evaluation from SkillForge

* Admission with a `skillforge` source now also forwards skeval's Verified Evaluation (`current.evaluation` of the evidence index,
  SkillForge evidence type `evaluation`) to skgate, fetched by the announced digest and checked against that digest and the DSSE payload
  type `application/vnd.skeval.verified-evaluation.v1+json`, exactly like the provenance. A replaced or mistyped envelope is refused; an
  index without one forwards none (skgate then DENYs under `require_evaluation`). Tests: `internal/cli/admit_supporting_test.go`.

## Unreleased: mTLS client identities towards a registry

* A `skillforge` or `generic-http` registry may set `tls.ca_file` (the registry's CA bundle, replaces the system roots) and
  `tls.cert_file` / `tls.key_file` (a scoped mTLS client identity, e.g. a SkillForge read or publish identity). skpm presents that identity
  for resolve, pull and publish **and** for `install`/`ci`/`add` downloads of skills locked from that registry. Invalid material, a
  certificate without its key, or a certificate over `http://` is a configuration error; there is no fallback to an unauthenticated
  client, and `insecure_skip_verify` is never honoured. Tests: `tests/unit/registry/mtls_test.go`.

## Unreleased: skillspec pre-release contract v1

* **breaking.** An installed skill version must be strict SemVer 2.0.0 without build metadata or a leading `v` (`SKPM-VERSION-INVALID`);
  a production install needs a version (`SKPM-VERSION-MISSING`). skillspec `docs/prerelease.md` 1.2: one version names one immutable
  artifact. Republish affected packages under a new strict version.
* `VersionDecision` passes the shared skillspec vectors (`internal/admission/testdata/skillspec-prerelease-admission.json`, digest-pinned).

## Unreleased

### Changed (version contract: pre-releases only in authorized non-production environments)

- `skpm install` and `skpm add` refuse a SemVer pre-release unless the admission was for an environment listed in
  `SKPM_PRERELEASE_ENVIRONMENTS` (comma separated, non-production only; naming production is an error). A gate that signed
  `production=true`, or a production-named environment, never takes a pre-release. This also covers the development bypass; skgate enforces
  the same rule with `assurance.prerelease_environments`.

### Changed (SkillForge server-verified trust contract)

- **Signed provenance on publish.** `registry.PublishRequest.Provenance` carries a DSSE in-toto provenance envelope; the SkillForge client sends
  it byte for byte (base64) in `X-SkillForge-Provenance`, so the server can store the version as `signature_status=verified`. A registry
  type that cannot carry provenance refuses such a publish (`ErrUnsupported`) instead of silently storing the version unsigned.
- **Registry trust refusals are typed and exit 5.** A resolve answered with `409 VERSION_NOT_ELIGIBLE` or `410 VERSION_WITHDRAWN` wraps
  `registry.ErrNotEligible` / `registry.ErrWithdrawn`; `skpm add` reports them as integrity failures (exit 5) before anything is downloaded,
  not as a user error (exit 1).
- `TestSkillForgeE2E` (tag `e2e`) runs against SkillForge with real authentication: bootstrap administrator, separate publisher/maintainer/
  promoter/consumer identities, administrator-registered provenance and evidence keys, verified provenance, signed evidence bound to the
  stored tree, policy resolution, digest-bound evidence retrieval and local verification, promotion by the promoter only, and refusals
  (anonymous/role-less publish, rogue or mismatched provenance, unsigned version, tampered download). It no longer needs the loopback
  development switch and overrides it if the environment exports it.

### Fixed (ADP-E06: production admission was unreachable)

- **Supporting attestations are forwarded to skgate.** skpm sent only the security evidence, so a skgate policy with
  `signatures.required`, `provenance.required` or `assurance.require_evaluation` (every production policy; `--production` enforces the last)
  answered `DENY SKGATE-SIGNATURE-UNVERIFIED / SKGATE-PROVENANCE-UNVERIFIED` for every package. The evaluate request now carries
  `evidence.dsse_envelope` (the signed in-toto provenance) and `evidence.verified_evaluation` (skeval's Verified Evaluation) when the evidence
  source delivers them, byte for byte; skgate verifies them. Nothing can be admitted that was not before: a policy that requires them still
  denies when they are missing.
- Sources: the evidence directory reads `<sha256>.provenance.json` and `<sha256>.verified-evaluation.json` next to `<sha256>.json`
  (a present but malformed file refuses before the gate is asked); a SkillForge registry delivers `current.provenance` of
  `GET .../versions/{version}/evidence` (new endpoint key `evidence_index`), fetched by digest and checked against that digest.
  The Verified Evaluation has no registry transport in the skillspec registry API yet (open: skillspec + SkillForge).
- `registry.ErrUnsupported` is wrapped by every `Unsupported` error.
- **Verification refusals are reported with their cause.** A tree-digest mismatch, a refused package tree or a missing verified tree digest
  was printed as `Error: install failed` (exit 2, cause hidden, as an internal error). The installer now marks verification failures with
  `installer.ErrIntegrity`; `install` and `ci` report them as integrity failures with the cause (exit 5).


### Security (WP5: tree-digest correctness and execution boundary)

- **Tree digest per skillspec `docs/tree-digest.md`** (`internal/treedigest`). Replaces `installer.computeArtifactDigest`, which used an
  unframed, ambiguous algorithm, followed symlinks, ignored errors and excluded skpm's own marker. All 86 skillspec vectors (commit `6713047`,
  vendored in `testdata/treedigest/`) pass, including the golden vector.
- **Install verification.** The package tree digest must equal the signed decision `artifact_digest`, the signed evidence
  `subject.tree_digest` and the lockfile `tree_digest`; the installed directory is digested again after the swap. Any mismatch, link,
  device or unsafe member fails the install and rolls back every directory the run replaced. Production installs require at least one
  verified tree digest. `add` and `import` now go through the same verifying installer (`import` strips a packaging root only per the spec,
  no longer any shared prefix).
- **Install marker outside the tree**: `.skpm/installed/<name>.json` instead of `<installed dir>/.skpm-installed.json`. `skpm migrate`
  moves legacy markers out of installed trees.
- **Lockfile version 2**: verified tree digests are recorded as `tree_digest`; such a lockfile is written as `version: 2`
  (sklib `v0.3.1-0.20261218101207-b88fdd019353`, branch `claude/project-thread-pkcvpa`). Reading validates `tree_digest` and refuses
  unknown versions.
- **skgate evaluate response**: the additive members of current skgate (`tenant`, `evaluation_check`, `evaluation_record_digest`,
  `approval_digests`, `approver_key_ids`, `evidence_key_id`, `signed_decision_v1_1`) no longer break decoding; other unknown members are
  still refused. `signed_decision_v1_1` is verified like the v1 envelope and must match it; a v1.1 `production: false` is refused for a
  production environment. A signed `tenant` in the v1 payload is accepted.
- **`skpm exec`** hands an installed, admitted skill to `skrun exec --production --package … --artifact-dir …` after re-verifying the
  recorded decision and the installed tree digest.
- **`skpm run`** is refused in production environments and on installed/admitted skill directories (it runs `skill.yaml` scripts
  unsandboxed).

### Changed tests

- `TestInstallAdmitted` (unit) and the `integration`/`e2e` marker assertions now read the marker from `.skpm/installed/<name>.json` and assert
  that no marker exists inside the installed tree; the integration test expects marker schema `2.0`. The old assertions encoded the
  insecure in-tree marker.
