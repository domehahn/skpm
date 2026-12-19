# Changelog

## Unreleased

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
