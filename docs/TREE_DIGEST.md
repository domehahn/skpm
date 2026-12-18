# Tree digest, install verification and the execution boundary

skpm implements the skill **tree digest** of skillspec `docs/tree-digest.md` (normative, version 1) in `internal/treedigest`. It replaced the
former `installer.computeArtifactDigest`, which used a different, unframed algorithm (`sha256(path ‖ bytes ‖ …)`: `{"ab":""}` and `{"a":"b"}`
collided), followed symlinks, ignored errors and excluded skpm's own marker file. The golden tree now gives
`sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8`, the same value skil signs, skgate admits, skrun recomputes and skwatch
watches.

## Conformance

`testdata/treedigest/tree-digest.json` is a copy of skillspec `vectors/tree-digest.json` at commit `6713047` (`testdata/treedigest/SOURCE.md`).
`go test ./internal/treedigest/` runs all 86 vectors (tgz, zip and directory forms) and fails on any different digest, any refusal where a
digest is expected and any digest where a refusal is expected. Never "fix" an expected value from skpm's output: update the copy from a new
skillspec commit instead.

Highlights of the rules (see the spec for all of them): links, devices, FIFOs and any other non-regular member are **refused**, never skipped
or followed; `..` segments, absolute and drive-letter paths, backslashes, control characters and invalid UTF-8 are refused; names are cleaned
(`./a//b` → `a/b`); case/NFC collisions and file/directory conflicts are refused; an empty tree is refused; the single packaging root of an
archive is stripped **only** when `<root>/SKILL.md` (exact case) exists; the archive form comes from the declared type/suffix, not from sniffing.

## Install (`skpm install`, `ci`, `add`, `import`)

Per skill, after admission:

1. The cached archive is re-hashed against the lockfile `sha256` pin.
2. The archive is read as a tree (§4/§5) in memory. Nothing is written for a refused archive.
3. Its tree digest must equal **every** verified expectation that exists: the signed decision `artifact_digest` (when skgate bound the decision
   to the tree, i.e. it names the archive as `package_digest`), the signed evidence `subject.tree_digest`, and the lockfile `tree_digest`.
   In a production environment at least one of them must exist (skillspec lockfile.md rule 3).
4. The files are written into a staging directory (exclusive create, never through a link); the staging directory is digested (§5.3) and
   swapped into place; then the **installed** directory is digested again and compared.
5. Any mismatch or error rolls back every directory this run replaced (the previous content is restored) and the command fails. Only when
   every skill verified are the install markers written and the backups removed.

The archive format is taken from the lockfile `package_type` (`tgz`/`zip`), else the suffix of `artifact`, else of `download_url`. Only a
legacy entry that declares none of them falls back to the gzip magic.

### Lockfile version 2

When every installed skill has a verified tree digest, `skpm install` writes it into the lockfile as `tree_digest` and the file becomes
`version: 2` (sklib `spec.LockedSkill.TreeDigest`, skillspec `docs/lockfile.md`). A lockfile that would record a tree digest for only some
entries is written as version 1 without them (a warning is printed); the next install records them again. Reading validates `tree_digest`
wherever it appears, requires it in every version 2 entry, and refuses unknown versions. `--frozen-lockfile` never rewrites the lockfile.

### Install marker outside the tree

The marker is `.skpm/installed/<skill>.json` in the project (work) directory, never `<installed dir>/.skpm-installed.json`: a file inside the
tree changes its tree digest, so skrun and skwatch would always see a drifted tree. The marker records the tree digest, the installed paths,
the decision id and environment and the verified Decision Contract v1 envelope (used by `skpm exec`).

**Migration.** Re-running `skpm install` replaces each installed directory wholesale, which removes an old in-tree marker. Without
reinstalling, `skpm migrate` moves every `<installed_to>/.skpm-installed.json` of the lockfile to `.skpm/installed/<skill>.json` (flagged
`migrated`, `verified: false`, with the old non-conforming digest dropped) and removes it from the tree. `skpm query --digest` reads both.

## Execution boundary

### `skpm exec` (hand-off to skrun)

```
skpm exec <skill> --authorization <authz.json> --run-id <id> [--skgate-url URL] [--skgate-key-file FILE] \
          [--skgate-token-file FILE] [--receipt FILE] [--workspace DIR] [--skrun PATH] -- <command> [args...]
```

skpm executes nothing itself. It checks that the lockfile entry has a `tree_digest`, that the marker records the same digest and a verified
decision (a `--dev-skip-admission` install is refused), that the decision still verifies against the trusted skgate keys, is unexpired, is
bound to the pinned package and binds that tree digest, that the installed directory has not drifted, and that the cached archive matches the
pin. It then runs

```
skrun exec --production --package <archive> --artifact-dir <installed dir> --authorization <authz.json> --run-id <id> \
           --skgate-url <url> --skgate-key-file <file> --environment <decision environment> [...] -- <command> [args...]
```

skrun repeats every check independently. skrun requires a skgate **execution authorization** for the decision (issued by a principal with the
skgate authorizer role) and consumes it before anything runs; skpm passes it through and does not request one. The skrun binary is `--skrun`,
`$SKPM_SKRUN` or `skrun` on `PATH`.

### `skpm run` is authoring only

`skpm run` executes `skill.yaml` scripts with the user's shell, unsandboxed. It is refused:

- in any production environment (`--environment` or `SKPM_ENVIRONMENT` = `production`/`prod`);
- on an installed or admitted skill directory or any directory below one: a directory that a lockfile in it or an ancestor installs to, one
  that an out-of-tree install marker names, or one containing a legacy `.skpm-installed.json`.
