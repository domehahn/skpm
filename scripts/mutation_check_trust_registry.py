#!/usr/bin/env python3
"""Mutation check for skpm's trust registry (production evidence keys come only from the root-signed, rollback-protected registry).

Breaks each security-relevant check once, requires that the named test selection fails, restores the file byte for byte (also when killed).
usage: scripts/mutation_check_trust_registry.py
Exit status 0 only if every mutant was killed.
"""
import shlex
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEL = "./tests/unit/admission"
F = "internal/admission/trustregistry.go"

# (name, file, old, new, selector)
M = [
    ("registry: not signed by a pinned root accepted", F, "if !signed {\n\t\treturn nil, errors.New(\"the trust bundle is not signed by a pinned root key\")", "if false {\n\t\treturn nil, errors.New(\"the trust bundle is not signed by a pinned root key\")", SEL),
    ("registry: wrong payload type accepted", F, "if env.PayloadType != TrustRegistryPayloadType {", "if false {", SEL),
    ("registry: expired registry accepted", F, "if !now.Before(exp) {", "if false {", SEL),
    ("registry: future-dated registry accepted", F, "iss.After(now.Add(maxClockSkew))", "false", SEL),
    ("registry: unknown schema accepted", F, "if b.SchemaVersion != trustRegistrySchema || b.Version < 1 {", "if false {", SEL),
    ("registry: unknown members accepted", F, "dec.DisallowUnknownFields()\n\tif err := dec.Decode(&b); err != nil {", "if err := dec.Decode(&b); err != nil {", SEL),
    ("registry: duplicate members accepted", F, "if err := rejectDuplicateKeys(payload); err != nil {", "if false {", SEL),
    ("registry: first install without --genesis accepted", F, "case cur == nil && !genesis:", "case false:", SEL),
    ("registry: genesis bundle may skip version 1", F, "if b.Version != 1 || b.PreviousDigest != \"\" {", "if false {", SEL),
    ("registry: genesis over an installed state accepted", F, "case genesis:\n\t\treturn fmt.Errorf(\"%s=1 is only valid", "case false:\n\t\treturn fmt.Errorf(\"%s=1 is only valid", SEL),
    ("registry: rollback accepted (older or equal version)", F, "case b.Version <= cur.Version:", "case b.Version < cur.Version:", SEL),
    ("registry: fork accepted (previous digest not chained)", F, "case b.PreviousDigest != cur.Digest:", "case false:", SEL),
    ("registry: corrupt state accepted", F, "if err := d.Decode(&s); err != nil || s.Version < 1 || s.Digest == \"\" {", "if false {", SEL),
    ("registry: a non evidence-provider key is trusted", F, "if k.Purpose != purposeEvidenceProvider || k.Algorithm != \"ed25519\" {", "if k.Algorithm != \"ed25519\" {", SEL),
    ("registry: key before not_before trusted", F, "if t, err := time.Parse(time.RFC3339, k.NotBefore); err != nil || now.Before(t) {", "if false {", SEL),
    ("registry: key after not_after trusted", F, "if t, err := time.Parse(time.RFC3339, k.NotAfter); err != nil || !now.Before(t) {", "if false {", SEL),
    ("registry: a registry without a usable key accepted", F, "if len(keys) == 0 {\n\t\treturn nil, errors.New(\"the trust registry holds no usable", "if false {\n\t\treturn nil, errors.New(\"the trust registry holds no usable", SEL),
    ("production: the plain key file accepted", F, "if os.Getenv(EnvEvidenceKeys) != \"\" {", "if false {", SEL),
    ("production: no registry accepted", F, "if !configured {\n\t\t\treturn nil, fmt.Errorf(\"production requires", "if false {\n\t\t\treturn nil, fmt.Errorf(\"production requires", SEL),
    ("production: a production alias is not recognised", "internal/admission/env.go", 'case "production", "prod":', 'case "production":', SEL),
]


def run(sel):
    p = subprocess.run(["go", "test", "-count=1"] + shlex.split(sel), cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr)[-300:]


def main():
    for sg in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sg, lambda *a: sys.exit(143))
    killed = survived = 0
    for name, f, old, new, sel in M:
        path = ROOT / f
        orig = path.read_bytes()
        n = orig.decode().count(old)
        if n != 1:
            print(f"BROKEN   {name}: pattern occurs {n} times in {f}")
            survived += 1
            continue
        try:
            path.write_text(orig.decode().replace(old, new))
            rc, tail = run(sel)
        finally:
            path.write_bytes(orig)
        if rc != 0:
            print(f"KILLED   {name}")
            killed += 1
        else:
            print(f"SURVIVED {name}  <-- the tests did not notice")
            survived += 1
    print(f"\nkilled={killed} survived={survived}")
    sys.exit(1 if survived else 0)


main()
