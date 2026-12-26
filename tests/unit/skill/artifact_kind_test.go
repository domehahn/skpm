package skill_test

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/skill"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const hookBlock = `kind: hook
hook:
  events: [PreToolUse]
  input_contracts: [PreToolUse/v1]
  output_contract: hook-decision/v1
  command: [bin/hook, --strict]
  timeout_seconds: 30
`

func hookFiles(mutate func(yaml string) string) map[string]string {
	files := copyMap(validSkillFiles)
	y := files["skill.yaml"] + hookBlock
	if mutate != nil {
		y = mutate(y)
	}
	files["skill.yaml"] = y
	files["bin/hook"] = "#!/bin/sh\necho '{\"decision\":\"allow\"}'\n"
	return files
}

func kindCodes(res *skill.ValidationResult) []string {
	var out []string
	for _, e := range res.Errors {
		out = append(out, e.Code)
	}
	return out
}

// A hook package validates in every profile and packages; skill.yaml (with kind and the contract) is in the archive unchanged.
func TestHookPackageValidatesAndPackages(t *testing.T) {
	for _, opts := range []skill.ValidationOptions{{}, {Strict: true, AllowMissingTests: true}} {
		res := validate(t, hookFiles(nil), opts)
		assert.True(t, res.Valid, "profile %s: %+v", res.Profile, res.Errors)
	}
	dir := writeSkillFixture(t, hookFiles(nil))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "tests"), 0o755))
	result, err := skill.NewPackager().Package(context.Background(), dir, t.TempDir())
	require.NoError(t, err)
	zr, err := zip.OpenReader(result.OutputPath)
	require.NoError(t, err)
	defer zr.Close()
	found := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		found[f.Name] = string(b)
	}
	assert.Contains(t, found["skill.yaml"], "kind: hook")
	assert.Contains(t, found, "bin/hook")
	kind, err := skill.ManifestKind([]byte(found["skill.yaml"]))
	require.NoError(t, err)
	assert.Equal(t, skill.KindHook, kind)
}

// The kind rules are errors in the DEFAULT profile too: before this change a non-strict run ignored `kind: hook` and treated the package as
// a skill.
func TestKindConfusionInManifestIsRefusedInEveryProfile(t *testing.T) {
	replace := func(old, new string) func(string) string {
		return func(y string) string {
			if !strings.Contains(y, old) {
				panic("fixture has no " + old)
			}
			return strings.Replace(y, old, new, 1)
		}
	}
	cases := map[string]struct {
		mutate func(string) string
		code   string
	}{
		"hook contract without kind":     {replace("kind: hook\n", ""), "hook_without_kind"},
		"hook contract with kind skill":  {replace("kind: hook\n", "kind: skill\n"), "hook_without_kind"},
		"kind hook without contract":     {func(y string) string { return y[:strings.Index(y, "hook:\n")] }, "missing_hook_contract"},
		"unknown kind":                   {replace("kind: hook\n", "kind: plugin\n"), "unknown_kind"},
		"upper-case kind":                {replace("kind: hook\n", "kind: Hook\n"), "unknown_kind"},
		"no events":                      {replace("events: [PreToolUse]", "events: []"), "invalid_hook_contract"},
		"duplicate event":                {replace("events: [PreToolUse]", "events: [PreToolUse, PreToolUse]"), "invalid_hook_contract"},
		"unversioned input contract":     {replace("input_contracts: [PreToolUse/v1]", "input_contracts: [PreToolUse]"), "invalid_hook_contract"},
		"unversioned output contract":    {replace("output_contract: hook-decision/v1", "output_contract: decision"), "invalid_hook_contract"},
		"timeout zero":                   {replace("timeout_seconds: 30", "timeout_seconds: 0"), "invalid_hook_contract"},
		"timeout beyond an hour":         {replace("timeout_seconds: 30", "timeout_seconds: 3601"), "invalid_hook_contract"},
		"empty command":                  {replace("command: [bin/hook, --strict]", "command: []"), "invalid_hook_contract"},
		"absolute executable":            {replace("command: [bin/hook, --strict]", "command: [/bin/sh, -c, id]"), "invalid_hook_command"},
		"escaping executable":            {replace("command: [bin/hook, --strict]", "command: [../outside]"), "invalid_hook_command"},
		"executable not in the package":  {replace("command: [bin/hook, --strict]", "command: [bin/other]"), "missing_hook_command"},
		"executable is a directory":      {replace("command: [bin/hook, --strict]", "command: [bin]"), "invalid_hook_command"},
		"unknown member in the contract": {replace("  timeout_seconds: 30\n", "  timeout_seconds: 30\n  network: true\n"), "invalid_kind"},
	}
	for name, c := range cases {
		for _, opts := range []skill.ValidationOptions{{}, {Strict: true, AllowMissingTests: true}} {
			res := validate(t, hookFiles(c.mutate), opts)
			assert.False(t, res.Valid, "%s (%s) was accepted", name, res.Profile)
			assert.Contains(t, kindCodes(res), c.code, "%s (%s): %+v", name, res.Profile, res.Errors)
		}
	}
	// and none of them packages
	for name, c := range cases {
		dir := writeSkillFixture(t, hookFiles(c.mutate))
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "tests"), 0o755))
		_, err := skill.NewPackager().Package(context.Background(), dir, t.TempDir())
		assert.Error(t, err, "%s was packaged", name)
	}
}

func TestHookExecutableMustNotBeALink(t *testing.T) {
	dir := writeSkillFixture(t, hookFiles(nil))
	require.NoError(t, os.Remove(filepath.Join(dir, "bin", "hook")))
	if err := os.Symlink("/bin/sh", filepath.Join(dir, "bin", "hook")); err != nil {
		t.Skip("symlinks unavailable")
	}
	res, err := skill.NewValidator().Validate(context.Background(), dir)
	require.NoError(t, err)
	assert.False(t, res.Valid)
	assert.Contains(t, kindCodes(res), "invalid_hook_command")
}

// A skill manifest is a skill with or without the explicit member, exactly as before.
func TestSkillKindIsTheDefaultAndMayBeExplicit(t *testing.T) {
	files := copyMap(validSkillFiles)
	files["skill.yaml"] += "kind: skill\n"
	for _, f := range []map[string]string{validSkillFiles, files} {
		res := validate(t, f, skill.ValidationOptions{Strict: true, AllowMissingTests: true})
		assert.Empty(t, res.Errors)
		kind, err := skill.ManifestKind([]byte(f["skill.yaml"]))
		require.NoError(t, err)
		assert.Equal(t, skill.KindSkill, kind)
	}
}

func TestNativeContractCarriesTheKind(t *testing.T) {
	native := "version: 1\nskill:\n  name: my-skill\n  version: 1.2.3\n  description: Does things\ncompatibility:\n  platforms: [claude-code]\n"
	files := copyMap(validSkillFiles)
	files["skill.yaml"] = native + hookBlock
	files["bin/hook"] = "x\n"
	res := defaultValidate(t, files)
	assert.True(t, res.Valid, "%+v", res.Errors)
	files["skill.yaml"] = native + "kind: hook\n"
	res = defaultValidate(t, files)
	assert.Contains(t, kindCodes(res), "missing_hook_contract")
	files["skill.yaml"] = native + "kind: plugin\n"
	res = defaultValidate(t, files)
	assert.Contains(t, kindCodes(res), "unknown_kind")
}

func TestManifestKindNeverGuesses(t *testing.T) {
	base := validSkillFiles["skill.yaml"]
	for name, doc := range map[string]string{
		"kind twice":          base + "kind: skill\nkind: hook\n",
		"kind is a list":      base + "kind: [hook]\n",
		"kind is a number":    base + "kind: 1\n",
		"unreadable":          base + "kind: [hook\n",
		"two documents":       base + "---\nkind: hook\n",
		"top level is a list": "- kind: hook\n",
		"hook without kind":   strings.Replace(base+hookBlock, "kind: hook\n", "", 1),
		"kind without hook":   base + "kind: hook\n",
	} {
		k, err := skill.ManifestKind([]byte(doc))
		assert.Error(t, err, "%s read as %q", name, k)
	}
}

func TestPackageKindRequiresEveryContractFileToAgree(t *testing.T) {
	skillYAML, hookYAML := []byte(validSkillFiles["skill.yaml"]), []byte(validSkillFiles["skill.yaml"]+hookBlock)
	k, err := skill.PackageKind(map[string][]byte{})
	require.NoError(t, err)
	assert.Equal(t, skill.KindSkill, k)
	k, err = skill.PackageKind(map[string][]byte{"skill.yaml": hookYAML})
	require.NoError(t, err)
	assert.Equal(t, skill.KindHook, k)
	_, err = skill.PackageKind(map[string][]byte{"skill.yaml": skillYAML, "skil.yaml": hookYAML})
	assert.Error(t, err)
	_, err = skill.PackageKind(map[string][]byte{"skill.yaml": skillYAML, ".skil/contract.yaml": []byte("kind: plugin\n")})
	assert.Error(t, err)
	assert.True(t, skill.IsManifestName("Skill.YAML"))
	assert.False(t, skill.IsManifestName("docs/skill.yaml"))
}
