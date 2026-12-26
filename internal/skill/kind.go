package skill

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Artifact kinds (skillspec docs/artifact-kinds.md, decision D3). A package is a skill unless its skill.yaml states `kind: hook`; a hook is
// never a default. skpm packages both kinds and installs skills only: a hook is a program for an isolated hook runner, never something to
// materialize into an agent's skill directory.
const (
	KindSkill = "skill"
	KindHook  = "hook"
)

// HookContract is the `hook` member of skill.yaml (skillspec schemas/skill.schema.json).
type HookContract struct {
	Events         []string `yaml:"events"`
	InputContracts []string `yaml:"input_contracts"`
	OutputContract string   `yaml:"output_contract"`
	Command        []string `yaml:"command"`
	TimeoutSeconds int      `yaml:"timeout_seconds"`
}

var (
	hookEventRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*(?:[.-][A-Za-z0-9]+)*$`)
	hookContractRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.-]*/v[1-9][0-9]*$`)
	knownHookKeys  = map[string]bool{"events": true, "input_contracts": true, "output_contract": true, "command": true, "timeout_seconds": true}
)

// ArtifactKind is the kind the manifest declares: "skill" when the member is absent. An unknown value is returned as it is (ValidateKind
// refuses it); it is never mapped to a known kind.
func (s *SkillYAML) ArtifactKind() string {
	if s.Kind == "" {
		return KindSkill
	}
	return s.Kind
}

// KindIssue is one violation of the kind rules.
type KindIssue struct{ Code, Message string }

// ValidateKind checks the kind and, for a hook, the hook contract. It applies in every validation profile: the kind decides what a package
// may ever be executed as, so nothing about it is a warning.
func ValidateKind(sy *SkillYAML) []KindIssue {
	var out []KindIssue
	add := func(code, format string, args ...any) {
		out = append(out, KindIssue{code, fmt.Sprintf(format, args...)})
	}
	switch sy.Kind {
	case "", KindSkill:
		if sy.Hook != nil {
			add("hook_without_kind", "hook contract present but kind is not hook: a hook package states `kind: hook`")
		}
		return out
	case KindHook:
	default:
		add("unknown_kind", "unknown kind %q (want skill or hook)", sy.Kind)
		return out
	}
	h := sy.Hook
	if h == nil {
		add("missing_hook_contract", "kind hook requires the hook contract (hook: events, input_contracts, output_contract, command, timeout_seconds)")
		return out
	}
	list := func(what string, values []string, re *regexp.Regexp, maxLen int) {
		if len(values) == 0 || len(values) > 32 {
			add("invalid_hook_contract", "hook.%s must have 1..32 entries", what)
		}
		seen := map[string]bool{}
		for _, v := range values {
			if len(v) > maxLen || !re.MatchString(v) {
				add("invalid_hook_contract", "hook.%s entry %q is malformed", what, v)
			}
			if seen[v] {
				add("invalid_hook_contract", "hook.%s lists %q twice", what, v)
			}
			seen[v] = true
		}
	}
	list("events", h.Events, hookEventRE, 64)
	list("input_contracts", h.InputContracts, hookContractRE, 96)
	if len(h.OutputContract) > 96 || !hookContractRE.MatchString(h.OutputContract) {
		add("invalid_hook_contract", "hook.output_contract %q must be <Name>/v<N>", h.OutputContract)
	}
	if len(h.Command) == 0 || len(h.Command) > 32 {
		add("invalid_hook_contract", "hook.command must have 1..32 entries")
	}
	for _, a := range h.Command {
		if a == "" || len(a) > 256 || strings.ContainsRune(a, 0) {
			add("invalid_hook_contract", "hook.command entries must be non-empty strings of at most 256 bytes")
			break
		}
	}
	if len(h.Command) > 0 {
		if err := validHookExecutablePath(h.Command[0]); err != nil {
			add("invalid_hook_command", "%v", err)
		}
	}
	if h.TimeoutSeconds < 1 || h.TimeoutSeconds > 3600 {
		add("invalid_hook_contract", "hook.timeout_seconds must be within 1..3600")
	}
	return out
}

func validHookExecutablePath(p string) error {
	switch {
	case strings.ContainsAny(p, "\\\x00") || strings.HasPrefix(p, "/") || filepath.IsAbs(p) || (len(p) > 1 && p[1] == ':'):
		return fmt.Errorf("hook.command[0] %q must be a relative path inside the package", p)
	case path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("hook.command[0] %q must be a clean relative path without `..` or `.` segments", p)
	}
	return nil
}

// hookExecutableIssue checks that command[0] of a valid hook contract is a regular file (not a link) below dir.
func hookExecutableIssue(dir string, sy *SkillYAML) *KindIssue {
	if sy.ArtifactKind() != KindHook || sy.Hook == nil || len(sy.Hook.Command) == 0 || validHookExecutablePath(sy.Hook.Command[0]) != nil {
		return nil
	}
	rel := sy.Hook.Command[0]
	cur := dir
	for _, seg := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			return &KindIssue{"missing_hook_command", fmt.Sprintf("hook.command[0] %q is not a file of the package", rel)}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return &KindIssue{"invalid_hook_command", fmt.Sprintf("hook.command[0] %q leads through a link", rel)}
		}
	}
	if info, err := os.Lstat(cur); err != nil || !info.Mode().IsRegular() {
		return &KindIssue{"invalid_hook_command", fmt.Sprintf("hook.command[0] %q is not a regular file", rel)}
	}
	return nil
}

// ManifestKind reads the artifact kind from the bytes of a manifest (skill.yaml in the skpm or the native skil form) without accepting
// anything ambiguous: unreadable YAML, a repeated member (a parse error of the YAML decoder), more than one document, a top level that is not
// a mapping, a `kind` that is not a plain string or not skill/hook, a `hook` member without `kind: hook`, or unknown members in `hook` are
// errors. It never falls back to skill for a manifest it could not read.
func ManifestKind(data []byte) (string, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return "", fmt.Errorf("unreadable manifest: %w", err)
	}
	var second yaml.Node
	if err := dec.Decode(&second); err == nil {
		return "", errors.New("the manifest holds more than one YAML document")
	}
	var root map[string]yaml.Node
	if err := doc.Decode(&root); err != nil {
		return "", fmt.Errorf("the manifest is not a mapping: %w", err)
	}
	kind := KindSkill
	if node, ok := root["kind"]; ok {
		if node.Kind != yaml.ScalarNode || (node.Tag != "!!str" && node.Tag != "") {
			return "", errors.New("kind must be a plain string")
		}
		if node.Value != KindSkill && node.Value != KindHook {
			return "", fmt.Errorf("unknown kind %q (want skill or hook)", node.Value)
		}
		kind = node.Value
	}
	hook, hasHook := root["hook"]
	switch {
	case kind == KindHook && !hasHook:
		return "", errors.New("kind hook requires the hook contract")
	case kind != KindHook && hasHook:
		return "", errors.New("hook contract present but kind is not hook")
	case hasHook:
		var members map[string]yaml.Node
		if err := hook.Decode(&members); err != nil {
			return "", fmt.Errorf("hook must be a mapping: %w", err)
		}
		for k := range members {
			if !knownHookKeys[k] {
				return "", fmt.Errorf("unknown member %q in hook", k)
			}
		}
	}
	return kind, nil
}

// manifestNames are the contract files the supply chain reads from a package (skpm: skill.yaml; skil additionally the others). A package is a
// hook as soon as ANY of them says so, whichever file a consumer would read.
var manifestNames = []string{"skill.yaml", "skill.yml", "skil.yaml", "skil.yml", ".skil/contract.yaml"}

// IsManifestName reports whether the slash-separated package path is one of the contract files (compared case-insensitively, as skil does).
func IsManifestName(p string) bool {
	for _, n := range manifestNames {
		if strings.EqualFold(p, n) {
			return true
		}
	}
	return false
}

// PackageKind returns the kind of a package from its contract files (path -> content). Every contract file must be readable and all must state
// the same kind; a package without a contract file is a skill.
func PackageKind(manifests map[string][]byte) (string, error) {
	kind, seen := "", ""
	for _, name := range sortedKeys(manifests) {
		k, err := ManifestKind(manifests[name])
		if err != nil {
			return "", fmt.Errorf("artifact kind: %s: %w", name, err)
		}
		if seen != "" && k != kind {
			return "", fmt.Errorf("artifact kind: %s declares %s but %s declares %s", seen, kind, name, k)
		}
		kind, seen = k, name
	}
	if seen == "" {
		return KindSkill, nil
	}
	return kind, nil
}

func sortedKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
