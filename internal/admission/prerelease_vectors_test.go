package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The shared vectors of the skillspec pre-release contract (skillspec vectors/prerelease-admission.json, contract version 1), vendored
// byte-for-byte; the digest pins the copy against silent edits. Signed-version vectors belong to the gate (skgate) and are skipped here.
const prereleaseVectorsSHA256 = "19135744d4233393456f0dfa556ec0bfcb340476d33357092a9eadef9f0b00ce"

func TestSkillspecPrereleaseVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/skillspec-prerelease-admission.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != prereleaseVectorsSHA256 {
		t.Fatal("vendored vectors changed without updating the pinned digest")
	}
	var doc struct {
		ProductionNames []string `json:"production_names"`
		Vectors         []struct {
			Name           string   `json:"name"`
			Version        *string  `json:"version"`
			Environment    string   `json:"environment"`
			Authorized     []string `json:"authorized"`
			ProductionMode bool     `json:"production_mode"`
			Expect         string   `json:"expect"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, n := range doc.ProductionNames {
		if !IsProduction(n) {
			t.Errorf("%q is production in the contract but not in skpm", n)
		}
	}
	codes := map[string]string{"": "admit", "SKPM-VERSION-INVALID": "version-invalid", "SKPM-VERSION-MISSING": "version-missing",
		"SKPM-PRERELEASE-IN-PRODUCTION": "prerelease-in-production", "SKPM-PRERELEASE-NOT-AUTHORIZED": "prerelease-not-authorized"}
	ran := 0
	for _, v := range doc.Vectors {
		if strings.HasPrefix(v.Expect, "evidence-") {
			continue
		}
		ran++
		t.Run(v.Name, func(t *testing.T) {
			t.Setenv(EnvPrereleaseEnvironments, strings.Join(v.Authorized, ","))
			got := "admit"
			if allowed, err := PrereleaseEnvironments(); err != nil {
				got = "config-production-authorized"
			} else {
				version := ""
				if v.Version != nil {
					version = *v.Version
				}
				got = codes[VersionDecision(version, v.Environment, v.ProductionMode, allowed)]
			}
			if got != v.Expect {
				t.Fatalf("got %s, want %s", got, v.Expect)
			}
		})
	}
	if ran < 20 {
		t.Fatalf("only %d vectors ran", ran)
	}
}
