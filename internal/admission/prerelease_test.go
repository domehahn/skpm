package admission

import "testing"

func TestPrereleasesInstallOnlyInAuthorizedNonProductionEnvironments(t *testing.T) {
	yes, no := true, false
	t.Setenv(EnvPrereleaseEnvironments, "staging, qa")
	cases := []struct {
		version string
		adm     *Admitted
		ok      bool
	}{
		{"1.2.3", &Admitted{Environment: "production"}, true},
		{"1.2.3+build.1", &Admitted{Environment: "production"}, false}, // skillspec docs/prerelease.md 1.2: build metadata refused
		{"v1.2.3", &Admitted{Environment: "production"}, false},
		{"1.2.3", nil, true},
		{"1.2.3+b", nil, false},
		{"1.3.0-rc.1", &Admitted{Environment: "staging"}, true},
		{"1.3.0-rc.1", &Admitted{Environment: "qa", Bypassed: true}, true},
		{"1.3.0-rc.1", &Admitted{Environment: "development"}, false},
		{"1.3.0-rc.1", &Admitted{Environment: "production"}, false},
		{"1.3.0-rc.1", &Admitted{Environment: "staging", GateProduction: &yes}, false},
		{"1.3.0-rc.1", &Admitted{Environment: "staging", GateProduction: &no}, true},
		{"1.3.0-rc.1", nil, false},
	}
	for _, c := range cases {
		if err := CheckPrerelease(c.version, c.adm); (err == nil) != c.ok {
			t.Fatalf("%s %+v: %v", c.version, c.adm, err)
		}
	}
	t.Setenv(EnvPrereleaseEnvironments, "staging,prod")
	if err := CheckPrerelease("1.3.0-rc.1", &Admitted{Environment: "staging"}); err == nil {
		t.Fatal("a list naming production must be refused, not ignored")
	}
	t.Setenv(EnvPrereleaseEnvironments, "")
	if err := CheckPrerelease("1.3.0-rc.1", &Admitted{Environment: "staging"}); err == nil {
		t.Fatal("no authorization: refused")
	}
}
