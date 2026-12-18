package installer_test

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skpm/v2/internal/admission"
	"github.com/domehahn/skpm/v2/internal/cache"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/treedigest"
	"github.com/domehahn/skpm/v2/tests/testutil/pkgbuild"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// treeAdm admits everything with a decision bound to a tree digest (and evidence naming the same tree).
type treeAdm struct {
	tree, evidenceTree, env string
}

func (a treeAdm) Admit(context.Context, admission.Subject) (*admission.Admitted, error) {
	env := a.env
	if env == "" {
		env = "staging"
	}
	return &admission.Admitted{DecisionID: "dec-tree", Environment: env, TreeDigest: a.tree, EvidenceTreeDigest: a.evidenceTree}, nil
}

var skillFiles = map[string]string{"SKILL.md": "# demo\n", "scripts/run.sh": "#!/bin/sh\necho hi\n", "README.md": "readme"}

func treeOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var fs []treedigest.File
	for p, b := range files {
		fs = append(fs, treedigest.File{Path: p, Data: []byte(b)})
	}
	return treedigest.Frame(fs)
}

// localLock writes pkg as <name>.<form> and returns a one-skill lockfile installing it to skills/<name>.
func localLock(t *testing.T, name, form string, pkg []byte) *lockfile.LockFile {
	t.Helper()
	p := filepath.Join(t.TempDir(), name+"-1.0.0."+form)
	require.NoError(t, os.WriteFile(p, pkg, 0o644))
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: name, Version: "1.0.0", Source: "local", DownloadURL: p, Artifact: filepath.Base(p),
		SHA256: pkgbuild.SHA256(pkg), PackageType: form, InstalledTo: []string{"skills/" + name}})
	return lf
}

func TestInstallVerifiesTreeDigestAndWritesMarkerOutsideTree(t *testing.T) {
	work := t.TempDir()
	pkg := pkgbuild.TGZ(t, pkgbuild.Files(skillFiles)...)
	want := treeOf(t, skillFiles)
	ins := installer.New(cache.New(t.TempDir()))
	res, err := ins.Install(context.Background(), localLock(t, "demo", "tgz", pkg), installer.Options{WorkDir: work, Admission: treeAdm{tree: want, evidenceTree: want}})
	require.NoError(t, err)
	dest := filepath.Join(work, "skills", "demo")
	got, err := treedigest.DigestDirectory(dest, treedigest.DefaultLimits())
	require.NoError(t, err)
	assert.Equal(t, want, got, "installed directory has exactly the admitted tree digest (skrun/skwatch see the same)")
	assert.Equal(t, map[string]string{"demo": want}, res.TreeDigests)

	assert.NoFileExists(t, filepath.Join(dest, installer.LegacyMarkerName), "the marker is never written into the tree")
	id, err := installer.ReadMarker(work, "demo")
	require.NoError(t, err)
	assert.Equal(t, want, id.TreeDigest)
	assert.Equal(t, "dec-tree", id.AdmissionDecisionID)
	assert.Equal(t, []string{dest}, id.InstalledPaths)
}

func TestInstallZipAndPackagingRootStrippedPerSpec(t *testing.T) {
	work := t.TempDir()
	rooted := map[string]string{}
	for p, b := range skillFiles {
		rooted["demo-1.0.0/"+p] = b
	}
	want := treeOf(t, skillFiles)
	for _, tc := range []struct {
		form string
		pkg  []byte
	}{{"tgz", pkgbuild.TGZ(t, pkgbuild.Files(rooted)...)}, {"zip", pkgbuild.Zip(t, rooted)}} {
		ins := installer.New(cache.New(t.TempDir()))
		_, err := ins.Install(context.Background(), localLock(t, "demo", tc.form, tc.pkg), installer.Options{WorkDir: work, Admission: treeAdm{tree: want}})
		require.NoError(t, err, tc.form)
		assert.FileExists(t, filepath.Join(work, "skills", "demo", "SKILL.md"), "packaging root stripped (%s)", tc.form)
	}
	// Lowercase skill.md: the root is NOT stripped (§4.6, exact case), so the tree differs and the admitted digest does not match.
	lower := map[string]string{"demo/skill.md": "x"}
	ins := installer.New(cache.New(t.TempDir()))
	_, err := ins.Install(context.Background(), localLock(t, "low", "tgz", pkgbuild.TGZ(t, pkgbuild.Files(lower)...)), installer.Options{WorkDir: work, Admission: treeAdm{tree: treeOf(t, map[string]string{"skill.md": "x"})}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tree digest mismatch")
}

func TestOneByteDifferentTreeIsRefusedAndPreviousInstallKept(t *testing.T) {
	work := t.TempDir()
	dest := filepath.Join(work, "skills", "demo")
	require.NoError(t, os.MkdirAll(dest, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dest, "SKILL.md"), []byte("previous"), 0o644))

	tampered := map[string]string{}
	for k, v := range skillFiles {
		tampered[k] = v
	}
	tampered["SKILL.md"] = "# demO\n" // one byte differs from what was admitted
	pkg := pkgbuild.TGZ(t, pkgbuild.Files(tampered)...)
	ins := installer.New(cache.New(t.TempDir()))
	_, err := ins.Install(context.Background(), localLock(t, "demo", "tgz", pkg), installer.Options{WorkDir: work, Admission: treeAdm{tree: treeOf(t, skillFiles)}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tree digest mismatch")
	b, err := os.ReadFile(filepath.Join(dest, "SKILL.md"))
	require.NoError(t, err)
	assert.Equal(t, "previous", string(b), "nothing was replaced")
	_, err = installer.ReadMarker(work, "demo")
	assert.True(t, os.IsNotExist(err), "no marker for a refused install")
}

func TestEvidenceAndLockTreeDigestsAreCompared(t *testing.T) {
	want := treeOf(t, skillFiles)
	other := "sha256:" + strings.Repeat("1", 64)
	pkg := pkgbuild.TGZ(t, pkgbuild.Files(skillFiles)...)

	ins := installer.New(cache.New(t.TempDir()))
	_, err := ins.Install(context.Background(), localLock(t, "demo", "tgz", pkg), installer.Options{WorkDir: t.TempDir(), Admission: treeAdm{tree: want, evidenceTree: other}})
	require.ErrorContains(t, err, "signed evidence subject.tree_digest")

	lf := localLock(t, "demo", "tgz", pkg)
	lf.Skills[0].TreeDigest = other
	_, err = ins.Install(context.Background(), lf, installer.Options{WorkDir: t.TempDir(), Admission: devAdm})
	require.ErrorContains(t, err, "lockfile tree_digest")

	lf.Skills[0].TreeDigest = want
	_, err = ins.Install(context.Background(), lf, installer.Options{WorkDir: t.TempDir(), Admission: devAdm})
	require.NoError(t, err, "a dev-bypass install is still verified against the lockfile pin")
}

func TestSymlinkInPackageIsRefused(t *testing.T) {
	for name, e := range map[string]pkgbuild.Entry{
		"symlink":  {Name: "link.md", Type: tar.TypeSymlink, Link: "SKILL.md"},
		"escape":   {Name: "evil", Type: tar.TypeSymlink, Link: "/etc/passwd"},
		"hardlink": {Name: "hard.md", Type: tar.TypeLink, Link: "SKILL.md"},
	} {
		work := t.TempDir()
		pkg := pkgbuild.TGZ(t, pkgbuild.Entry{Name: "SKILL.md", Body: "x"}, e)
		ins := installer.New(cache.New(t.TempDir()))
		_, err := ins.Install(context.Background(), localLock(t, "demo", "tgz", pkg), installer.Options{WorkDir: work, Admission: devAdm})
		require.Error(t, err, name)
		assert.Equal(t, treedigest.CodeNonRegular, treedigest.RefusalCode(err), "%s: %v", name, err)
		assert.NoDirExists(t, filepath.Join(work, "skills", "demo"), name)
	}
}

func TestProductionRequiresAVerifiedTreeDigest(t *testing.T) {
	pkg := pkgbuild.TGZ(t, pkgbuild.Files(skillFiles)...)
	ins := installer.New(cache.New(t.TempDir()))
	_, err := ins.Install(context.Background(), localLock(t, "demo", "tgz", pkg), installer.Options{WorkDir: t.TempDir(), Admission: treeAdm{env: "production"}})
	require.ErrorContains(t, err, "no verified tree digest")
}

func TestRollbackOfAllSkillsWhenOneFails(t *testing.T) {
	work := t.TempDir()
	good := pkgbuild.TGZ(t, pkgbuild.Files(skillFiles)...)
	bad := pkgbuild.TGZ(t, pkgbuild.Entry{Name: "SKILL.md", Body: "x"}, pkgbuild.Entry{Name: "l", Type: tar.TypeSymlink, Link: "SKILL.md"})
	lf := localLock(t, "a-good", "tgz", good)
	lf.Upsert(localLock(t, "b-bad", "tgz", bad).Skills[0])
	ins := installer.New(cache.New(t.TempDir()))
	_, err := ins.Install(context.Background(), lf, installer.Options{WorkDir: work, Concurrency: 1, Admission: devAdm})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rolled back")
	assert.NoDirExists(t, filepath.Join(work, "skills", "a-good"), "the successful skill is rolled back too")
	_, err = os.Stat(filepath.Join(work, ".skpm", "installed", "a-good.json"))
	assert.True(t, os.IsNotExist(err))
}

func TestMigrateLegacyMarkers(t *testing.T) {
	work := t.TempDir()
	dest := filepath.Join(work, "skills", "demo")
	require.NoError(t, os.MkdirAll(dest, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dest, "SKILL.md"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dest, installer.LegacyMarkerName), []byte(`{"package":"demo@1.0.0","compiled_digest":"sha256:old","verified":true}`), 0o644))
	lf := lockfile.New()
	lf.Upsert(lockfile.SkillLock{Name: "demo", Version: "1.0.0", SHA256: strings.Repeat("a", 64), InstalledTo: []string{"skills/demo"}})

	moved, err := installer.MigrateLegacyMarkers(work, lf, true)
	require.NoError(t, err)
	assert.Len(t, moved, 1)
	assert.FileExists(t, filepath.Join(dest, installer.LegacyMarkerName), "dry run changes nothing")

	_, err = installer.MigrateLegacyMarkers(work, lf, false)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(dest, installer.LegacyMarkerName))
	id, err := installer.ReadMarker(work, "demo")
	require.NoError(t, err)
	assert.True(t, id.Migrated)
	assert.False(t, id.Verified, "the old unframed digest is not a verified tree digest")
	assert.Empty(t, id.CompiledDigest)
	d, err := treedigest.DigestDirectory(dest, treedigest.DefaultLimits())
	require.NoError(t, err)
	assert.Equal(t, treeOf(t, map[string]string{"SKILL.md": "x"}), d, "after migration the tree digest is the content's again")
}
