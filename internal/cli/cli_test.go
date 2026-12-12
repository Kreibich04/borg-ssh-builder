package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kreibich04/borg-ssh-builder/internal/config"
)

const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJE0YRsPT7nrvBmkz+FaVsf+/oTGs33DwtYvrehRsAJN"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBISRCsEzxHa/PecnPjVyM8xQb6Ks2+7iSpj9FY2sDvn"
)

func loadConfig(t *testing.T, yaml string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestRenderedEntries(t *testing.T) {
	cfg := loadConfig(t, `
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "`+keyA+`", role: full, repository: r}]
`)

	want, err := renderedEntries(cfg)
	if err != nil {
		t.Fatalf("a valid config must render parseable entries: %v", err)
	}
	if len(want) != 1 {
		t.Fatalf("got %d entries, want 1", len(want))
	}

	// Validation rejects whitespace in key options, so reach past it the way a
	// future renderer bug would: an unparseable line must stop the comparison
	// rather than silently shrink the desired set.
	cfg.KeyOptions = []string{"no-pty no-user-rc"}
	if _, err := renderedEntries(cfg); err == nil {
		t.Error("want an error for a rendered line that does not parse back, got none")
	} else if !strings.Contains(err.Error(), "not a valid authorized_keys entry") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestApplySourceServer(t *testing.T) {
	source := config.Server{
		Host:           "borg.example.com",
		Port:           2222,
		User:           "backup",
		BasePath:       "/srv",
		AuthorizedKeys: ".ssh/custom_keys",
	}
	// What Import produces: the base path for this run and nothing else.
	cfg := &config.Config{Server: config.Server{BasePath: "/home"}}

	applySourceServer(cfg, source)

	if cfg.Server.Host != source.Host || cfg.Server.Port != source.Port ||
		cfg.Server.User != source.User || cfg.Server.AuthorizedKeys != source.AuthorizedKeys {
		t.Errorf("connection settings were not carried over: %+v", cfg.Server)
	}
	if cfg.Server.BasePath != "/home" {
		t.Errorf("the import base path must win, got %q", cfg.Server.BasePath)
	}
}

func TestApplySourceServerLeavesLocalImportAlone(t *testing.T) {
	cfg := &config.Config{Server: config.Server{BasePath: "/home"}}
	applySourceServer(cfg, config.Server{})
	if cfg.Server.BasePath != "/home" || cfg.Server.Host != "" {
		t.Errorf("a local --from import has no source server: %+v", cfg.Server)
	}
}

func TestGenerateChmodsAnExistingFile(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte(`
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "`+keyA+`", role: full, repository: r}]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "authorized_keys")
	// Pre-existing and too permissive for sshd, which is the case os.WriteFile
	// would leave untouched.
	if err := os.WriteFile(out, []byte("stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	root := newRootCmd()
	root.SetArgs([]string{"generate", "-c", cfg, "-o", out})
	root.SetOut(os.Stderr)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("got mode %o, want 600: sshd ignores a group-writable authorized_keys", info.Mode().Perm())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "stale") {
		t.Error("the old contents survived")
	}
}

// verifyImport is the check that replaced trusting each import parsing rule
// separately: it loads the generated config and renders it back, so any key
// whose meaning changed on the way through shows up as drift.
func TestVerifyImport(t *testing.T) {
	deployed := `command="borg serve --restrict-to-repository /home/r/repository --append-only" ` + keyA + " r\n"

	t.Run("a faithful import reports nothing", func(t *testing.T) {
		generated := []byte(`
server: {base_path: /home}
key_options: []
repositories: [{name: r, path: r/repository}]
roles: [{name: append-only, options: ["--append-only"]}]
keys: [{comment: r, key: "` + keyA + `", role: append-only, repository: r}]
`)
		drift, err := verifyImport(deployed, generated)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(drift) != 0 {
			t.Errorf("want no drift, got %v", drift)
		}
	})

	t.Run("a changed restriction is drift", func(t *testing.T) {
		// Same key, but pointed at a different repository than the source.
		generated := []byte(`
server: {base_path: /home}
key_options: []
repositories: [{name: r, path: other/repository}]
roles: [{name: append-only, options: ["--append-only"]}]
keys: [{comment: r, key: "` + keyA + `", role: append-only, repository: r}]
`)
		drift, err := verifyImport(deployed, generated)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(drift) != 1 || !strings.Contains(drift[0], "different options") {
			t.Fatalf("want one options drift, got %v", drift)
		}
		if !strings.Contains(drift[0], "other/repository") {
			t.Errorf("the drift should name the restriction it would deploy: %q", drift[0])
		}
	})

	t.Run("a config that does not load is an error", func(t *testing.T) {
		if _, err := verifyImport(deployed, []byte("repositories: [{name: r, path: \"/srv/$USER\"}]\n")); err == nil {
			t.Error("want an error for a config import could not have loaded")
		}
	})

	t.Run("keys left out are not drift", func(t *testing.T) {
		// The source holds a key the config deliberately omits.
		twoKeys := deployed + keyB + " admin\n"
		generated := []byte(`
server: {base_path: /home}
key_options: []
repositories: [{name: r, path: r/repository}]
roles: [{name: append-only, options: ["--append-only"]}]
keys: [{comment: r, key: "` + keyA + `", role: append-only, repository: r}]
`)
		drift, err := verifyImport(twoKeys, generated)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(drift) != 0 {
			t.Errorf("a skipped key is reported by Import, not as drift: %v", drift)
		}
	})
}
