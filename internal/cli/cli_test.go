package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kreibich04/borg-ssh-builder/internal/config"
)

const keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJE0YRsPT7nrvBmkz+FaVsf+/oTGs33DwtYvrehRsAJN"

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
