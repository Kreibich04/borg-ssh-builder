package authkeys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kreibich04/borg-ssh-builder/internal/config"
	"gopkg.in/yaml.v3"
)

// A forced command this tool cannot render must be reported, never guessed at.
func TestImportRejectsUnrepresentableCommands(t *testing.T) {
	for _, tc := range []struct{ name, cmd, want string }{
		{
			// --restrict-to-path allows every repo under the path; rendering it
			// back as --restrict-to-repository would change the restriction.
			"restrict-to-path",
			`borg serve --restrict-to-path /home --append-only`,
			"--restrict-to-path is not supported",
		},
		{
			// strings.Fields would split this into "/srv/my" plus a bogus flag;
			// the shared gate refuses the quote either way.
			"shell-quoted path",
			`borg serve --restrict-to-repository '/srv/my repo'`,
			"which the login shell would interpret",
		},
		{
			// Previously imported as a literal $USER, producing a config that
			// validate then rejected.
			"shell metacharacter in the path",
			`borg serve --restrict-to-repository /srv/$USER`,
			"which the login shell would interpret",
		},
		{
			// Only the server knows whether a component is a symlink.
			"parent segment in the path",
			`borg serve --restrict-to-repository /home/link/../r`,
			`contains a ".." segment`,
		},
		{
			"two restrictions",
			`borg serve --restrict-to-repository /srv/a --restrict-to-repository /srv/b`,
			"more than one repository restriction",
		},
		{
			// Without normalising the inline form this became a role flag and was
			// rendered as a second restriction, widening what the key could reach.
			"two restrictions, second one inline",
			`borg serve --restrict-to-repository /srv/a --restrict-to-repository=/srv/b`,
			"more than one repository restriction",
		},
		{
			"inline restrict-to-path",
			`borg serve --restrict-to-path=/home`,
			"is not supported",
		},
		{
			"restriction without an argument",
			`borg serve --restrict-to-repository`,
			"has no argument",
		},
		{
			"no restriction at all",
			`borg serve --append-only`,
			"reaches every repo",
		},
		{
			"not borg serve",
			`/bin/sh -c id`,
			"not a `borg serve` forced command",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := `command="` + tc.cmd + `" ` + keyA + " a"
			cfg, warn := Import(line, "")
			if len(warn) != 1 {
				t.Fatalf("want exactly one warning, got %v", warn)
			}
			if !strings.Contains(warn[0], tc.want) {
				t.Errorf("got %q, want it to mention %q", warn[0], tc.want)
			}
			if len(cfg.Keys) != 0 {
				t.Errorf("the key must not be imported: %+v", cfg.Keys)
			}
		})
	}
}

// Same repository path, two borg versions: one entry each, or the second key
// would silently be served by the wrong binary.
func TestImportSplitsRepositoriesByBinary(t *testing.T) {
	file := `command="borg serve --restrict-to-repository /home/r/repository --append-only" ` + keyA + " a\n" +
		`command="borg-1.4 serve --restrict-to-repository /home/r/repository --append-only" ` + keyB + " b\n"

	cfg, warn := Import(file, "/home")
	if len(warn) != 0 {
		t.Fatalf("unexpected warnings: %v", warn)
	}
	if len(cfg.Repositories) != 2 {
		t.Fatalf("want 2 repositories, got %d: %+v", len(cfg.Repositories), cfg.Repositories)
	}
	if cfg.Repositories[0].Path != cfg.Repositories[1].Path {
		t.Errorf("both entries should keep the same path: %+v", cfg.Repositories)
	}

	binaries := map[string]bool{}
	for _, r := range cfg.Repositories {
		borg := r.BorgPath
		if borg == "" {
			borg = cfg.BorgPath
		}
		binaries[borg] = true
	}
	if !binaries["borg"] || !binaries["borg-1.4"] {
		t.Errorf("both binaries must survive, got %v", binaries)
	}
}

// An imported path must survive a reload unchanged: config treats a leading
// "./" as independent of base_path, so a stripped suffix that keeps one would
// move the restriction into the login home.
func TestImportBasePathRoundTrip(t *testing.T) {
	for _, tc := range []struct{ name, deployed, base, wantRendered string }{
		{"plain", "/home/r/repository", "/home", "/home/r/repository"},
		{"dot segment in the path", "/home/./r", "/home", "/home/r"},
		{"trailing slash on base", "/home/r", "/home/", "/home/r"},
		{"outside base_path stays put", "/srv/other/r", "/home", "/srv/other/r"},
		{"no base_path", "/home/r", "", "/home/r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deployed := `command="borg serve --restrict-to-repository ` + tc.deployed +
				` --append-only" ` + keyA + " a"

			cfg, warn := Import(deployed, tc.base)
			if len(warn) != 0 {
				t.Fatalf("unexpected warnings: %v", warn)
			}

			// Through YAML and Load, exactly as the CLI does it.
			yml, err := yaml.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, yml, 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := config.Load(path)
			if err != nil {
				t.Fatalf("imported config must reload: %v\n%s", err, yml)
			}

			want := "--restrict-to-repository " + tc.wantRendered + " "
			if got := Render(loaded); !strings.Contains(got, want) {
				t.Errorf("restriction changed on round trip:\nwant %q\ngot  %s", want, got)
			}
		})
	}
}

// key_options is global, so a key whose options differ from the rest must not
// be imported: the next push would deploy it under someone else's policy.
func TestImportSkipsKeysWithDifferentOptions(t *testing.T) {
	file := `command="borg serve --restrict-to-repository /srv/a",restrict ` + keyA + " a\n" +
		`command="borg serve --restrict-to-repository /srv/b",restrict,from="192.0.2.10" ` + keyB + " b\n"

	cfg, warn := Import(file, "")

	if len(warn) != 1 || !strings.Contains(warn[0], "skipped") {
		t.Fatalf("want one skip warning, got %v", warn)
	}
	if !strings.Contains(warn[0], "from=") {
		t.Errorf("the warning should name the options that differ: %q", warn[0])
	}
	if len(cfg.Keys) != 1 {
		t.Fatalf("want only the first key imported, got %d", len(cfg.Keys))
	}
	// Importing it anyway would have dropped the from= restriction.
	for _, k := range cfg.Keys {
		if strings.Contains(k.Comment, "b") {
			t.Errorf("the key with its own options must not be imported: %+v", k)
		}
	}
}

// sshd walks the lines in order and takes the first whose options also pass, so
// a repeat with different options is an alternative, not dead config.
func TestImportDistinguishesRepeatedKeys(t *testing.T) {
	cmd := `command="borg serve --restrict-to-repository /srv/a",restrict `

	t.Run("identical options are dead config", func(t *testing.T) {
		_, warn := Import(cmd+keyA+" a\n"+cmd+keyA+" again\n", "")
		if len(warn) != 1 || !strings.Contains(warn[0], "same key and options") {
			t.Errorf("want a dropped-duplicate warning, got %v", warn)
		}
	})

	t.Run("differing options need a human", func(t *testing.T) {
		other := `command="borg serve --restrict-to-repository /srv/a",restrict,from="192.0.2.10" `
		_, warn := Import(cmd+keyA+" a\n"+other+keyA+" alt\n", "")
		if len(warn) != 1 {
			t.Fatalf("want one warning, got %v", warn)
		}
		if !strings.Contains(warn[0], "different options") {
			t.Errorf("must not claim sshd ignores it: %q", warn[0])
		}
	})
}

// A key claimed by an entry that was then skipped must not block a later entry
// that this tool can actually represent.
func TestImportSkippedEntryDoesNotClaimTheKey(t *testing.T) {
	file := `command="borg serve --restrict-to-path /home" ` + keyA + " first\n" +
		`command="borg serve --restrict-to-repository /srv/a" ` + keyA + " second\n"

	cfg, warn := Import(file, "")

	if len(cfg.Keys) != 1 {
		t.Fatalf("the representable second entry must be imported, got %d keys: %v", len(cfg.Keys), warn)
	}
	if cfg.Keys[0].Comment != "second" {
		t.Errorf("wrong entry imported: %+v", cfg.Keys[0])
	}
	for _, w := range warn {
		if strings.Contains(w, "same key as line") {
			t.Errorf("line 1 never landed, so line 2 is not a duplicate of it: %q", w)
		}
	}
}
