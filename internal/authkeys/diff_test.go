package authkeys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kreibich04/borg-ssh-builder/internal/config"
	"gopkg.in/yaml.v3"
)

func parse(t *testing.T, s string) []Entry {
	t.Helper()
	entries, bad := Parse(s)
	if len(bad) > 0 {
		t.Fatalf("unexpected bad lines: %+v", bad)
	}
	return entries
}

func TestParse(t *testing.T) {
	data, err := os.ReadFile("testdata/legacy_authorized_keys")
	if err != nil {
		t.Fatal(err)
	}
	entries, bad := Parse(string(data))

	if len(entries) != 6 { // 5 distinct keys plus the repeated one
		t.Errorf("got %d entries, want 6", len(entries))
	}
	if len(bad) != 2 {
		t.Fatalf("got %d bad lines, want 2 (one RFC4716 block, one malformed key): %+v", len(bad), bad)
	}
	if !strings.Contains(bad[0].Why, "RFC4716") {
		t.Errorf("first bad line should be the RFC4716 block, got %q", bad[0].Why)
	}
	if bad[0].Line != 7 || bad[1].Line != 11 {
		t.Errorf("bad lines at %d and %d, want 7 and 11", bad[0].Line, bad[1].Line)
	}

	// Options keep their quotes, so the forced command survives intact.
	first := entries[0]
	if want := `command="borg serve --restrict-to-repository /home/web100/repository --append-only"`; first.Options[0] != want {
		t.Errorf("got option %q, want %q", first.Options[0], want)
	}
	if got := first.command(); !strings.HasSuffix(got, "--append-only") || strings.Contains(got, `"`) {
		t.Errorf("command() = %q", got)
	}
}

func TestDiff(t *testing.T) {
	line := func(opts, comment string) string {
		s := keyA
		if opts != "" {
			s = opts + " " + s
		}
		if comment != "" {
			s += " " + comment
		}
		return s
	}
	cmd := `command="borg serve --restrict-to-repository /srv/r",restrict`
	other := `command="borg serve --restrict-to-repository /srv/r --append-only",restrict`

	t.Run("identical", func(t *testing.T) {
		want, got := parse(t, line(cmd, "a")), parse(t, line(cmd, "a"))
		r := Diff(want, got, nil)
		if r.Differs() || r.OrderOnly {
			t.Errorf("want no difference, got %+v", r)
		}
	})

	t.Run("order only", func(t *testing.T) {
		a, b := line(cmd, "a"), cmd+" "+keyB+" b"
		r := Diff(parse(t, a+"\n"+b), parse(t, b+"\n"+a), nil)
		if r.Differs() {
			t.Fatalf("reordering is not a change: %s", r.Format())
		}
		if !r.OrderOnly {
			t.Error("want OrderOnly")
		}
		if !strings.Contains(r.Format(), "only the line order differs") {
			t.Errorf("report should say so: %s", r.Format())
		}
	})

	t.Run("missing and extra", func(t *testing.T) {
		r := Diff(parse(t, line(cmd, "a")), parse(t, cmd+" "+keyB+" b"), nil)
		if len(r.Missing) != 1 || len(r.Extra) != 1 {
			t.Fatalf("want one missing and one extra, got %+v", r)
		}
		if len(r.Options) != 0 || len(r.Comments) != 0 {
			t.Error("a different key is not an option or comment change")
		}
	})

	t.Run("options differ", func(t *testing.T) {
		r := Diff(parse(t, line(cmd, "a")), parse(t, line(other, "a")), nil)
		if len(r.Options) != 1 || len(r.Comments) != 0 {
			t.Fatalf("want one option change, got %+v", r)
		}
		if !strings.Contains(r.Format(), "--append-only") {
			t.Errorf("report should show both commands: %s", r.Format())
		}
	})

	t.Run("comment drift is its own bucket", func(t *testing.T) {
		r := Diff(parse(t, line(cmd, "web622")), parse(t, line(cmd, "dev622")), nil)
		if len(r.Comments) != 1 || len(r.Options) != 0 {
			t.Fatalf("want one comment change, got %+v", r)
		}
		if !r.Differs() {
			t.Error("comment drift is still drift")
		}
	})

	t.Run("duplicate key on the server", func(t *testing.T) {
		r := Diff(parse(t, line(cmd, "a")), parse(t, line(cmd, "a")+"\n"+line(cmd, "a")), nil)
		if len(r.Duplicate) != 1 {
			t.Fatalf("want one duplicate, got %+v", r)
		}
		if len(r.Extra) != 0 {
			t.Error("the duplicate must not also count as extra")
		}
	})

	t.Run("a repeated key reports the options a push would drop", func(t *testing.T) {
		// The second line may be the one sshd actually accepts, so the report has
		// to show what it carries rather than calling it ignored.
		alt := `command="borg serve --restrict-to-repository /srv/r",restrict,from="192.0.2.10"`
		r := Diff(parse(t, line(cmd, "a")), parse(t, line(cmd, "a")+"\n"+line(alt, "alt")), nil)
		if len(r.Duplicate) != 1 {
			t.Fatalf("want one repeat, got %+v", r.Duplicate)
		}
		out := r.Format()
		if !strings.Contains(out, `from="192.0.2.10"`) {
			t.Errorf("the repeat's options must be visible:\n%s", out)
		}
		if strings.Contains(out, "ignores all but the first") {
			t.Errorf("must not assert sshd ignores it:\n%s", out)
		}
	})

	t.Run("an unwanted key repeated on the server counts once", func(t *testing.T) {
		// Two lines, one key to remove. Counting it twice would also break the
		// caller's "no keys survive this push" check, which compares the number
		// of extras against the number of distinct keys on the server.
		srv := line(cmd, "old") + "\n" + line(cmd, "old")
		r := Diff(nil, parse(t, srv), nil)
		if len(r.Extra) != 1 {
			t.Errorf("got %d extras, want 1", len(r.Extra))
		}
		if len(r.Duplicate) != 1 {
			t.Errorf("got %d duplicates, want 1", len(r.Duplicate))
		}
	})

	t.Run("unreadable server lines count as a difference", func(t *testing.T) {
		r := Diff(parse(t, line(cmd, "a")), parse(t, line(cmd, "a")), []BadLine{{3, "junk", "nope"}})
		if !r.Differs() || r.OrderOnly {
			t.Errorf("want a difference, got %+v", r)
		}
	})
}

// What we render must parse back to exactly what we rendered, or the diff
// would report phantom changes forever.
func TestRenderRoundTrip(t *testing.T) {
	cfg, err := load(t, `
repositories: [{name: r, path: /srv/r}]
roles: [{name: append-only, options: ["--append-only"]}, {name: admin, unrestricted: true}]
keys:
  - {comment: a, key: "`+keyA+`", role: append-only, repository: r}
  - {comment: "SSH Key for Borg Repo: ssh://u1@h:23/./r", key: "`+keyB+`", role: admin}
`)
	if err != nil {
		t.Fatal(err)
	}
	out := Render(cfg)
	want, bad := Parse(out)
	if len(bad) > 0 {
		t.Fatalf("our own output does not parse: %+v", bad)
	}
	if r := Diff(want, want, nil); r.Differs() {
		t.Errorf("round trip differs: %s", r.Format())
	}
	for i, e := range want {
		if e.String() != strings.Split(strings.TrimSpace(out), "\n")[i+1] {
			t.Errorf("entry %d does not re-render identically:\n got %s", i, e.String())
		}
	}
}

// import → validate → generate must reproduce what was deployed.
func TestImportReproducesInput(t *testing.T) {
	data, err := os.ReadFile("testdata/legacy_authorized_keys")
	if err != nil {
		t.Fatal(err)
	}
	cfg, warnings := Import(string(data), "/home")
	if len(warnings) != 3 {
		t.Errorf("want 3 warnings (RFC4716 block, malformed line, duplicate key), got %v", warnings)
	}
	if cfg.Server.BasePath != "/home" || cfg.Repositories[0].Path != "web100/repository" {
		t.Errorf("base_path was not lifted: %+v %+v", cfg.Server, cfg.Repositories[0])
	}
	if len(cfg.KeyOptions) != 0 {
		t.Errorf("the fixture has no key options, got %v", cfg.KeyOptions)
	}
	if cfg.BorgPath != "borg" {
		t.Errorf("the common binary should be lifted, got %q", cfg.BorgPath)
	}

	// Round-trip through YAML and Load, exactly as the CLI does.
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
		t.Fatalf("imported config does not validate: %v\n%s", err, yml)
	}

	deployed, _ := Parse(string(data))
	rendered, bad := Parse(Render(loaded))
	if len(bad) > 0 {
		t.Fatalf("rendered output does not parse: %+v", bad)
	}
	// The duplicate line is intentionally gone; everything else must match.
	if r := Diff(rendered, deployed, nil); len(r.Missing) > 0 || len(r.Options) > 0 || len(r.Comments) > 0 {
		t.Errorf("import did not reproduce the deployed file:\n%s", r.Format())
	}
}
