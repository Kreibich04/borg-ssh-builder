package authkeys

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
	keyC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIk0UEQHHwDlZwQJVXmNiYin037ZsWl3GHA0MsXv71u8"
)

// load writes a config and loads it the way the CLI does, so the tests exercise
// validation and rendering together.
func load(t *testing.T, yaml string) (*config.Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Load(path)
}

func TestRender(t *testing.T) {
	cfg, err := load(t, `
borg_path: borg-1.4
repositories:
  - name: laptop
    path: ./borg/laptop
  - name: nas
    path: /srv/borg/nas
    borg_path: borg-1.1
roles:
  - name: append-only
    options: ["--append-only", "--storage-quota", "50G"]
  - name: full
  - name: admin
    unrestricted: true
keys:
  - comment: laptop
    key: "`+keyA+`"
    role: append-only
    repository: laptop
  - key: "`+keyB+` nas-inline-comment"
    role: full
    repository: nas
  - comment: admin
    key: "`+keyC+`"
    role: admin
`)
	if err != nil {
		t.Fatal(err)
	}

	want := header +
		`command="borg-1.4 serve --restrict-to-repository ./borg/laptop --append-only --storage-quota 50G",restrict ` + keyA + " laptop\n" +
		`command="borg-1.1 serve --restrict-to-repository /srv/borg/nas",restrict ` + keyB + " nas-inline-comment\n" +
		keyC + " admin\n"

	if got := Render(cfg); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestKeyOptions(t *testing.T) {
	for _, tc := range []struct{ name, yaml, want string }{
		{"default is restrict", "", ",restrict "},
		{"explicit empty means command only", "key_options: []", `" ` + keyA},
		{"pre-7.2 list", `key_options: ["no-pty", "no-user-rc"]`, ",no-pty,no-user-rc "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := load(t, tc.yaml+`
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{key: "`+keyA+`", role: full, repository: r}]
`)
			if err != nil {
				t.Fatal(err)
			}
			if got := Render(cfg); !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

// server.base_path is resolved in the config package; this is the half that
// matters here, that the resolved path lands in the forced command.
func TestRenderUsesResolvedPath(t *testing.T) {
	for _, tc := range []struct{ name, server, path, want string }{
		{"joined onto base_path", "{base_path: /home}", "r/repository", "/home/r/repository"},
		{"relative base_path keeps ./", "{base_path: .}", "borg/r", "./borg/r"},
		{"absolute path ignores base_path", "{base_path: /home}", "/srv/r", "/srv/r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := load(t, "server: "+tc.server+`
repositories: [{name: r, path: "`+tc.path+`"}]
roles: [{name: full}]
keys: [{key: "`+keyA+`", role: full, repository: r}]
`)
			if err != nil {
				t.Fatal(err)
			}
			if line := Render(cfg); !strings.Contains(line, `--restrict-to-repository `+tc.want+`"`) {
				t.Errorf("want %q in the forced command, got: %s", tc.want, line)
			}
		})
	}
}
