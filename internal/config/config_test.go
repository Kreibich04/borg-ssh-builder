package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJE0YRsPT7nrvBmkz+FaVsf+/oTGs33DwtYvrehRsAJN"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBISRCsEzxHa/PecnPjVyM8xQb6Ks2+7iSpj9FY2sDvn"
	keyC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIk0UEQHHwDlZwQJVXmNiYin037ZsWl3GHA0MsXv71u8"
)

func load(t *testing.T, yaml string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestValidationRejects(t *testing.T) {
	base := `
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}, {name: admin, unrestricted: true}]
`
	for _, tc := range []struct{ name, yaml, want string }{
		{
			"duplicate key material",
			base + `keys:
  - {comment: a, key: "` + keyA + `", role: full, repository: r}
  - {comment: b, key: "` + keyA + `", role: admin}`,
			"same public key as a",
		},
		{
			"restricted role without repository",
			base + `keys: [{comment: a, key: "` + keyA + `", role: full}]`,
			"needs a repository",
		},
		{
			"unrestricted role with repository",
			base + `keys: [{comment: a, key: "` + keyA + `", role: admin, repository: r}]`,
			"has no effect",
		},
		{
			"unknown role",
			base + `keys: [{comment: a, key: "` + keyA + `", role: nope, repository: r}]`,
			`unknown role "nope"`,
		},
		{
			"unknown repository",
			base + `keys: [{comment: a, key: "` + keyA + `", role: full, repository: nope}]`,
			`unknown repository "nope"`,
		},
		{
			"malformed key",
			base + `keys: [{comment: a, key: "ssh-ed25519 not-base64", role: full, repository: r}]`,
			"not a one-line OpenSSH public key",
		},
		{
			"rfc4716 key (the port 22 bypass format)",
			base + `keys: [{comment: a, key: "---- BEGIN SSH2 PUBLIC KEY ----", role: full, repository: r}]`,
			"not a one-line OpenSSH public key",
		},
		{
			"newline in comment injects a second line",
			base + "keys: [{comment: \"a\\nssh-rsa AAAA\", key: \"" + keyA + "\", role: full, repository: r}]",
			"comment contains a newline",
		},
		{
			"quote in path breaks out of command=",
			`repositories: [{name: r, path: '/srv/r",restrict x'}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			`contains '"'`,
		},
		{
			// sshd runs a forced command through the login shell, so a ";" in a
			// path would execute a second command.
			"shell metacharacter in path",
			`repositories: [{name: r, path: "/srv/r; printf INJECTED"}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"which the login shell would interpret",
		},
		{
			"command substitution in path",
			`repositories: [{name: r, path: "/srv/$(id -u)"}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"which the login shell would interpret",
		},
		{
			"space in path silently splits the argument",
			`repositories: [{name: r, path: "/srv/my repo"}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"contains whitespace",
		},
		{
			// An unquoted space ends the options field, so this renders a line
			// that no longer parses as authorized_keys.
			"space in a key option",
			`key_options: ["no-pty no-user-rc"]
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"do not form a valid authorized_keys option list",
		},
		{
			"unbalanced quote in a key option",
			`key_options: ["from=\"192.0.2.10"]
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"do not form a valid authorized_keys option list",
		},
		{
			// The renderer derives the forced command; a second one would either
			// be ignored or replace the borg serve restriction.
			"forced command in key_options",
			`key_options: ["command=\"/bin/sh\""]
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"sets a forced command",
		},
		{
			// A comma inside one YAML entry would slip past a per-entry check, and
			// two command= clauses make sshd reject the line, killing every
			// restricted key at once.
			"forced command smuggled in behind a comma",
			`key_options: ['restrict,command="/bin/sh"']
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"sets a forced command",
		},
		{
			// sshd refuses a key carrying an option it does not know, so a typo
			// would silently disable it.
			"misspelled key option",
			`key_options: ["restrcit"]
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"is not an authorized_keys option sshd knows",
		},
		{
			// The options would be dropped on render, quietly widening the key.
			"key carrying its own options",
			`repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: 'from="192.0.2.10" ` + keyA + `', role: full, repository: r}]`,
			"carries authorized_keys options",
		},
		{
			// borg honours repeated restrictions, so this would let the key reach
			// a repository its `repository` field never selected.
			"role option adds a second restriction",
			`repositories: [{name: r, path: /srv/r}]
roles: [{name: sneaky, options: ["--restrict-to-repository", "/srv/other"]}]
keys: [{comment: a, key: "` + keyA + `", role: sneaky, repository: r}]`,
			"would add a second repository restriction",
		},
		{
			"role option adds an inline restriction",
			`repositories: [{name: r, path: /srv/r}]
roles: [{name: sneaky, options: ["--restrict-to-repository=/srv/other"]}]
keys: [{comment: a, key: "` + keyA + `", role: sneaky, repository: r}]`,
			"would add a second repository restriction",
		},
		{
			// ParseAuthorizedKey reads a whole file and returns the first key, so
			// the second would otherwise vanish without a word.
			"two public keys in one entry",
			"repositories: [{name: r, path: /srv/r}]\nroles: [{name: full}]\nkeys:\n" +
				"  - comment: a\n    key: \"" + keyA + "\\n" + keyB + "\"\n" +
				"    role: full\n    repository: r",
			"holds more than one line",
		},
		{
			"space in a role option",
			`repositories: [{name: r, path: /srv/r}]
roles: [{name: full, options: ["--storage-quota 50G"]}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"use one list entry per argument",
		},
		{
			// Only the server resolves symlinks, so collapsing "link/../r" here
			// could name a different repository than the one it restricts to.
			"parent segment in a repository path",
			`server: {base_path: /home}
repositories: [{name: r, path: "link/../r"}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			`contains a ".." segment`,
		},
		{
			"parent segment in base_path",
			`server: {base_path: /home/../srv}
repositories: [{name: r, path: r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			`contains a ".." segment`,
		},
		{
			"relative path without ./",
			`repositories: [{name: r, path: srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"must be absolute or ./relative",
		},
		{
			"quote in role option",
			`repositories: [{name: r, path: /srv/r}]
roles: [{name: full, options: ['--umask="0077']}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			`contains '"'`,
		},
		{
			"duplicate repository name",
			`repositories: [{name: r, path: /srv/r}, {name: r, path: /srv/r2}]
roles: [{name: full}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"declared twice",
		},
		{
			"misspelled field",
			`repositories: [{name: r, path: /srv/r}]
roles: [{name: full, append_only: true}]
keys: [{comment: a, key: "` + keyA + `", role: full, repository: r}]`,
			"field append_only not found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.yaml)
			if err == nil {
				t.Fatal("want an error, got none")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestBasePath(t *testing.T) {
	for _, tc := range []struct{ name, server, path, want string }{
		{"joined onto base_path", "{base_path: /home}", "r/repository", "/home/r/repository"},
		{"path defaults to the repository name", "{base_path: /home}", "", "/home/r"},
		{"a relative base_path keeps the ./ borg needs", "{base_path: .}", "borg/r", "./borg/r"},
		{"an absolute path ignores base_path", "{base_path: /home}", "/srv/r", "/srv/r"},
		{"a ./ path ignores base_path", "{base_path: /home}", "./borg/r", "./borg/r"},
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
			if got := cfg.Repositories[0].Path; got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// A comment is trailing free text that sshd ignores, so the strict argument
// rules must not reach it: deployed files carry comments full of spaces, colons
// and slashes.
func TestCommentsAllowFreeText(t *testing.T) {
	cfg, err := load(t, `
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys:
  - comment: "SSH Key for Borg Repo: ssh://u1@u1.your-storagebox.de:23/./r/repository"
    key: "`+keyA+`"
    role: full
    repository: r
  - comment: "Tibor Büro (office #2)"
    key: "`+keyB+`"
    role: full
    repository: r
`)
	if err != nil {
		t.Fatalf("real-world comments must be accepted: %v", err)
	}
	if cfg.Keys[0].Comment == "" || cfg.Keys[1].Comment == "" {
		t.Error("comments were dropped")
	}
}

// key_options are authorized_keys options, not shell arguments: quotes are part
// of their grammar, so the strict forced-command rules must not apply to them.
func TestKeyOptionsAllowSSHOptionGrammar(t *testing.T) {
	for _, opts := range []string{
		`["restrict"]`,
		`["restrict", "from=\"192.0.2.10,10.0.0.0/8\""]`,
		`["permitopen=\"localhost:8080\""]`,
		`["expiry-time=\"20300101\""]`,
		`["no-pty", "no-agent-forwarding", "no-port-forwarding", "no-X11-forwarding", "no-user-rc"]`,
	} {
		t.Run(opts, func(t *testing.T) {
			cfg, err := load(t, "key_options: "+opts+`
repositories: [{name: r, path: /srv/r}]
roles: [{name: full}]
keys: [{comment: a, key: "`+keyA+`", role: full, repository: r}]
`)
			if err != nil {
				t.Fatalf("valid authorized_keys options must be accepted: %v", err)
			}
			if len(cfg.KeyOptions) == 0 {
				t.Error("options were dropped")
			}
		})
	}
}

func TestNoBasePathStillNeedsAnchoredPath(t *testing.T) {
	_, err := load(t, `
repositories: [{name: r, path: srv/r}]
roles: [{name: full}]
keys: [{key: "`+keyA+`", role: full, repository: r}]
`)
	if err == nil || !strings.Contains(err.Error(), "server.base_path") {
		t.Errorf("want the error to point at base_path, got %v", err)
	}
}
