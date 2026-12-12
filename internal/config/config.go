package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"
	"unicode"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Server       Server       `yaml:"server,omitempty"`
	BorgPath     string       `yaml:"borg_path,omitempty"`
	KeyOptions   []string     `yaml:"key_options"`
	Repositories []Repository `yaml:"repositories"`
	Roles        []Role       `yaml:"roles"`
	Keys         []Key        `yaml:"keys"`
}

// Server is the push target. Host/user/port are explicit: there is no pure-Go
// ssh_config parser, so ~/.ssh/config aliases are not resolved.
type Server struct {
	Host           string `yaml:"host,omitempty"`
	Port           int    `yaml:"port,omitempty"`
	User           string `yaml:"user,omitempty"`
	BasePath       string `yaml:"base_path,omitempty"`
	AuthorizedKeys string `yaml:"authorized_keys,omitempty"`
}

type Repository struct {
	Name     string `yaml:"name"`
	Path     string `yaml:"path,omitempty"`
	BorgPath string `yaml:"borg_path,omitempty"`
}

type Role struct {
	Name         string   `yaml:"name"`
	Options      []string `yaml:"options,omitempty"`
	Unrestricted bool     `yaml:"unrestricted,omitempty"`
}

type Key struct {
	Comment    string `yaml:"comment,omitempty"`
	Key        string `yaml:"key"`
	Role       string `yaml:"role"`
	Repository string `yaml:"repository,omitempty"`

	// Pub is the reparsed key, rendered instead of the raw string so nothing in
	// the config can reach the output unparsed. Set by Load.
	Pub ssh.PublicKey `yaml:"-"`
	// PubComment is the comment carried by the key itself, used when the entry
	// has no comment of its own.
	PubComment string `yaml:"-"`
}

// shellUnsafe are the characters that must never reach a forced command: the
// quote and backslash would break out of the authorized_keys option itself,
// the rest are metacharacters the login shell acts on.
const shellUnsafe = "\"\\'`$;&|<>()[]{}*?!#~"

// CheckCommandArg reports whether s can be one argument of the forced command.
//
// This is the single definition of what may reach `command="..."`, shared with
// the importer so a deployed file can never be turned into a config that Load
// would reject. sshd runs a forced command through the user's login shell, so
// shell metacharacters are live code there, and whitespace silently splits one
// value into two arguments.
func CheckCommandArg(s string) error {
	if i := strings.IndexAny(s, shellUnsafe); i >= 0 {
		return fmt.Errorf("%q contains %q, which the login shell would interpret; "+
			"a forced command cannot quote it", s, s[i])
	}
	if strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return fmt.Errorf("%q contains whitespace, which would split it into separate "+
			"arguments; use one list entry per argument", s)
	}
	return nil
}

// CheckRepoPath reports whether a repository path is usable as the argument of
// --restrict-to-repository.
//
// A ".." segment is refused rather than resolved: this runs on the client, and
// only the server knows whether a path component is a symlink, so collapsing
// "link/../r" here could name a different repository than the server would.
func CheckRepoPath(p string) error {
	if err := CheckCommandArg(p); err != nil {
		return err
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("%q contains a %q segment, which this tool will not resolve: "+
				"only the server knows whether a component is a symlink, so write the path out in full", p, "..")
		}
	}
	return nil
}

// keyOptionsDefault is applied when the config omits key_options entirely;
// an explicit empty list means "command= only" (OpenSSH < 7.2, undocumented on
// Hetzner Storage Box).
var keyOptionsDefault = []string{"restrict"}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Decode(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Decode parses and validates a config that is already in memory. The importer
// uses it to load its own output, which is what proves the generated config is
// one Load would accept.
func Decode(data []byte) (*Config, error) {
	cfg := &Config{KeyOptions: nil}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, err
	}
	if cfg.KeyOptions == nil {
		cfg.KeyOptions = keyOptionsDefault
	}
	if cfg.BorgPath == "" {
		cfg.BorgPath = "borg"
	}
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 22
	}
	if cfg.Server.AuthorizedKeys == "" {
		cfg.Server.AuthorizedKeys = ".ssh/authorized_keys"
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	checkArg := func(what, s string) {
		if err := CheckCommandArg(s); err != nil {
			fail("%s: %w", what, err)
		}
	}
	checkArg("borg_path", c.BorgPath)
	if err := CheckRepoPath(c.Server.BasePath); err != nil {
		fail("server.base_path: %w", err)
	}
	// key_options are authorized_keys options rather than shell arguments, so
	// they follow a different grammar and get checked against it instead.
	for _, err := range checkKeyOptions(c.KeyOptions) {
		errs = append(errs, err)
	}

	repos := map[string]*Repository{}
	for i := range c.Repositories {
		r := &c.Repositories[i]
		switch {
		case r.Name == "":
			fail("repositories[%d]: name is empty", i)
		case repos[r.Name] != nil:
			fail("repository %q: declared twice", r.Name)
		}
		if r.Path == "" {
			r.Path = r.Name
		}
		// Checked before joining, because path.Join would collapse a ".."
		// segment and hide it from CheckRepoPath.
		if err := CheckRepoPath(r.Path); err != nil {
			fail("repository %q path: %w", r.Name, err)
		}
		r.Path = resolvePath(c.Server.BasePath, r.Path)
		if !strings.HasPrefix(r.Path, "/") && !strings.HasPrefix(r.Path, "./") {
			fail("repository %q: path %q must be absolute or ./relative, or set server.base_path", r.Name, r.Path)
		}
		checkArg("repository "+r.Name+" borg_path", r.BorgPath)
		if r.BorgPath == "" {
			r.BorgPath = c.BorgPath
		}
		repos[r.Name] = r
	}

	roles := map[string]*Role{}
	for i := range c.Roles {
		r := &c.Roles[i]
		switch {
		case r.Name == "":
			fail("roles[%d]: name is empty", i)
		case roles[r.Name] != nil:
			fail("role %q: declared twice", r.Name)
		}
		if r.Unrestricted && len(r.Options) > 0 {
			fail("role %q: unrestricted roles run no borg command, so options are ignored", r.Name)
		}
		for _, o := range r.Options {
			checkArg("role "+r.Name+" option", o)
			// borg honours repeated restrictions, so a role flag naming one would
			// add a second repository to whatever the key's repository selected.
			if isRestrictionFlag(o) {
				fail("role %q: option %q would add a second repository restriction; "+
					"the restriction comes from the key's repository", r.Name, o)
			}
		}
		roles[r.Name] = r
	}

	seen := map[string]int{} // key blob -> index of the entry that claimed it
	for i := range c.Keys {
		k := &c.Keys[i]
		name := k.Comment
		if name == "" {
			name = fmt.Sprintf("keys[%d]", i)
		}

		// A comment is free text that sshd ignores, so spaces and punctuation are
		// fine; only a newline matters, because it would inject a whole extra
		// authorized_keys entry.
		if strings.ContainsAny(k.Comment, "\n\r") {
			fail("key %s: comment contains a newline, which would inject another entry", name)
		}

		// ParseAuthorizedKey accepts a whole file and returns only the first key,
		// so without this a second key line here would be silently discarded.
		trimmed := strings.TrimSpace(k.Key)
		if strings.ContainsAny(trimmed, "\n\r") {
			fail("key %s: holds more than one line; give each public key its own entry", name)
			continue
		}

		pub, comment, embedded, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		switch {
		case err != nil:
			fail("key %s: not a one-line OpenSSH public key: %v", name, err)
		case len(embedded) > 0:
			// ParseAuthorizedKey happily accepts a full entry and hands the options
			// back separately. Rendering would drop them, so a restriction like
			// from="192.0.2.10" would vanish and the key would widen silently.
			fail("key %s: the key carries authorized_keys options (%s); put them in "+
				"key_options or the role instead", name, strings.Join(embedded, ","))
		default:
			k.Pub, k.PubComment = pub, comment
			blob := string(pub.Marshal())
			// Every entry here renders with the same key_options, so a repeated key
			// can only produce a line sshd will never reach: it evaluates lines in
			// order and the first one whose options also pass wins.
			if j, dup := seen[blob]; dup {
				fail("key %s: same public key as %s, and both would render identical options",
					name, keyName(c.Keys[j], j))
			} else {
				seen[blob] = i
			}
		}

		role := roles[k.Role]
		switch {
		case k.Role == "":
			fail("key %s: no role", name)
		case role == nil:
			fail("key %s: unknown role %q", name, k.Role)
		case role.Unrestricted && k.Repository != "":
			fail("key %s: role %q is unrestricted, so repository %q has no effect", name, k.Role, k.Repository)
		case !role.Unrestricted && k.Repository == "":
			fail("key %s: role %q is restricted and needs a repository, else borg serve exposes every repo", name, k.Role)
		}
		if k.Repository != "" && repos[k.Repository] == nil {
			fail("key %s: unknown repository %q", name, k.Repository)
		}
	}

	return errors.Join(errs...)
}

// IsRestrictionFlag reports whether a `borg serve` argument sets a repository
// restriction. The prefix match covers both the inline form
// (--restrict-to-repository=/srv/r) and the abbreviations borg's argument
// parser accepts (--restrict-to-rep), which the renderer alone may emit.
func IsRestrictionFlag(arg string) bool { return isRestrictionFlag(arg) }

func isRestrictionFlag(arg string) bool {
	flag, _, _ := strings.Cut(arg, "=")
	return strings.HasPrefix(flag, "--restrict-to")
}

// probeKey is a syntactically valid public key used only to build a throwaway
// authorized_keys line for validating options.
const probeKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJE0YRsPT7nrvBmkz+FaVsf+/oTGs33DwtYvrehRsAJN"

// checkKeyOptions validates key_options against the real authorized_keys
// grammar by rendering a probe line and parsing it back: OpenSSH's parser is
// the authority on quoting, so options like from="192.0.2.10,10.0.0.0/8" are
// accepted while an unbalanced quote or a stray space is not.
func checkKeyOptions(options []string) []error {
	var errs []error
	for _, o := range options {
		switch {
		case o == "":
			errs = append(errs, errors.New("key_options: empty option"))
		case strings.ContainsAny(o, "\n\r"):
			errs = append(errs, fmt.Errorf("key_options: %q contains a newline", o))
		}
	}
	if len(errs) > 0 || len(options) == 0 {
		return errs
	}

	joined := strings.Join(options, ",")
	_, _, parsed, _, err := ssh.ParseAuthorizedKey([]byte(joined + " " + probeKey))
	if err != nil {
		return []error{fmt.Errorf("key_options %q do not form a valid authorized_keys option list: %w", joined, err)}
	}
	if strings.Join(parsed, ",") != joined {
		return []error{fmt.Errorf("key_options %q parse back as %q; check the quoting",
			joined, strings.Join(parsed, ","))}
	}

	// Inspect the parsed options, not the YAML entries: one entry may hold a
	// comma-separated list, which would otherwise smuggle a second command=
	// past a per-entry check.
	for _, o := range parsed {
		name, _, _ := strings.Cut(o, "=")
		name = strings.ToLower(name)
		switch {
		case name == "command":
			// The renderer owns the forced command. A second one makes sshd reject
			// the whole line, which would kill every restricted key at once.
			errs = append(errs, fmt.Errorf("key_options: %q sets a forced command, which is "+
				"derived from the repository and role", o))
		case !knownKeyOption[name]:
			// sshd refuses a key whose options it does not recognise, so a typo
			// here would silently disable every key that carries it.
			errs = append(errs, fmt.Errorf("key_options: %q is not an authorized_keys option "+
				"sshd knows; check the spelling", name))
		}
	}
	return errs
}

// knownKeyOption lists the authorized_keys option names sshd accepts. It needs
// an entry when OpenSSH adds an option; until then an unknown name is far more
// likely to be a typo, and sshd rejects the whole key for either.
var knownKeyOption = map[string]bool{
	"agent-forwarding":    true,
	"cert-authority":      true,
	"command":             true,
	"environment":         true,
	"expiry-time":         true,
	"from":                true,
	"no-agent-forwarding": true,
	"no-port-forwarding":  true,
	"no-pty":              true,
	"no-touch-required":   true,
	"no-user-rc":          true,
	"no-x11-forwarding":   true,
	"permitlisten":        true,
	"permitopen":          true,
	"port-forwarding":     true,
	"principals":          true,
	"pty":                 true,
	"restrict":            true,
	"touch-required":      true,
	"tunnel":              true,
	"user-rc":             true,
	"verify-required":     true,
	"x11-forwarding":      true,
}

// resolvePath joins a repository path onto server.base_path, keeping the
// leading "./" that path.Clean drops (Hetzner Storage Box paths are relative to
// the login home and borg needs the "./" form).
func resolvePath(base, p string) string {
	if base == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "./") {
		return p
	}
	joined := path.Join(base, p)
	if !strings.HasPrefix(base, "/") {
		joined = "./" + strings.TrimPrefix(joined, "./")
	}
	return joined
}

func keyName(k Key, i int) string {
	if k.Comment != "" {
		return k.Comment
	}
	return fmt.Sprintf("keys[%d]", i)
}

// Repo returns the named repository, or nil.
func (c *Config) Repo(name string) *Repository {
	for i := range c.Repositories {
		if c.Repositories[i].Name == name {
			return &c.Repositories[i]
		}
	}
	return nil
}

// Role returns the named role, or nil.
func (c *Config) Role(name string) *Role {
	for i := range c.Roles {
		if c.Roles[i].Name == name {
			return &c.Roles[i]
		}
	}
	return nil
}
