package authkeys

import (
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/Kreibich04/borg-ssh-builder/internal/config"
	"golang.org/x/crypto/ssh"
)

// Import turns a deployed authorized_keys file into a config that reproduces
// it. Anything it cannot represent is returned as a warning rather than
// silently dropped.
func Import(data, basePath string) (*config.Config, []string) {
	entries, bad := Parse(data)
	var warn []string
	for _, l := range bad {
		warn = append(warn, fmt.Sprintf("line %d skipped: %s", l.Line, l.Why))
	}

	cfg := &config.Config{Server: config.Server{BasePath: basePath}}
	roles := map[string]string{} // flags -> role name
	repos := map[string]string{} // resolved path + binary -> repo name
	taken := map[string]bool{}   // names already used, roles and repos share nothing but uniqueness is cheap
	seen := map[string]int{}     // key blob -> line that claimed it
	keyOptions, haveOptions := []string{}, false

	byKey := map[string]Entry{} // key blob -> the entry that claimed it

	for _, e := range entries {
		// Registration happens only once an entry is actually imported, further
		// down: a key claimed by an entry that was then skipped would make a
		// usable later line look like a duplicate of something that never landed.
		if prev, dup := seen[e.id()]; dup {
			// Only a repeat with the same options is certainly dead: sshd walks the
			// lines in order and takes the first whose options also pass, so an
			// alternative with a different from= may be the one that works.
			if sameOptions(byKey[e.id()], e) {
				warn = append(warn, fmt.Sprintf("line %d dropped: same key and options as line %d", e.Line, prev))
			} else {
				warn = append(warn, fmt.Sprintf("line %d skipped: same key as line %d but different options (%s vs %s); "+
					"the config holds one option set per key, so pick one by hand",
					e.Line, prev, optionList(e), optionList(byKey[e.id()])))
			}
			continue
		}

		key := config.Key{Comment: e.Comment, Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(e.Pub)))}

		if len(e.Options) == 0 {
			key.Role = roleFor(cfg, roles, taken, nil, true)
			cfg.Keys = append(cfg.Keys, key)
			seen[e.id()], byKey[e.id()] = e.Line, e
			continue
		}

		borg, repoPath, flags, err := parseForcedCommand(e.command())
		if err != nil {
			warn = append(warn, fmt.Sprintf("line %d skipped: %v", e.Line, err))
			continue
		}

		opts := withoutCommand(e.Options)
		if !haveOptions {
			keyOptions, haveOptions = opts, true
		} else if strings.Join(opts, ",") != strings.Join(keyOptions, ",") {
			// key_options is global, so importing this key anyway would deploy it
			// under the first entry's options next push — dropping a from=
			// restriction, say, and letting the key in from anywhere.
			warn = append(warn, fmt.Sprintf("line %d skipped: key options %q differ from %q, and the config "+
				"holds one set for every key; align them on the server or split the config",
				e.Line, strings.Join(opts, ","), strings.Join(keyOptions, ",")))
			continue
		}

		// Keyed by path *and* binary: the same repository served by two different
		// borg versions needs two entries, or the second key would silently
		// inherit the first binary.
		repoKey := repoPath + "\x00" + borg
		name, known := repos[repoKey]
		if !known {
			name = unique(repoName(repoPath), taken)
			repos[repoKey] = name
			cfg.Repositories = append(cfg.Repositories, config.Repository{
				Name: name,
				Path: relativeTo(basePath, repoPath),
			})
			setBorgPath(cfg, name, borg)
		}
		key.Repository = name
		key.Role = roleFor(cfg, roles, taken, flags, false)
		cfg.Keys = append(cfg.Keys, key)
		seen[e.id()], byKey[e.id()] = e.Line, e
	}

	cfg.KeyOptions = keyOptions
	collapseBorgPath(cfg)
	return cfg, warn
}

// parseForcedCommand pulls the pieces out of a `borg serve
// --restrict-to-repository <path> <flags...>` forced command.
//
// It splits on whitespace, which is how these commands are written in practice
// and all this tool can render, so a command using shell quoting or escaping is
// rejected rather than mis-split into the wrong path. Every piece it keeps is
// then put through config's gate, so an import can never produce a config that
// Load would turn around and reject.
func parseForcedCommand(cmd string) (borg, repoPath string, flags []string, err error) {
	fields := strings.Fields(cmd)
	if len(fields) < 2 || fields[1] != "serve" {
		return "", "", nil, fmt.Errorf("not a `borg serve` forced command: %q", cmd)
	}
	borg = fields[0]
	for i := 2; i < len(fields); i++ {
		// Every restriction switch goes through here, whatever its spelling: the
		// inline --restrict-to-repository=/srv/r form and the abbreviations borg's
		// argument parser accepts would otherwise be taken for role flags and
		// rendered as an extra restriction, widening what the key can reach.
		if !config.IsRestrictionFlag(fields[i]) {
			flags = append(flags, fields[i])
			continue
		}
		flag, inline, hasInline := strings.Cut(fields[i], "=")

		// --restrict-to-path allows every repository under the path, so importing
		// it as --restrict-to-repository would change the restriction.
		if strings.HasPrefix("--restrict-to-path", flag) || strings.HasPrefix(flag, "--restrict-to-path") {
			return "", "", nil, fmt.Errorf("%s is not supported, and importing it as "+
				"--restrict-to-repository would change the restriction: %q", flag, cmd)
		}
		if !strings.HasPrefix("--restrict-to-repository", flag) {
			return "", "", nil, fmt.Errorf("unrecognised restriction %s: %q", flag, cmd)
		}

		value := inline
		if !hasInline {
			if i+1 >= len(fields) {
				return "", "", nil, fmt.Errorf("%s has no argument: %q", flag, cmd)
			}
			value = fields[i+1]
			i++
		}
		if repoPath != "" {
			return "", "", nil, fmt.Errorf("more than one repository restriction, "+
				"which the config cannot express: %q", cmd)
		}
		if value == "" {
			return "", "", nil, fmt.Errorf("%s has an empty argument: %q", flag, cmd)
		}
		repoPath = value
	}
	if repoPath == "" {
		return "", "", nil, fmt.Errorf("no --restrict-to-repository, so this key reaches every repo: %q", cmd)
	}

	// One gate, shared with validation: whatever this returns has to survive
	// being rendered back into a forced command.
	if err := config.CheckCommandArg(borg); err != nil {
		return "", "", nil, fmt.Errorf("borg binary %w", err)
	}
	if err := config.CheckRepoPath(repoPath); err != nil {
		return "", "", nil, fmt.Errorf("repository path %w", err)
	}
	for _, f := range flags {
		if err := config.CheckCommandArg(f); err != nil {
			return "", "", nil, fmt.Errorf("option %w", err)
		}
	}
	return borg, repoPath, flags, nil
}

// sameOptions reports whether two entries carry the same authorization, forced
// command included: only then is the later line certainly unreachable.
func sameOptions(a, b Entry) bool {
	return strings.Join(a.Options, ",") == strings.Join(b.Options, ",")
}

func optionList(e Entry) string {
	if len(e.Options) == 0 {
		return "none"
	}
	return strconv.Quote(strings.Join(e.Options, ","))
}

func withoutCommand(options []string) []string {
	var out []string
	for _, o := range options {
		if !strings.HasPrefix(o, "command=") {
			out = append(out, o)
		}
	}
	return out
}

func roleFor(c *config.Config, roles map[string]string, taken map[string]bool, flags []string, unrestricted bool) string {
	key := strings.Join(flags, "\x00")
	if unrestricted {
		key = "\x00unrestricted"
	}
	if name, ok := roles[key]; ok {
		return name
	}
	base := "full"
	switch {
	case unrestricted:
		base = "admin"
	case len(flags) > 0:
		base = strings.TrimLeft(flags[0], "-")
	}
	name := unique(base, taken)
	roles[key] = name
	c.Roles = append(c.Roles, config.Role{Name: name, Options: flags, Unrestricted: unrestricted})
	return name
}

// repoName guesses a name from the restricted path: the last path segment, or
// its parent when that segment is a generic container name, which is right for
// both /home/web354/repository and ./borg/laptop. Rename by hand when it
// guesses wrong.
var genericSegment = map[string]bool{"repository": true, "repositories": true, "repo": true, "repos": true, "borg": true}

func repoName(p string) string {
	segs := strings.Split(strings.Trim(path.Clean(p), "/"), "/")
	last := len(segs) - 1
	if genericSegment[segs[last]] && last > 0 && segs[last-1] != "." && segs[last-1] != "" {
		return segs[last-1]
	}
	return segs[last]
}

// relativeTo strips base from p so the result can be stored relative to
// server.base_path.
//
// Only "." segments are cleaned away, and only because config reads a leading
// "./" as independent of base_path, so a stripped "/home/./r" must not come
// back as "./r". Paths with ".." never reach here: CheckRepoPath refuses them
// rather than let a lexical rewrite point a key at another repository.
func relativeTo(base, p string) string {
	if base == "" {
		return p
	}
	rel := strings.TrimPrefix(path.Clean(p), path.Clean(base)+"/")
	if rel == path.Clean(p) || strings.HasPrefix(rel, "/") {
		return p // outside base_path: keep it as it was
	}
	return rel
}

func unique(base string, taken map[string]bool) string {
	name := base
	for n := 2; taken[name]; n++ {
		name = fmt.Sprintf("%s-%d", base, n)
	}
	taken[name] = true
	return name
}

// setBorgPath records the binary a repo needs; collapseBorgPath then lifts the
// common one to the top level so only the exceptions stay per-repo.
func setBorgPath(c *config.Config, repo, borg string) {
	for i := range c.Repositories {
		if c.Repositories[i].Name == repo {
			c.Repositories[i].BorgPath = borg
		}
	}
}

func collapseBorgPath(c *config.Config) {
	count := map[string]int{}
	for _, r := range c.Repositories {
		count[r.BorgPath]++
	}
	best, most := "borg", 0
	for borg, n := range count {
		if n > most || (n == most && borg < best) {
			best, most = borg, n
		}
	}
	c.BorgPath = best
	for i := range c.Repositories {
		if c.Repositories[i].BorgPath == best {
			c.Repositories[i].BorgPath = ""
		}
	}
}
