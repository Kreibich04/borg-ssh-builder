package authkeys

import (
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

type Change struct {
	Want Entry // from the config
	Got  Entry // from the server
}

type Report struct {
	Missing   []Entry  // in the config, not on the server
	Extra     []Entry  // on the server, not in the config
	Options   []Change // same key, different forced command or options
	Comments  []Change // same key and options, cosmetic only
	Bad       []BadLine
	Duplicate []Entry // same key more than once on the server
	OrderOnly bool
}

// Differs reports whether the server needs updating at all. Line order alone
// does not count: sshd does not care, and neither do the parsers.
func (r Report) Differs() bool {
	return len(r.Missing) > 0 || len(r.Extra) > 0 || len(r.Options) > 0 ||
		len(r.Comments) > 0 || len(r.Bad) > 0 || len(r.Duplicate) > 0
}

func Diff(want, got []Entry, bad []BadLine) Report {
	r := Report{Bad: bad}

	remote := map[string]Entry{}
	for _, e := range got {
		if _, dup := remote[e.id()]; dup {
			// sshd evaluates the lines in order and takes the first whose options
			// also pass, so a later line with different options is not necessarily
			// dead. Either way a push replaces the file and drops it, which is why
			// the report prints the options that go with it.
			r.Duplicate = append(r.Duplicate, e)
			continue
		}
		remote[e.id()] = e
	}

	seen := map[string]bool{}
	for _, w := range want {
		seen[w.id()] = true
		g, ok := remote[w.id()]
		switch {
		case !ok:
			r.Missing = append(r.Missing, w)
		case strings.Join(g.Options, ",") != strings.Join(w.Options, ","):
			r.Options = append(r.Options, Change{Want: w, Got: g})
		case g.Comment != w.Comment:
			r.Comments = append(r.Comments, Change{Want: w, Got: g})
		}
	}
	// Count each unwanted key once: a key repeated on the server is one key to
	// remove, with its later lines already reported as duplicates.
	for _, g := range got {
		if !seen[g.id()] {
			seen[g.id()] = true
			r.Extra = append(r.Extra, g)
		}
	}

	if !r.Differs() && len(want) == len(got) {
		for i := range want {
			if want[i].id() != got[i].id() {
				r.OrderOnly = true
				break
			}
		}
	}
	return r
}

func (r Report) Format() string {
	var b strings.Builder
	section := func(name string, n int) { fmt.Fprintf(&b, "%s (%d)\n", name, n) }

	if len(r.Missing) > 0 {
		section("missing on server", len(r.Missing))
		for _, e := range r.Missing {
			fmt.Fprintf(&b, "  + %s\n      %s\n", e.label(), describe(e))
		}
	}
	if len(r.Extra) > 0 {
		section("extra on server", len(r.Extra))
		for _, e := range r.Extra {
			fmt.Fprintf(&b, "  - %s\n      %s\n", e.label(), describe(e))
		}
	}
	if len(r.Options) > 0 {
		section("options differ", len(r.Options))
		for _, ch := range r.Options {
			fmt.Fprintf(&b, "  ~ %s\n      server: %s\n      config: %s\n",
				ch.Want.label(), optionsOrNone(ch.Got), optionsOrNone(ch.Want))
		}
	}
	if len(r.Comments) > 0 {
		section("comment differs", len(r.Comments))
		for _, ch := range r.Comments {
			fmt.Fprintf(&b, "  ~ %s\n      server: %q\n      config: %q\n",
				ssh.FingerprintSHA256(ch.Want.Pub), ch.Got.Comment, ch.Want.Comment)
		}
	}
	if len(r.Duplicate) > 0 {
		section("repeated keys on server", len(r.Duplicate))
		for _, e := range r.Duplicate {
			fmt.Fprintf(&b, "  ! line %d: %s\n      %s\n", e.Line, e.label(), optionsOrNone(e))
		}
	}
	if len(r.Bad) > 0 {
		section("unreadable lines on server", len(r.Bad))
		for _, l := range r.Bad {
			fmt.Fprintf(&b, "  ! line %d: %s\n      %s\n", l.Line, l.Why, truncate(l.Text, 72))
		}
	}

	switch {
	case r.Differs():
		fmt.Fprintf(&b, "\n%d to add, %d to remove, %d to change\n",
			len(r.Missing), len(r.Extra), len(r.Options)+len(r.Comments))
	case r.OrderOnly:
		b.WriteString("server matches the config; only the line order differs\n")
	default:
		b.WriteString("server matches the config\n")
	}
	return b.String()
}

func describe(e Entry) string {
	if cmd := e.command(); cmd != "" {
		return cmd
	}
	return "(no forced command: full shell access)"
}

func optionsOrNone(e Entry) string {
	if len(e.Options) == 0 {
		return "(no options)"
	}
	return strings.Join(e.Options, ",")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
