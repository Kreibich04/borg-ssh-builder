package authkeys

import (
	"strings"

	"golang.org/x/crypto/ssh"
)

// Entry is one authorized_keys line. Options keep their quotes exactly as
// ParseAuthorizedKey returns them, so comparing them is a faithful diff of the
// forced command.
type Entry struct {
	Options []string
	Pub     ssh.PublicKey
	Comment string

	Line int // 1-based, in the file it was parsed from
}

func (e Entry) id() string { return string(e.Pub.Marshal()) }

func (e Entry) String() string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(e.Pub)))
	if len(e.Options) > 0 {
		line = strings.Join(e.Options, ",") + " " + line
	}
	if e.Comment != "" {
		line += " " + e.Comment
	}
	return line
}

// Fingerprint identifies the key in reports, where printing the whole blob
// would bury everything else.
func (e Entry) Fingerprint() string { return ssh.FingerprintSHA256(e.Pub) }

func (e Entry) label() string {
	label := e.Fingerprint()
	if e.Comment != "" {
		label += "  " + e.Comment
	}
	return label
}

func (e Entry) command() string {
	for _, o := range e.Options {
		if strings.HasPrefix(o, "command=") {
			return strings.Trim(strings.TrimPrefix(o, "command="), `"`)
		}
	}
	return ""
}

// BadLine is a line in an authorized_keys file that is not a usable key.
type BadLine struct {
	Line int
	Text string
	Why  string
}

const rfc4716Begin = "---- BEGIN SSH2 PUBLIC KEY ----"

// Parse splits the file itself and parses one line at a time:
// ssh.ParseAuthorizedKey skips lines it cannot read without saying which, so
// feeding it the whole file would lose track of them.
// rfc4716End returns the index of the line closing the block that starts at
// begin, or -1 when the block is never closed.
func rfc4716End(lines []string, begin int) int {
	for i := begin + 1; i < len(lines); i++ {
		if strings.Contains(lines[i], "END SSH2 PUBLIC KEY") {
			return i
		}
	}
	return -1
}

func Parse(data string) ([]Entry, []BadLine) {
	var entries []Entry
	var bad []BadLine

	lines := strings.Split(data, "\n")
	for i := 0; i < len(lines); i++ {
		text := strings.TrimSpace(lines[i])
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		// An RFC4716 block is the port-22 bypass on a Hetzner Storage Box:
		// report it once instead of as a dozen unreadable lines. Skipping ahead
		// only happens once the closing marker is known to exist, because an
		// unterminated block would otherwise swallow every key after it.
		if strings.HasPrefix(text, rfc4716Begin) {
			bad = append(bad, BadLine{i + 1, text, "RFC4716 key block: port 22 honours this copy without the forced command"})
			if end := rfc4716End(lines, i); end >= 0 {
				i = end
			}
			continue
		}
		pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			bad = append(bad, BadLine{i + 1, text, err.Error()})
			continue
		}
		entries = append(entries, Entry{Options: options, Pub: pub, Comment: comment, Line: i + 1})
	}
	return entries, bad
}
