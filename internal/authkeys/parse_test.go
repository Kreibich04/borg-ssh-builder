package authkeys

import (
	"strings"
	"testing"
)

// An RFC4716 block is reported, but skipping ahead must not swallow the keys
// after it: without a closing marker there is no block to skip.
func TestParseRFC4716Blocks(t *testing.T) {
	admin := keyB + " admin@laptop"
	restricted := `command="borg serve --restrict-to-repository /srv/a" ` + keyA + " a"

	t.Run("terminated block is one finding", func(t *testing.T) {
		entries, bad := Parse(strings.Join([]string{
			restricted,
			"---- BEGIN SSH2 PUBLIC KEY ----",
			"AAAAB3NzaC1yc2EAAAADAQABAAABAQCtg6Xm",
			"---- END SSH2 PUBLIC KEY ----",
			admin,
		}, "\n"))

		if len(bad) != 1 {
			t.Errorf("want one finding for the block, got %+v", bad)
		}
		if len(entries) != 2 {
			t.Fatalf("want both keys, got %d", len(entries))
		}
		if entries[1].Comment != "admin@laptop" {
			t.Errorf("the key after the block was lost: %+v", entries)
		}
	})

	t.Run("unterminated block does not hide later keys", func(t *testing.T) {
		entries, bad := Parse(strings.Join([]string{
			restricted,
			"---- BEGIN SSH2 PUBLIC KEY ----",
			"AAAAB3NzaC1yc2EAAAADAQABAAABAQCtg6Xm",
			admin,
		}, "\n"))

		if len(entries) != 2 {
			t.Fatalf("want both keys, got %d: an unterminated block must not run to EOF", len(entries))
		}
		if entries[1].Comment != "admin@laptop" {
			t.Errorf("the admin key was lost: %+v", entries)
		}
		if len(bad) < 1 || !strings.Contains(bad[0].Why, "RFC4716") {
			t.Errorf("the block itself must still be reported, got %+v", bad)
		}
	})
}
