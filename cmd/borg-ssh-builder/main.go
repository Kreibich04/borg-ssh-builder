// Command borg-ssh-builder builds and deploys an SSH authorized_keys file that
// restricts each key to one Borg repository.
package main

import (
	"fmt"
	"os"

	"github.com/Kreibich04/borg-ssh-builder/internal/cli"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	cli.Version = version
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
