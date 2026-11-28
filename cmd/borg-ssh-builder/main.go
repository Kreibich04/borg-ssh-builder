// Command borg-ssh-builder builds and deploys an SSH authorized_keys file that
// restricts each key to one Borg repository.
package main

import (
	"os"

	"github.com/Kreibich04/borg-ssh-builder/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(1) // cobra has already printed the error
	}
}
