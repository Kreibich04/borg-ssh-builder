// Package cli wires the commands together.
package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kreibich04/borg-ssh-builder/internal/authkeys"
	"github.com/Kreibich04/borg-ssh-builder/internal/config"
	"github.com/Kreibich04/borg-ssh-builder/internal/remote"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Version is the CLI version reported by --version. It is overridden at
// build time via -ldflags "-X main.version=...".
var Version = "dev"

// Execute runs the command named on the command line.
func Execute() error {
	return newRootCmd().Execute()
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "borg-ssh-builder",
		Short:         "Build and deploy a Borg-restricted SSH authorized_keys file from a config file",
		Version:       Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(generateCmd(), validateCmd(), validateRemoteCmd(), pushCmd(), importCmd())
	return root
}

// configFlag wires -c onto a command and returns the loader for its RunE.
func configFlag(cmd *cobra.Command) func() (*config.Config, error) {
	path := cmd.Flags().StringP("config", "c", "config.yaml", "config file")
	return func() (*config.Config, error) { return config.Load(*path) }
}

func generateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Render the authorized_keys file",
		Args:  cobra.NoArgs,
	}
	load := configFlag(cmd)
	out := cmd.Flags().StringP("output", "o", "", "write to this file (0600) instead of stdout")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cfg, err := load()
		if err != nil {
			return err
		}
		if *out == "" {
			fmt.Fprint(cmd.OutOrStdout(), authkeys.Render(cfg))
			return nil
		}
		if err := os.WriteFile(*out, []byte(authkeys.Render(cfg)), 0o600); err != nil {
			return err
		}
		// WriteFile only applies its mode when it creates the file, and sshd
		// ignores a group- or world-writable authorized_keys, so an overwritten
		// file has to be chmodded explicitly.
		return os.Chmod(*out, 0o600)
	}
	return cmd
}

func validateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Check the local config",
		Args:  cobra.NoArgs,
	}
	load := configFlag(cmd)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cfg, err := load()
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "ok: %d keys, %d repositories, %d roles\n",
			len(cfg.Keys), len(cfg.Repositories), len(cfg.Roles))
		return nil
	}
	return cmd
}

func validateRemoteCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate-remote",
		Short: "Check that the server matches the config (reads only)",
		Args:  cobra.NoArgs,
	}
	load := configFlag(cmd)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cfg, err := load()
		if err != nil {
			return err
		}
		report, _, err := compare(cfg)
		if err != nil {
			return err
		}
		fmt.Fprint(cmd.OutOrStdout(), report.Format())
		if report.Differs() {
			return errors.New("server does not match the config")
		}
		return nil
	}
	return cmd
}

func pushCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "push",
		Short: "Upload the rendered authorized_keys after showing what changes",
		Args:  cobra.NoArgs,
	}
	load := configFlag(cmd)
	force := cmd.Flags().BoolP("force", "f", false, "do not ask for confirmation")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		cfg, err := load()
		if err != nil {
			return err
		}
		if len(cfg.Keys) == 0 && !*force {
			return errors.New("the config has no keys: pushing would remove every key from the server (--force to do it anyway)")
		}
		// Fail before touching the network: there is nobody to answer the prompt.
		if !*force {
			if err := requireTTY(); err != nil {
				return err
			}
		}

		server, err := remote.Connect(cfg.Server)
		if err != nil {
			return err
		}
		defer server.Close()

		out := cmd.OutOrStdout()
		report, got, err := compareWith(cfg, server)
		if err != nil {
			return err
		}
		fmt.Fprint(out, report.Format())
		if !report.Differs() {
			return nil
		}
		if onServer := len(got) - len(report.Duplicate); onServer > 0 && len(report.Extra) == onServer {
			fmt.Fprintf(out, "\nwarning: none of the %d keys currently on the server survive this push\n", onServer)
		}
		if !*force {
			ok, err := confirm(out, fmt.Sprintf("push to %s:%s?", cfg.Server.Host, cfg.Server.AuthorizedKeys))
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("cancelled")
			}
		}

		if err := server.Write(authkeys.Render(cfg)); err != nil {
			return err
		}
		// Read it back: confirms the upload landed as intended.
		after, _, err := compareWith(cfg, server)
		if err != nil {
			return err
		}
		if after.Differs() {
			fmt.Fprint(out, after.Format())
			return errors.New("the server still does not match the config after pushing")
		}
		fmt.Fprintf(out, "pushed %d keys\n", len(cfg.Keys))
		return nil
	}
	return cmd
}

func importCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Build a config from an already deployed authorized_keys file",
		Args:  cobra.NoArgs,
	}
	load := configFlag(cmd)
	from := cmd.Flags().String("from", "", "read a local authorized_keys file instead of the configured server")
	basePath := cmd.Flags().String("base-path", "", "shared prefix to lift into server.base_path")
	out := cmd.Flags().StringP("output", "o", "", "write the config here instead of stdout")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		var data string
		// Keep the source server: an imported config that lost its host, user
		// and port would make the next push fail with "server.host is not set".
		var source config.Server
		if *from != "" {
			raw, err := os.ReadFile(*from)
			if err != nil {
				return err
			}
			data = string(raw)
		} else {
			cfg, err := load()
			if err != nil {
				return err
			}
			source = cfg.Server
			server, err := remote.Connect(cfg.Server)
			if err != nil {
				return err
			}
			defer server.Close()
			if data, err = server.Read(); err != nil {
				return err
			}
		}

		cfg, warnings := authkeys.Import(data, *basePath)
		applySourceServer(cfg, source)
		for _, w := range warnings {
			fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
		}
		yml, err := yaml.Marshal(cfg)
		if err != nil {
			return err
		}
		if *out == "" {
			fmt.Fprint(cmd.OutOrStdout(), string(yml))
			return nil
		}
		return os.WriteFile(*out, yml, 0o644)
	}
	return cmd
}

// applySourceServer copies the connection settings of the server an import read
// from onto the imported config, keeping the base path chosen for the import.
// Without this the written config has no host, and the next push fails.
func applySourceServer(cfg *config.Config, source config.Server) {
	if source.Host == "" {
		return
	}
	base := cfg.Server.BasePath
	cfg.Server = source
	cfg.Server.BasePath = base
}

func compare(cfg *config.Config) (authkeys.Report, []authkeys.Entry, error) {
	server, err := remote.Connect(cfg.Server)
	if err != nil {
		return authkeys.Report{}, nil, err
	}
	defer server.Close()
	return compareWith(cfg, server)
}

func compareWith(cfg *config.Config, server *remote.Remote) (authkeys.Report, []authkeys.Entry, error) {
	data, err := server.Read()
	if err != nil {
		return authkeys.Report{}, nil, err
	}
	got, bad := authkeys.Parse(data)
	want, err := renderedEntries(cfg)
	if err != nil {
		return authkeys.Report{}, nil, err
	}
	return authkeys.Diff(want, got, bad), got, nil
}

// renderedEntries parses what we would actually upload, so renderer and parser
// stay honest. A line of our own that does not parse back must stop everything:
// silently dropping it would shrink the desired set, so an empty server could
// be reported as matching and then overwritten with unusable output.
func renderedEntries(cfg *config.Config) ([]authkeys.Entry, error) {
	want, bad := authkeys.Parse(authkeys.Render(cfg))
	if len(bad) > 0 {
		return nil, fmt.Errorf("rendered line %d is not a valid authorized_keys entry (%s); "+
			"this is a bug unless the config smuggled something past validation",
			bad[0].Line, bad[0].Why)
	}
	if len(want) != len(cfg.Keys) {
		return nil, fmt.Errorf("rendered %d entries for %d configured keys", len(want), len(cfg.Keys))
	}
	return want, nil
}

// requireTTY refuses to reach the prompt when nobody can answer it. os.Stat
// is not enough: /dev/null is itself a character device.
func requireTTY() error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("stdin is not a terminal: pass --force to push without confirmation")
	}
	return nil
}

func confirm(out io.Writer, question string) (bool, error) {
	fmt.Fprintf(out, "\n%s [y/N] ", question)
	answer, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false, err
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}
