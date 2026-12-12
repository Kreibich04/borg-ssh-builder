// Package remote reads and replaces the authorized_keys file on a server over
// SFTP, authenticating through the running ssh-agent.
package remote

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Kreibich04/borg-ssh-builder/internal/config"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Remote is a live connection to the server's authorized_keys file.
type Remote struct {
	ssh  *ssh.Client
	sftp *sftp.Client
	path string
}

// Connect dials the server and opens its SFTP subsystem.
func Connect(s config.Server) (*Remote, error) {
	switch {
	case s.Host == "":
		return nil, errors.New("server.host is not set")
	case s.User == "":
		return nil, errors.New("server.user is not set")
	}

	auth, err := agentAuth()
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	cfg := &ssh.ClientConfig{User: s.User, Auth: []ssh.AuthMethod{auth}}

	hosts, err := knownHosts()
	if err != nil {
		return nil, err
	}
	cfg.HostKeyCallback = hosts

	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		// x/crypto negotiates its own preferred host key type, which may not be
		// the one we have on file; retry with the algorithms known_hosts holds.
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) {
			return nil, err
		}
		if len(ke.Want) == 0 {
			return nil, fmt.Errorf("%s is not in known_hosts: connect once with ssh to record its host key", addr)
		}
		cfg.HostKeyAlgorithms = nil
		for _, w := range ke.Want {
			cfg.HostKeyAlgorithms = append(cfg.HostKeyAlgorithms, hostKeyAlgorithms(w.Key.Type())...)
		}
		if client, err = ssh.Dial("tcp", addr, cfg); err != nil {
			return nil, err
		}
	}

	fsys, err := sftp.NewClient(client)
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("sftp: %w", err)
	}
	return &Remote{ssh: client, sftp: fsys, path: s.AuthorizedKeys}, nil
}

func (r *Remote) Close() {
	r.sftp.Close()
	r.ssh.Close()
}

// Read returns the remote authorized_keys. A file that does not exist yet is
// empty, not an error: that is a first push.
func (r *Remote) Read() (string, error) {
	f, err := r.sftp.Open(r.path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	return string(data), err
}

// Exists reports whether path is present on the server.
func (r *Remote) Exists(path string) (bool, error) {
	_, err := r.sftp.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Mkdir creates a directory and any missing parent, reporting whether it was
// absent. An existing path is left alone, mode included: only a directory this
// call creates gets 0700.
func (r *Remote) Mkdir(path string) (bool, error) {
	if exists, err := r.Exists(path); exists || err != nil {
		return false, err
	}
	if err := r.sftp.MkdirAll(path); err != nil {
		return false, err
	}
	return true, r.sftp.Chmod(path, 0o700)
}

// Write replaces the remote authorized_keys without ever truncating the live
// file: it uploads a sibling and renames it over the original. Writing in place
// would leave a half-written key file if the connection died, locking out the
// very keys needed to retry.
func (r *Remote) Write(data string) error {
	tmp := r.path + ".new"
	if err := r.upload(tmp, data); err != nil {
		return err
	}
	if err := r.replace(tmp); err != nil {
		// The live file was never touched, so this staging copy is not recovery
		// material; drop it, or the next push would collide with it.
		_ = r.sftp.Remove(tmp)
		return err
	}
	return nil
}

func (r *Remote) upload(path, data string) (err error) {
	// Exclusive create, so a second push in flight fails here instead of
	// truncating the staging file this one is about to install.
	f, err := r.sftp.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		// Do not clean up: whatever is in the way belongs to someone else.
		return fmt.Errorf("cannot create %s (another push may be in progress; "+
			"remove it if not): %w", path, err)
	}
	// Past the create, the staging file is ours, so no failure may leave it
	// behind to block every later push on the exclusive create above.
	defer func() {
		if err != nil {
			_ = r.sftp.Remove(path)
		}
	}()

	if _, err = f.Write([]byte(data)); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// sshd ignores an authorized_keys that is group- or world-writable.
	err = r.sftp.Chmod(path, 0o600)
	return err
}

// replace moves tmp onto the live path.
//
// PosixRename overwrites atomically but needs an OpenSSH server extension.
// Plain Rename is only safe when nothing is there to overwrite, so it is used
// for a first push alone: unlinking a live authorized_keys to make room would
// mean a failed rename leaves no keys at all, which is the lockout this whole
// dance exists to avoid.
func (r *Remote) replace(tmp string) error {
	err := r.sftp.PosixRename(tmp, r.path)
	if err == nil {
		return nil
	}
	if _, statErr := r.sftp.Stat(r.path); errors.Is(statErr, fs.ErrNotExist) {
		return r.sftp.Rename(tmp, r.path)
	}
	return fmt.Errorf("atomic rename is unavailable and %s already exists, so it was left "+
		"untouched: %w", r.path, err)
}

// hostKeyAlgorithms maps a key type from known_hosts to the signature
// algorithms a server may offer for it. An RSA host key is stored as "ssh-rsa"
// but modern servers sign with rsa-sha2-512/256 and disable the SHA-1
// algorithm, so asking for "ssh-rsa" alone would reject a trusted RSA key.
func hostKeyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

func agentAuth() (ssh.AuthMethod, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set: start an ssh-agent and ssh-add your key")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent: %w", err)
	}
	return ssh.PublicKeysCallback(agent.NewClient(conn).Signers), nil
}

func knownHosts() (ssh.HostKeyCallback, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(home, ".ssh", "known_hosts")
	cb, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cb, nil
}
