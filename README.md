# borg-ssh-builder

Generates and deploys an SSH `authorized_keys` file for a server hosting
several [Borg](https://borgbackup.org/) repositories, from one declarative
YAML file. Each key is pinned to a forced `borg serve` command with the right
`--restrict-to-repository` and role flags, so a backup client can reach exactly
one repo and nothing else.

```sh
go build -o borg-ssh-builder ./cmd/borg-ssh-builder

./borg-ssh-builder validate                 # check the config
./borg-ssh-builder generate -o authorized_keys
./borg-ssh-builder validate-remote          # does the server match? (reads only)
./borg-ssh-builder push                     # show the diff, confirm, upload
./borg-ssh-builder import --from authorized_keys -o config.yaml
```

Every command takes `-c/--config` (default `config.yaml`).

## Config

```yaml
server:
  host: borg.example.com
  port: 22                    # default 22
  user: backup
  base_path: /home            # repository paths resolve against this
  authorized_keys: .ssh/authorized_keys   # default, relative to the login home

borg_path: borg               # default; forced commands get a thin PATH
key_options: ["restrict"]     # default; see "Compatibility"

repositories:
  - name: web354
    path: web354/repository   # relative to base_path; defaults to the name
    borg_path: borg-1.4       # optional; must match the repo's borg version

roles:
  - name: append-only
    options: ["--append-only"]  # free-form `borg serve` flags
  - name: full
    options: []
  - name: admin
    unrestricted: true          # no command= wrapper: plain SSH access

keys:
  - comment: kilian@laptop
    key: "ssh-ed25519 AAAAC3Nza…"
    role: append-only
    repository: laptop
```

A repository `path` that starts with `/` or `./` ignores `base_path`, so mixed
layouts work. Roles carry raw `borg serve` flags, so `--append-only`,
`--storage-quota 50G` and `--umask` need no changes to the tool. `borg serve`
has **no read-only mode**: `--append-only` is the only built-in write
restriction, and a plain `borg serve` role can prune and delete.

See [`examples/`](examples/): `borgserver.yaml` (own server, `/home/<acct>`
layout, no key options), `server.yaml` (absolute paths with `restrict`),
`storagebox.yaml` (Hetzner).
