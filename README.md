# 🔑 env-secrets

[![MIT/Apache 2.0](https://img.shields.io/badge/license-MIT%2FApache-blue.svg)](https://github.com/nikarh/env-secrets#license)
[![GitHub Workflow Status (with event)](https://img.shields.io/github/actions/workflow/status/nikarh/env-secrets/ci.yml)](https://github.com/nikarh/env-secrets/actions/workflows/ci.yml)
[![Current Release](https://img.shields.io/github/release/nikarh/env-secrets.svg)](https://github.com/nikarh/env-secrets/releases)
[![Release RSS Feed](https://img.shields.io/badge/rss-releases-ffa500?logo=rss)](https://github.com/nikarh/env-secrets/releases.atom)
[![Main Commits RSS Feed](https://img.shields.io/badge/rss-commits-ffa500?logo=rss)](https://github.com/nikarh/env-secrets/commits/main.atom)

Env-secrets is a simple CLI tool that allows setting secrets as environment variables for development without actually storing secrets in plaintext on disk.

## Motivation

Sometimes one has to work on the development of services that are configured via environment variables, and some of those environment variables are secrets, such as passwords and encryption keys. Storing secrets unencrypted on disk in `.env` files (even with full disk encryption) is generally a bad idea. This project aims to partially solve this problem by providing a way to store such env variables in the keyring ([DBUS Secret Service API] provider on Linux, or [Keychain] on Mac OS), and an interface to run your service providing these secrets via env to the subprocess.

## Installation

Every [release](https://github.com/nikarh/env-secrets/releases) has an archive with the binary for each supported
platform, and the `latest` pre-release has the newest build of `main`:

| File | Platform |
| --- | --- |
| `env-secrets-x86_64-linux-gnu.tar.gz` | x86_64 Linux, glibc 2.28 or newer (RHEL/Alma/Rocky 8, Debian 10, Ubuntu 18.10 and newer) |
| `env-secrets-aarch64-linux-gnu.tar.gz` | aarch64 Linux, glibc 2.28 or newer |
| `env-secrets-x86_64-macos.tar.gz` | Intel macOS |
| `env-secrets-aarch64-macos.tar.gz` | Apple silicon macOS |

Each archive is flat: the `env-secrets` executable, the licenses, this README and the changelog. To take the
executable alone:

```sh
curl -L https://github.com/nikarh/env-secrets/releases/latest/download/env-secrets-x86_64-linux-gnu.tar.gz | tar xz env-secrets
```

Next to each archive is its SBOM, `<archive>.spdx.json` (SPDX), which lists the crates the executable is built from;
the executable carries the same list itself, which `cargo audit bin` reads.
`SHA256SUMS.asc` signs the checksums of the files. To check them first:

```sh
name=env-secrets-x86_64-linux-gnu # or env-secrets-aarch64-linux-gnu, env-secrets-x86_64-macos, env-secrets-aarch64-macos
base=https://github.com/nikarh/env-secrets/releases/latest/download
curl -fL -O "$base/$name.tar.gz" -O "$base/SHA256SUMS" -O "$base/SHA256SUMS.asc"
curl -fL https://raw.githubusercontent.com/nikarh/env-secrets/main/docs/signing-key.asc | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS
grep " $name.tar.gz$" SHA256SUMS | shasum -a 256 --check # or sha256sum --check
tar -xzf "$name.tar.gz" env-secrets
```

The signing key is "env-secrets releases", `1AB5D94D247B77FFB037A897437207ED84F21A21`. With Rust installed,
`cargo install --git https://github.com/nikarh/env-secrets` builds it from source instead.

### Verifying

Every release file is built by the Publish workflow, which signs a
[provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) of it (which
workflow built it, from which commit) and one of its SBOM. The GitHub CLI checks them:

```sh
# Built from this repository by its workflow:
gh attestation verify env-secrets-x86_64-linux-gnu.tar.gz --repo nikarh/env-secrets
# The signed SBOM:
gh attestation verify env-secrets-x86_64-linux-gnu.tar.gz --repo nikarh/env-secrets \
  --predicate-type https://spdx.dev/Document/v2.3 --format json --jq '.[].verificationResult.statement.predicate'
```

## Usage

All secrets are grouped by a namespace. A namespace is an arbitrary string that by default is set to the name of the current working directory, and can be explicitly defined for each command.
A namespace is useful not only to group secrets by projects but also to define an environment, for instance, the namespace can be set to `my-service/prod` or `my-service/test`.

Example:

```bash
mkdir -p ~/test/project-a

# Set secrets for the namespace `project-a`
cd ~/test/project-a
env-secrets set MY_ENV_NAME1 # Will prompt to enter the password
env-secrets set MY_ENV_NAME2 -v secret_value # Will use the argument as a value
env-secrets project-a set MY_ENV_NAME3 -v secret_value # Will use the argument as a value
env-secrets project-b set MY_ENV_NAME1 -v secret_value # Will NOT overlap with with `project-a` secrets

# Write the value of a particular secret to stdout
env-secrets get MY_ENV_NAME1
env-secrets project-a get MY_ENV_NAME1

# Run a sub-process with secrets
env-secrets run env
env-secrets project-a run env

# Print secrets as lines in a form of `export NAME="value"` to stdout
env-secrets env
echo $(eval "$(env-secrets env)"; env) # Can be eval'ed by bash

# Export secrets of a namespace. Useful to import the secrets later on a different machine.
# Will print secrets as lines in a form of `env-secrets NAMESPACE set NAME -v "value"`
env-secrets export
```

## Security considerations

Does this service solve all the security concerns for services that require secrets as environment variables? Probably not. The best approach is still for the service to use a security vault directly via API.

If the Secret Service is configured in a way that requires manual interactive confirmation on any request to the secrets, this tool can prevent secret leakage by rogue dependencies (in projects that use a dependency manager that can run arbitrary code).

## Supported platforms

Currently, the only supported platforms are x86_64 or aarch64 Linux, and x86_64 or aarch64 MacOS.

### Linux

On Linux, `env-secrets` talks to the `org.freedesktop.secrets` service on the D-Bus session bus, so a [DBUS Secret Service API] provider has to be running in your session (or be D-Bus activatable).
If there is none, every command fails with:

```
Error: zbus error: org.freedesktop.DBus.Error.ServiceUnknown: The name is not activatable
```

The tool itself is fine in this case: nothing in the session owns `org.freedesktop.secrets`, and D-Bus has no service file to start one on demand.
This typically happens in window manager sessions (sway, i3, Hyprland, ...) that don't start a keyring daemon, after a keyring package has been removed or replaced, or when the provider (e.g. KeePassXC) simply isn't running.

To diagnose:

```bash
# Is any provider currently running?
busctl --user status org.freedesktop.secrets
# Is there a provider that D-Bus can start on demand?
ls /usr/share/dbus-1/services/org.freedesktop.secrets.service
# Is the variable pointing at your session bus? It may be unset under ssh, sudo or some terminal multiplexers.
echo "$DBUS_SESSION_BUS_ADDRESS"
```

To fix it, run one provider:

- **gnome-keyring**: install `gnome-keyring` (it ships the D-Bus activation file), then enable it for your user with `systemctl --user enable --now gnome-keyring-daemon.socket`. In window manager sessions, also make sure the session imports its environment into systemd and D-Bus, e.g. `dbus-update-activation-environment --systemd --all` in your sway config.
- **KeePassXC**: enable *Settings → Secret Service Integration*, and make sure KeePassXC is started on login with the database unlocked. It isn't D-Bus activatable, so it has to be running before `env-secrets` is used.
- **KWallet** (Plasma 6): enable the Secret Service API with `[org.freedesktop.secrets]` / `apiEnabled=true` in `~/.config/kwalletrc`.

Make sure only one provider is enabled, since they all compete for the same D-Bus name.

## License

Except where noted (below and/or in individual files), all code in this repository is dual-licensed at your option under either:

* MIT License ([LICENSE-MIT](LICENSE-MIT) or [http://opensource.org/licenses/MIT](http://opensource.org/licenses/MIT))
* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or [http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0))

[Keychain]: https://support.apple.com/guide/keychain-access/what-is-keychain-access-kyca1083/mac
[DBUS Secret Service API]: https://specifications.freedesktop.org/secret-service/latest/
