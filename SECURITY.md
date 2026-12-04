# Security

env-secrets keeps secrets in the system keyring (the Secret Service on Linux, the Keychain on macOS) and hands them
only to the commands it is asked to run or print them for. Ways around that are security issues: reading another
namespace's secrets than the one asked for, leaving a secret on disk, in the process list or in another process's
environment, or passing a secret to a command in a way that lets something else read it.

Please report them privately, through
[GitHub's vulnerability reporting](https://github.com/nikarh/env-secrets/security/advisories/new), not in a public
issue.
