# pq-github-ssh

Audit and fix GitHub SSH for post-quantum key exchange and P-384 authentication.

Two scripts — one POSIX/bash, one PowerShell — that implement the checklist from
[Post-Quantum GitHub SSH](https://bauer.codes/post/2026/12/post-quantum-github-ssh/)
without the copy/paste traps:

- **Key exchange:** pin a hybrid post-quantum KEX that *your* OpenSSH and GitHub
  both actually support.
- **Authentication:** generate an ECDSA P-384 (or RSA-3072) key, point the GitHub
  host block at it, and optionally switch git commit signing to it.
- **Verification:** connect once and print the same `PASS/FAIL` verdict as the
  guide, with the negotiated KEX and accepted key type.

Nothing is written until the generated config parses, and every changed file is
backed up first.

```
pq-github-ssh.sh          bash CLI (macOS, Linux, WSL, Git Bash)
pq-github-ssh.ps1         PowerShell CLI (Windows)
test/run.sh               offline test suite for the bash CLI
test/run.ps1              offline test suite for the PowerShell CLI
```

## Quick start

### macOS, Linux, WSL, Git Bash

```bash
git clone https://github.com/trmaphi/pq-github-ssh.git
cd pq-github-ssh

./pq-github-ssh.sh audit                  # read-only report
./pq-github-ssh.sh fix --ask-passphrase   # key + KEX + ssh config + signing
./pq-github-ssh.sh validate               # PASS/FAIL against GitHub
```

Add `--register` to `fix` to upload the public key with the GitHub CLI
(authentication key, and a signing key when SSH signing is on).

### Windows

Windows' built-in OpenSSH (`C:\Windows\System32\OpenSSH`, 9.5 on current
Windows 11) predates ML-KEM and sntrup, so it cannot do post-quantum KEX. Use
Git for Windows' OpenSSH 10.x, which is already installed with Git:

```powershell
.\pq-github-ssh.ps1 audit
.\pq-github-ssh.ps1 fix -Register `
    -SshPath       'C:\Program Files\Git\usr\bin\ssh.exe' `
    -SshKeygenPath 'C:\Program Files\Git\usr\bin\ssh-keygen.exe'
.\pq-github-ssh.ps1 validate -SshPath 'C:\Program Files\Git\usr\bin\ssh.exe'
```

Alternatively run `pq-github-ssh.sh` inside WSL or Git Bash.

## Commands

| Command | What it does |
| --- | --- |
| `audit` | Read-only. Reports OpenSSH version, local/negotiated KEX, accepted auth key and bits, effective config, git signing. Exit `1` if action is needed, `2` if it could not check. |
| `fix` | Key, KEX pin, ssh config, git signing, ssh-agent, optional registration. Idempotent. |
| `kex` | Only pin the KEX algorithm, verifying it against the server first. |
| `key` | Only generate the key (ECDSA P-384 by default). |
| `sign` | Only point git commit signing at the key. |
| `validate` | One connection; prints e.g. `PASS kex=mlkem768x25519-sha256 auth=ECDSA-384`. |
| `print-config` | Prints the `ssh_config` block that would be written, changes nothing. |

Common options (see `--help` / `Get-Help` for the full list):

| Option | Meaning |
| --- | --- |
| `--key PATH` | Key path. Default `~/.ssh/id_ecdsa_github` (or `id_rsa_github`). |
| `--type ecdsa\|rsa` | Key type. Default `ecdsa`. |
| `--bits N` | Default 384 for ECDSA, 3072 for RSA. |
| `--host HOST` | SSH host to harden. Default `github.com`. |
| `--signing auto\|enable\|skip` | `auto` only updates an already-enabled SSH signing setup. |
| `--register` | Add the public key with `gh`. |
| `--offline` | Skip all network probes; choose from `ssh -Q kex` only. |
| `--dry-run` | Print the diff / planned actions, write nothing. |
| `--force` | Replace an existing key (old one is backed up, never deleted). |
| `--ssh-dir DIR`, `--gitconfig PATH` | Use different files (useful in containers and tests). |

## What `fix` changes

| Path | Change | Backup |
| --- | --- | --- |
| `~/.ssh/id_ecdsa_github[.pub]` | New P-384 key, mode `0600`. | Existing key is moved to `*.pq-backup.<stamp>.<pid>`. |
| `~/.ssh/config` | First `Host github.com` block gets `KexAlgorithms`, `IdentityFile`, `IdentitiesOnly yes`; unrelated directives and other hosts are preserved. | `config.pq-backup.<stamp>.<pid>` |
| `~/.gitconfig` | `user.signingkey`, plus `gpg.format=ssh` and `commit.gpgsign=true` when signing is enabled. | Not backed up (git config is low risk); use `--signing skip` to leave it alone. |
| ssh-agent | `ssh-add <key>` only. The script never runs `ssh-add -D`. | — |

The script never deletes private keys and never accepts an unknown host key.
If GitHub's host key is not trusted yet it stops and asks you to run
`ssh -T git@github.com` once and verify the fingerprint.

A second `fix` run is a no-op: identical config is not rewritten and no extra
backup is created.

## Why not just paste the snippet from the post?

The post's `KexAlgorithms` line is:

```ini
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
```

Three things can go wrong with that on a real machine:

1. **Unknown algorithm names break SSH entirely.** OpenSSH validates every name
   in `KexAlgorithms`; an older client that does not know one of them fails with
   `Bad SSH2 KexAlgorithms ...` and *no* connection works. `sntrup761x25519-sha512`
   without the `@openssh.com` suffix is not in older clients. This script only
   writes names reported by `ssh -Q kex`, and probes each one against GitHub first.
2. **`Host *` wins.** ssh uses the *first* value it finds, so a global
   `Host *` block with `KexAlgorithms` silently overrides the GitHub block. The
   script checks the effective value with `ssh -G` and fails loudly instead of
   claiming success.
3. **Windows' stock OpenSSH cannot do it.** Windows 11 ships OpenSSH 9.5, which
   has neither ML-KEM (OpenSSH 9.9+) nor sntrup (9.0+). The PowerShell script
   detects this and refuses to write a config that would break; point it at Git
   for Windows' `ssh.exe` or use WSL.

ML-KEM was added in [OpenSSH 9.9](https://undeadly.org/cgi?action=article;sid=20240921181110)
and became the default in OpenSSH 10.0; GitHub enabled
[`mlkem768x25519-sha256` for SSH](https://github.blog/changelog/2026-09-22-security-improvements-for-ssh/)
in October 2026.

## What this cannot do

GitHub does not yet offer post-quantum *authentication*, so the best available
is ECDSA P-384 or RSA-3072 (per the post). This script cannot:

- remove your old Ed25519 key from your GitHub account — do that at
  <https://github.com/settings/keys> after the new key works;
- remove old keys from `~/.ssh` — the config now points `github.com` at the new
  key with `IdentitiesOnly yes`, which is enough for GitHub, but old files stay;
- clear stale keys from your ssh-agent (run `ssh-add -D` yourself if you want to).

## Security notes

- `fix` defaults to an **empty key passphrase** and says so. Use
  `--ask-passphrase` / `-AskPassphrase` if you want one.
- Network access happens only for `audit`, `validate`, `fix`'s KEX probe, and
  `--register`; `--offline` disables all of it.
- No telemetry, no third-party services. `--register` uses the GitHub CLI and
  GitHub's API.
- `--register` needs the `admin:public_key` scope. If `gh` reports a scope error:
  `gh auth refresh -h github.com -s admin:public_key`.
- Backups of `.ssh/config` contain paths only; key backups are the private keys
  themselves and keep their permissions.

## Testing

Both suites are offline (no GitHub account or network needed):

```bash
bash test/run.sh
pwsh -NoProfile -File test/run.ps1
```

They cover log parsing, KEX selection, config rendering (preservation,
idempotency, block isolation), key generation sizes, `--force` backups, dry-run,
signing modes, and audit verdicts. CI runs them on Ubuntu, macOS and Windows,
plus ShellCheck and a PowerShell parser check.

## Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `no matching key exchange method` | GitHub dropped the pinned algorithm, or a stale config pins it. Re-run `kex`. |
| `Bad SSH2 KexAlgorithms` | The config contains an algorithm your client does not know. Run `audit`; it will flag the unparsable config. Restore the `.pq-backup.*` file if needed. |
| `Host key verification failed` | The script never auto-accepts. Run `ssh -T git@github.com` once, check the fingerprint, then retry. |
| `Permission denied (publickey)` | The new key is not registered on GitHub yet (or not offered). Use `fix --register`, or add the `.pub` at <https://github.com/settings/keys>. |
| `another ssh_config block wins` | An earlier `Host *` (or an `Include`) sets `KexAlgorithms`. Remove it there or move it below the GitHub block (first match wins). |
| `gh could not add the key` | Missing scope: `gh auth refresh -h github.com -s admin:public_key`. |
| Windows: no PQ algorithms | Use `-SshPath 'C:\Program Files\Git\usr\bin\ssh.exe'` or upgrade OpenSSH. |
| macOS: Homebrew OpenSSH not used | `brew install openssh`, then put `/opt/homebrew/bin` before `/usr/bin` in `PATH`, or set `PQ_SSH=/opt/homebrew/bin/ssh`. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success / check passed. |
| `1` | Check failed (weak KEX, weak auth key, config override). |
| `2` | Usage or environment error, unsupported client, unknown host key, network failure. |

## References

- [Post-Quantum GitHub SSH](https://bauer.codes/post/2026/12/post-quantum-github-ssh/)
- [GitHub changelog: security improvements for SSH](https://github.blog/changelog/2026-09-22-security-improvements-for-ssh/)
- [OpenSSH post-quantum cryptography](https://github.com/openbsd/www/blob/master/openssh/pq.html)
- [NSA: immediate actions toward PQC](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [Filippo Valsorda's analysis](https://words.filippo.io/nsa-advisory/)

## License

MIT — see [LICENSE](LICENSE).
