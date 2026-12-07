#!/usr/bin/env bash
#
# Tests for pq-github-ssh.sh. No network and no changes outside a temp dir.
#
# Run: bash test/run.sh

set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT="$ROOT/pq-github-ssh.sh"

TMP=$(mktemp -d 2>/dev/null || mktemp -d -t pqgh)
trap 'rm -rf "$TMP"' EXIT INT TERM

PASS=0
FAIL=0

tpass() { PASS=$((PASS + 1)); printf 'ok   %s\n' "$1"; }
tfail() {
    FAIL=$((FAIL + 1))
    printf 'FAIL %s\n' "$1"
    [ $# -gt 1 ] && printf '     %s\n' "$2"
}

assert_eq() { # description expected actual
    if [ "$2" = "$3" ]; then tpass "$1"; else tfail "$1" "expected [$2], got [$3]"; fi
}

assert_contains() { # description needle haystack
    case "$3" in
        *"$2"*) tpass "$1" ;;
        *) tfail "$1" "missing [$2] in output" ;;
    esac
}

assert_not_contains() { # description needle haystack
    case "$3" in
        *"$2"*) tfail "$1" "unexpected [$2] in output" ;;
        *) tpass "$1" ;;
    esac
}

assert_file() { # description path
    if [ -f "$2" ]; then tpass "$1"; else tfail "$1" "missing file $2"; fi
}

assert_no_file() { # description path
    if [ -f "$2" ]; then tfail "$1" "file should not exist: $2"; else tpass "$1"; fi
}

assert_bits() { # description keyfile expected
    bits=$(ssh-keygen -lf "$2" 2>/dev/null | awk '{print $1}')
    assert_eq "$1" "$3" "$bits"
}

# shellcheck source=../pq-github-ssh.sh
. "$SCRIPT"

HAS_PQ=0
if ssh -Q kex 2>/dev/null | grep -qE '^(mlkem|sntrup)'; then
    HAS_PQ=1
fi

# ---------------------------------------------------------------------------
# ssh -vv log parsing
# ---------------------------------------------------------------------------

cat > "$TMP/log" <<'EOF'
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
debug2: host key algorithms: ssh-ed25519,rsa-sha2-512
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: Authentications that can continue: publickey
debug1: Offering public key: /home/u/.ssh/id_ecdsa_github ECDSA SHA256:abc123 explicit
debug1: Server accepts key: /home/u/.ssh/id_ecdsa_github ECDSA SHA256:abc123 explicit
Authenticated to github.com ([140.82.121.3]:22) using "publickey".
EOF

parsed=$(parse_ssh_log < "$TMP/log")
assert_contains "parses negotiated kex" "NEG_KEX=mlkem768x25519-sha256" "$parsed"
assert_contains "parses server kex list" "SERVER_KEX=mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256" "$parsed"
assert_contains "parses accepted key path" "ACCEPTED_KEY=/home/u/.ssh/id_ecdsa_github" "$parsed"
assert_contains "parses accepted key type" "ACCEPTED_TYPE=ECDSA" "$parsed"
assert_contains "parses authenticated flag" "AUTHED=1" "$parsed"

cat > "$TMP/log-denied" <<'EOF'
debug1: kex: algorithm: curve25519-sha256
debug1: Authentications that can continue: publickey
debug1: No more authentication methods to try.
git@github.com: Permission denied (publickey).
EOF
apply_parsed_log_from_text "$(cat "$TMP/log-denied")"
assert_eq "detects rejected authentication" "1" "$DENIED"
assert_eq "keeps non-PQ kex" "curve25519-sha256" "$NEG_KEX"
if kex_is_pq "$NEG_KEX"; then tfail "curve25519 is not PQ"; else tpass "curve25519 rejected as PQ"; fi
if judge_auth ED25519 256; then tfail "Ed25519 must not pass"; else tpass "Ed25519 fails the auth rule"; fi
if judge_auth ECDSA 384; then tpass "ECDSA-384 passes the auth rule"; else tfail "ECDSA-384 must pass"; fi
if judge_auth RSA 3072; then tpass "RSA-3072 passes the auth rule"; else tfail "RSA-3072 must pass"; fi
if judge_auth RSA 2048; then tfail "RSA-2048 must not pass"; else tpass "RSA-2048 fails the auth rule"; fi

# ---------------------------------------------------------------------------
# KEX candidate selection
# ---------------------------------------------------------------------------

local_kex='curve25519-sha256
sntrup761x25519-sha512@openssh.com
mlkem768x25519-sha256
ecdh-sha2-nistp256'
assert_eq "selects PQ algorithms in preference order" \
    "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com" \
    "$(select_kex_from_local "$local_kex")"

if select_kex_from_local "curve25519-sha256
ecdh-sha2-nistp256" >/dev/null; then
    tfail "must fail when the client has no PQ KEX"
else
    tpass "fails when the client has no PQ KEX"
fi

# ---------------------------------------------------------------------------
# ssh_config rendering
# ---------------------------------------------------------------------------

out=$(printf '' | render_ssh_config github.com "mlkem768x25519-sha256" "/home/u/.ssh/id_ecdsa_github")
assert_contains "creates a Host block" "Host github.com" "$out"
assert_contains "writes KexAlgorithms" "KexAlgorithms mlkem768x25519-sha256" "$out"
assert_contains "writes IdentityFile" "IdentityFile /home/u/.ssh/id_ecdsa_github" "$out"
assert_contains "writes IdentitiesOnly" "IdentitiesOnly yes" "$out"
assert_eq "no leading blank line" "Host" "$(printf '%s\n' "$out" | sed -n '2p' | cut -d' ' -f1)"

cat > "$TMP/config-in" <<'EOF'
Host *
  AddKeysToAgent yes
  KexAlgorithms curve25519-sha256

Host github.com
  Hostname ssh.github.com
  Port 443
  IdentityFile ~/.ssh/old_ed25519
  IdentitiesOnly no
  User git

Host gitlab.com
  IdentityFile ~/.ssh/gitlab
EOF

out=$(render_ssh_config github.com "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com" "/home/u/.ssh/new" < "$TMP/config-in")
assert_contains "keeps HostName" "Hostname ssh.github.com" "$out"
assert_contains "keeps Port" "Port 443" "$out"
assert_contains "keeps User" "User git" "$out"
assert_contains "keeps other hosts" "Host gitlab.com" "$out"
assert_contains "keeps other host IdentityFile" "IdentityFile ~/.ssh/gitlab" "$out"
assert_contains "replaces with the new key" "IdentityFile /home/u/.ssh/new" "$out"
assert_not_contains "drops the old key" "old_ed25519" "$out"
assert_eq "sets IdentitiesOnly once" "1" "$(printf '%s\n' "$out" | grep -c 'IdentitiesOnly yes')"
assert_eq "sets KexAlgorithms once for github" "1" \
    "$(printf '%s\n' "$out" | awk '/^Host github.com/{f=1} /^Host /&&!/^Host github.com/{f=0} f' | grep -c KexAlgorithms)"
assert_contains "leaves the global KexAlgorithms alone" "KexAlgorithms curve25519-sha256" "$out"

out2=$(printf '%s\n' "$out" | render_ssh_config github.com "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com" "/home/u/.ssh/new")
assert_eq "rendering is idempotent" "$out" "$out2"

out=$(printf 'Host *\n  Compression yes\n' | render_ssh_config github.com "mlkem768x25519-sha256" "/k")
assert_contains "appends a block when missing" "Host github.com" "$out"
assert_contains "keeps the Host * block" "Compression yes" "$out"

# host-aware lookup
cfg="$TMP/config-lookup"
cat > "$cfg" <<'EOF'
Host *
  KexAlgorithms curve25519-sha256

Host github.com
  KexAlgorithms mlkem768x25519-sha256
  IdentityFile ~/.ssh/gh
EOF
assert_eq "looks up the github block, not Host *" "mlkem768x25519-sha256" \
    "$(config_value_for_host KexAlgorithms github.com "$cfg")"
assert_eq "counts matching host blocks" "1" "$(count_host_blocks github.com "$cfg")"

# ---------------------------------------------------------------------------
# CLI: key generation
# ---------------------------------------------------------------------------

SSHDIR="$TMP/ssh"

bash "$SCRIPT" key --offline --ssh-dir "$SSHDIR" --no-agent -y >/dev/null 2>&1
rc=$?
assert_eq "key command exits 0" "0" "$rc"
assert_file "creates the private key" "$SSHDIR/id_ecdsa_github"
assert_file "creates the public key" "$SSHDIR/id_ecdsa_github.pub"
assert_bits "generates ECDSA P-384" "$SSHDIR/id_ecdsa_github.pub" "384"

fp1=$(ssh-keygen -lf "$SSHDIR/id_ecdsa_github.pub")
bash "$SCRIPT" key --offline --ssh-dir "$SSHDIR" --no-agent -y >/dev/null 2>&1
fp2=$(ssh-keygen -lf "$SSHDIR/id_ecdsa_github.pub")
assert_eq "keeps an existing key untouched" "$fp1" "$fp2"

bash "$SCRIPT" key --offline --ssh-dir "$SSHDIR" --no-agent -y --force >/dev/null 2>&1
assert_eq "backs the old key up on --force" "1" \
    "$(find "$SSHDIR" -maxdepth 1 -name 'id_ecdsa_github.pq-backup*' | wc -l | tr -d ' ')"

bash "$SCRIPT" key --offline --type rsa --ssh-dir "$TMP/rsa" --no-agent -y >/dev/null 2>&1
assert_bits "generates RSA-3072" "$TMP/rsa/id_rsa_github.pub" "3072"

# ---------------------------------------------------------------------------
# CLI: fix (offline end to end)
# ---------------------------------------------------------------------------

FIXDIR="$TMP/fix"
if [ "$HAS_PQ" -eq 0 ]; then
    echo "skip  offline fix checks (local ssh has no PQ KEX)"
else
bash "$SCRIPT" fix --offline --ssh-dir "$FIXDIR/.ssh" --gitconfig "$FIXDIR/gitconfig" \
    --signing enable --no-agent -y >/dev/null 2>&1
rc=$?
assert_eq "fix exits 0 offline" "0" "$rc"
assert_file "fix writes the ssh config" "$FIXDIR/.ssh/config"
assert_file "fix writes the key" "$FIXDIR/.ssh/id_ecdsa_github"
assert_bits "fix generates P-384" "$FIXDIR/.ssh/id_ecdsa_github.pub" "384"

conf=$(cat "$FIXDIR/.ssh/config")
expected_key=$(portable_path "$FIXDIR/.ssh/id_ecdsa_github")
assert_contains "fix pins a PQ KEX" "KexAlgorithms" "$conf"
assert_contains "fix writes IdentityFile" "IdentityFile $expected_key" "$conf"
assert_contains "fix sets IdentitiesOnly" "IdentitiesOnly yes" "$conf"

assert_eq "fix sets gpg.format" "ssh" "$(git config --file "$FIXDIR/gitconfig" --get gpg.format)"
assert_eq "fix sets commit.gpgsign" "true" "$(git config --file "$FIXDIR/gitconfig" --get commit.gpgsign)"
assert_eq "fix sets user.signingkey" "$expected_key.pub" \
    "$(git config --file "$FIXDIR/gitconfig" --get user.signingkey)"

# second run must be a no-op and must not accumulate backups
before=$(cat "$FIXDIR/.ssh/config")
bash "$SCRIPT" fix --offline --ssh-dir "$FIXDIR/.ssh" --gitconfig "$FIXDIR/gitconfig" \
    --signing enable --no-agent -y >/dev/null 2>&1
assert_eq "second fix leaves the config identical" "$before" "$(cat "$FIXDIR/.ssh/config")"
assert_eq "second fix adds no backup" "0" \
    "$(find "$FIXDIR/.ssh" -maxdepth 1 -name 'config.pq-backup*' | wc -l | tr -d ' ')"
fi

# signing "auto" must not switch a user who does not sign
AUTO="$TMP/auto"
bash "$SCRIPT" fix --offline --ssh-dir "$AUTO/.ssh" --gitconfig "$AUTO/gitconfig" \
    --signing auto --no-agent -y >/dev/null 2>&1
assert_eq "auto signing leaves commit.gpgsign unset" "" \
    "$(git config --file "$AUTO/gitconfig" --get commit.gpgsign || true)"

# signing "skip" must not touch git config
SKIP="$TMP/skip"
bash "$SCRIPT" fix --offline --ssh-dir "$SKIP/.ssh" --gitconfig "$SKIP/gitconfig" \
    --signing skip --no-agent -y >/dev/null 2>&1
assert_no_file "skip signing does not write git config" "$SKIP/gitconfig"

# ---------------------------------------------------------------------------
# CLI: dry run writes nothing
# ---------------------------------------------------------------------------

DRY="$TMP/dry"
bash "$SCRIPT" fix --dry-run --offline --ssh-dir "$DRY/.ssh" --gitconfig "$DRY/gitconfig" \
    --no-agent -y >/dev/null 2>&1
assert_no_file "dry run writes no key" "$DRY/.ssh/id_ecdsa_github"
assert_no_file "dry run writes no config" "$DRY/.ssh/config"
assert_no_file "dry run writes no git config" "$DRY/gitconfig"

# ---------------------------------------------------------------------------
# CLI: audit / print-config / validate
# ---------------------------------------------------------------------------

GOOD="$TMP/good"
if [ "$HAS_PQ" -eq 0 ]; then
    echo "skip  audit and print-config checks (local ssh has no PQ KEX)"
else
bash "$SCRIPT" fix --offline --ssh-dir "$GOOD/.ssh" --gitconfig "$GOOD/gitconfig" \
    --signing enable --no-agent -y >/dev/null 2>&1
bash "$SCRIPT" audit --offline --ssh-dir "$GOOD/.ssh" --gitconfig "$GOOD/gitconfig" >/dev/null 2>&1
assert_eq "audit passes a hardened offline config" "0" "$?"

BAD="$TMP/bad"
SUPPORTED_PQ=$(ssh -Q kex 2>/dev/null | grep -E '^(mlkem|sntrup)' | head -n 1)
mkdir -p "$BAD/.ssh"
cat > "$BAD/.ssh/config" <<EOF
Host *
  KexAlgorithms curve25519-sha256

Host github.com
  KexAlgorithms $SUPPORTED_PQ
  IdentityFile ~/.ssh/id_ecdsa_github
EOF
bash "$SCRIPT" audit --offline --ssh-dir "$BAD/.ssh" --gitconfig "$BAD/gitconfig" >/dev/null 2>&1
assert_eq "audit fails when Host * overrides KEX" "1" "$?"

out=$(bash "$SCRIPT" print-config --offline --ssh-dir "$GOOD/.ssh" 2>&1)
assert_contains "print-config shows the host" "Host github.com" "$out"
assert_contains "print-config shows KexAlgorithms" "KexAlgorithms" "$out"
fi

bash "$SCRIPT" validate --offline --ssh-dir "$GOOD/.ssh" >/dev/null 2>&1
assert_eq "validate refuses to run offline" "2" "$?"

bash "$SCRIPT" --version >/dev/null 2>&1
assert_eq "--version exits 0" "0" "$?"

bash "$SCRIPT" bogus >/dev/null 2>&1
assert_eq "unknown command exits 2" "2" "$?"

# ---------------------------------------------------------------------------

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
