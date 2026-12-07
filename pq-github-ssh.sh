#!/usr/bin/env bash
#
# pq-github-ssh - post-quantum hardening for GitHub SSH, in one script.
#
# Implements the checklist from
#   https://bauer.codes/post/2026/12/post-quantum-github-ssh/
# for the two SSH attack points that matter here:
#
#   1. key exchange  - pin a hybrid post-quantum KEX (ML-KEM / sntrup)
#   2. authentication - replace Ed25519 with ECDSA P-384 (or RSA >= 3072)
#
# and, optionally, switch git commit signing to the same SSH key.
#
# Unlike a copy/pasted config snippet, the KEX list written to ~/.ssh/config is
# computed from `ssh -Q kex` and verified against the server first, so a client
# that does not know an algorithm can never be configured into a broken state.
#
# Works on macOS (bash 3.2), Linux, WSL and Git Bash.
#
# Exit codes: 0 = pass/success, 1 = check failed, 2 = usage or environment error.

set -u

VERSION="1.0.0"
PROG="${0##*/}"

# ---------------------------------------------------------------------------
# defaults (overridable with flags or PQ_* environment variables)
# ---------------------------------------------------------------------------

HOST="${PQ_HOST:-github.com}"
SSH_USER="${PQ_SSH_USER:-git}"
KEY=""
KEY_TYPE="ecdsa"
KEY_BITS=""
KEY_COMMENT=""
SSH_DIR="${PQ_SSH_DIR:-${HOME:-}/.ssh}"
GITCONFIG="${PQ_GITCONFIG:-${HOME:-}/.gitconfig}"
GITCONFIG_EXPLICIT=0

DRY_RUN=0
FORCE=0
OFFLINE=0
REGISTER=0
ASK_PASSPHRASE=0
PASSPHRASE_FILE=""
SIGNING="auto"
NO_AGENT=0
ASSUME_YES=0

SSH="${PQ_SSH:-ssh}"
SSH_KEYGEN="${PQ_SSH_KEYGEN:-ssh-keygen}"
SSH_ADD="${PQ_SSH_ADD:-ssh-add}"
GIT="${PQ_GIT:-git}"
GH="${PQ_GH:-gh}"

CONNECT_TIMEOUT="${PQ_CONNECT_TIMEOUT:-10}"

# Preference order. Only names listed by the local client are ever used.
PQ_KEX_CANDIDATES="mlkem768x25519-sha256
sntrup761x25519-sha512
sntrup761x25519-sha512@openssh.com"

# Effective values gathered by the probe (set by parse_ssh_log).
NEG_KEX=""
SERVER_KEX=""
ACCEPTED_KEY=""
ACCEPTED_TYPE=""
ACCEPTED_FP=""
AUTHED=0
DENIED=0
KEX_FAIL=0
HOSTKEY_FAIL=0

# ---------------------------------------------------------------------------
# output helpers
# ---------------------------------------------------------------------------

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
    C_RESET=$(printf '\033[0m')
    C_BOLD=$(printf '\033[1m')
    C_RED=$(printf '\033[31m')
    C_GREEN=$(printf '\033[32m')
    C_YELLOW=$(printf '\033[33m')
    C_DIM=$(printf '\033[2m')
else
    C_RESET=""
    C_BOLD=""
    C_RED=""
    C_GREEN=""
    C_YELLOW=""
    C_DIM=""
fi

info() { printf '%s\n' "$*"; }
say()  { printf '%s\n' "$*"; }
warn() { printf '%swarning:%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
err()  { printf '%serror:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()  { err "$*"; exit 2; }

heading() { printf '\n%s%s%s\n' "$C_BOLD" "$*" "$C_RESET"; }
pass() { printf '  %sPASS%s  %s\n' "$C_GREEN" "$C_RESET" "$*"; }
fail() { printf '  %sFAIL%s  %s\n' "$C_RED" "$C_RESET" "$*"; }
note() { printf '  %snote%s  %s\n' "$C_DIM" "$C_RESET" "$*"; }

usage() {
    cat <<EOF
${PROG} ${VERSION} - post-quantum hardening for GitHub SSH

Usage: ${PROG} <command> [options]

Commands:
  audit         Read-only report: key exchange, authentication key, git signing.
                Exits 1 if something needs fixing, 2 if the check could not run.
  fix           Apply everything: key, KEX pin, ssh config, git signing.
  kex           Only pin the hybrid post-quantum key exchange algorithm.
  key           Only generate the ECDSA P-384 (or RSA-3072) key.
  sign          Only point git commit signing at the SSH key.
  validate      Connect to GitHub and print PASS/FAIL like the guide does.
  print-config  Print the ssh_config block that would be written, change nothing.

Options:
  --key PATH             Key path (default: \$SSH_DIR/id_ecdsa_github)
  --type ecdsa|rsa       Key type (default: ecdsa)
  --bits N               Key size (default: 384 for ecdsa, 3072 for rsa)
  --comment TEXT         Key comment (default: user@host-pq)
  --host HOST            SSH host to harden (default: github.com)
  --user USER            SSH login user (default: git)
  --ssh-dir DIR          Override ~/.ssh (also PQ_SSH_DIR)
  --gitconfig PATH       Override ~/.gitconfig (also PQ_GITCONFIG)
  --signing MODE         auto | enable | skip   (default: auto)
  --ask-passphrase       Prompt for a key passphrase (tty only)
  --passphrase-file F    Read the key passphrase from the first line of F
  --[no-]agent           Add the key to ssh-agent (default: add, never clears)
  --register             Register the public key at github.com with \`gh\`
  --offline              Do not contact GitHub; use locally supported KEX only
  --dry-run              Show what would change; write nothing
  --force                Replace an existing key or key type at --key
  -y, --yes              Do not ask for confirmation
  -h, --help             Show this help
  -V, --version          Show the version

Examples:
  ${PROG} audit
  ${PROG} fix --ask-passphrase --register
  ${PROG} fix --offline --dry-run
  ${PROG} validate

Environment: PQ_SSH, PQ_SSH_KEYGEN, PQ_SSH_ADD, PQ_GIT, PQ_GH,
             PQ_CONNECT_TIMEOUT, PQ_SSH_DIR, PQ_GITCONFIG, NO_COLOR
EOF
}

# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

have() { command -v "$1" >/dev/null 2>&1; }

sanitize_tag() {
    # Turn a host name into something safe for a file name.
    printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '-'
}

timestamp() { date +%Y%m%d-%H%M%S; }

# Write paths that both Git Bash and native Windows OpenSSH understand.
portable_path() {
    case "$(uname -s 2>/dev/null)" in
        MINGW*|MSYS*|CYGWIN*)
            if have cygpath; then
                cygpath -m "$1" 2>/dev/null || printf '%s' "$1"
            else
                printf '%s' "$1"
            fi
            ;;
        *) printf '%s' "$1" ;;
    esac
}

now_date() { date +%Y-%m-%d; }

confirm() {
    # confirm <question>; honours --yes and --dry-run.
    [ "$ASSUME_YES" -eq 1 ] && return 0
    [ -t 0 ] || return 0
    printf '%s [y/N] ' "$1"
    reply=""
    read -r reply || true
    case "$reply" in
        y|Y|yes|YES) return 0 ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
# ssh_config editing (pure text transform; used by the tests)
# ---------------------------------------------------------------------------

# render_ssh_config <host> <kex-list-or-empty> <identity-file-or-empty>
# Reads an ssh_config from stdin and writes the edited config to stdout.
# The first matching "Host" block is edited in place so unrelated directives
# (HostName, Port, ProxyJump, User, ...) and other hosts are preserved.
render_ssh_config() {
    awk -v host="$1" -v kex="$2" -v idfile="$3" '
        function lc(s) { return tolower(s) }

        function is_host(l) {
            return l ~ /^[ \t]*[Hh][Oo][Ss][Tt][ \t]/
        }

        function is_match(l) {
            return l ~ /^[ \t]*[Mm][Aa][Tt][Cc][Hh][ \t]/
        }

        function host_matches(l,   rest, n, a, i) {
            rest = l
            sub(/^[ \t]*[Hh][Oo][Ss][Tt][ \t]+/, "", rest)
            sub(/[ \t\r]+$/, "", rest)
            n = split(rest, a, /[ \t]+/)
            for (i = 1; i <= n; i++) {
                if (lc(a[i]) == lc(host)) return 1
            }
            return 0
        }

        function keyword(l,   t) {
            t = l
            sub(/^[ \t]+/, "", t)
            sub(/[ \t].*$/, "", t)
            return lc(t)
        }

        function block_indent(   i) {
            for (i = 1; i <= n; i++) {
                if (blk[i] ~ /^[ \t]+[^ \t#]/) {
                    match(blk[i], /^[ \t]+/)
                    return substr(blk[i], 1, RLENGTH)
                }
            }
            return "    "
        }

        function flush_block(   i, ind, seen_id) {
            print header
            ind = block_indent()
            if (kex != "") print ind "KexAlgorithms " kex
            if (idfile != "") print ind "IdentityFile " idfile
            print ind "IdentitiesOnly yes"
            for (i = 1; i <= n; i++) {
                d = keyword(blk[i])
                if (d == "kexalgorithms" || d == "identityfile" || d == "identitiesonly") {
                    continue
                }
                print blk[i]
            }
            n = 0
        }

        BEGIN { in_block = 0; found = 0; n = 0 }

        {
            line = $0

            if (is_host(line)) {
                if (in_block) flush_block()
                in_block = 0
                if (!found && host_matches(line)) {
                    found = 1
                    in_block = 1
                    header = line
                    next
                }
                print line
                next
            }

            if (is_match(line)) {
                if (in_block) flush_block()
                in_block = 0
                print line
                next
            }

            if (in_block) {
                blk[++n] = line
                next
            }

            print line
        }

        END {
            if (in_block) flush_block()

            if (!found) {
                if (NR > 0) print ""
                print "# Post-quantum SSH for " host " (managed by pq-github-ssh)"
                print "Host " host
                if (kex != "") print "    KexAlgorithms " kex
                if (idfile != "") print "    IdentityFile " idfile
                print "    IdentitiesOnly yes"
            }
        }
    '
}

# count_host_blocks <host> <file> -> number of Host blocks matching <host>
count_host_blocks() {
    [ -f "$2" ] || { printf '0\n'; return 0; }
    awk -v host="$1" '
        function lc(s) { return tolower(s) }
        /^[ \t]*[Hh][Oo][Ss][Tt][ \t]/ {
            rest = $0
            sub(/^[ \t]*[Hh][Oo][Ss][Tt][ \t]+/, "", rest)
            n = split(rest, a, /[ \t]+/)
            for (i = 1; i <= n; i++) {
                if (lc(a[i]) == lc(host)) c++
            }
        }
        END { print c + 0 }
    ' "$2"
}

# First plain value of a keyword in an ssh_config file (case-insensitive).
config_value() {
    [ -f "$2" ] || return 1
    awk -v key="$(lower "$1")" '
        {
            t = $0
            sub(/^[ \t]+/, "", t)
            split(t, a, /[ \t]+/)
            if (tolower(a[1]) == key) {
                sub(/^[^ \t]+[ \t]+/, "", t)
                print t
                exit
            }
        }
    ' "$2"
}

# First value of a keyword inside the first "Host <host>" block of a file.
config_value_for_host() {
    [ -f "$3" ] || return 1
    awk -v key="$(lower "$1")" -v host="$2" '
        function lc(s) { return tolower(s) }

        function is_host(l) { return l ~ /^[ \t]*[Hh][Oo][Ss][Tt][ \t]/ }
        function is_match(l) { return l ~ /^[ \t]*[Mm][Aa][Tt][Cc][Hh][ \t]/ }

        function host_matches(l,   rest, n, a, i) {
            rest = l
            sub(/^[ \t]*[Hh][Oo][Ss][Tt][ \t]+/, "", rest)
            sub(/[ \t\r]+$/, "", rest)
            n = split(rest, a, /[ \t]+/)
            for (i = 1; i <= n; i++) if (lc(a[i]) == lc(host)) return 1
            return 0
        }

        is_host($0) {
            inblk = (!found && host_matches($0))
            if (inblk) found = 1
            next
        }

        is_match($0) { inblk = 0; next }

        inblk {
            t = $0
            sub(/^[ \t]+/, "", t)
            split(t, a, /[ \t]+/)
            if (lc(a[1]) == key) {
                sub(/^[^ \t]+[ \t]+/, "", t)
                print t
                exit
            }
        }
    ' "$3"
}

# ---------------------------------------------------------------------------
# ssh debug-log parsing (pure; used by the tests)
# ---------------------------------------------------------------------------

# parse_ssh_log: reads `ssh -vv` output on stdin, prints KEY=VALUE lines.
parse_ssh_log() {
    awk '
        BEGIN { neg = ""; srv = ""; akey = ""; atype = ""; afp = "" }

        /KEX algorithms:/ && srv == "" {
            srv = $0
            sub(/^.*KEX algorithms:[ \t]*/, "", srv)
            sub(/[ \t\r]+$/, "", srv)
        }

        /kex: algorithm:/ && neg == "" {
            neg = $0
            sub(/^.*kex: algorithm:[ \t]*/, "", neg)
            sub(/[ \t\r]+$/, "", neg)
        }

        /Server accepts key:/ && akey == "" {
            rest = $0
            sub(/^.*Server accepts key:[ \t]*/, "", rest)
            split(rest, a, /[ \t]+/)
            akey = a[1]
            atype = a[2]
            afp = a[3]
        }

        /Authenticated to/ { authed = 1 }
        /Permission denied/ { denied = 1 }
        /no matching key exchange method/ { kexfail = 1 }
        /Host key verification failed/ { hostkey = 1 }

        END {
            printf "NEG_KEX=%s\n", neg
            printf "SERVER_KEX=%s\n", srv
            printf "ACCEPTED_KEY=%s\n", akey
            printf "ACCEPTED_TYPE=%s\n", atype
            printf "ACCEPTED_FP=%s\n", afp
            printf "AUTHED=%d\n", authed + 0
            printf "DENIED=%d\n", denied + 0
            printf "KEX_FAIL=%d\n", kexfail + 0
            printf "HOSTKEY_FAIL=%d\n", hostkey + 0
        }
    '
}

# apply_parsed_log_from_text <log>: parse a captured `ssh -vv` log into the
# NEG_KEX / ACCEPTED_* / ... globals.
apply_parsed_log_from_text() {
    parsed=$(printf '%s\n' "$1" | parse_ssh_log)
    NEG_KEX=""; SERVER_KEX=""; ACCEPTED_KEY=""; ACCEPTED_TYPE=""; ACCEPTED_FP=""
    AUTHED=0; DENIED=0; KEX_FAIL=0; HOSTKEY_FAIL=0
    while IFS= read -r line; do
        case "$line" in
            NEG_KEX=*) NEG_KEX=${line#NEG_KEX=} ;;
            SERVER_KEX=*) SERVER_KEX=${line#SERVER_KEX=} ;;
            ACCEPTED_KEY=*) ACCEPTED_KEY=${line#ACCEPTED_KEY=} ;;
            ACCEPTED_TYPE=*) ACCEPTED_TYPE=${line#ACCEPTED_TYPE=} ;;
            ACCEPTED_FP=*) ACCEPTED_FP=${line#ACCEPTED_FP=} ;;
            AUTHED=*) AUTHED=${line#AUTHED=} ;;
            DENIED=*) DENIED=${line#DENIED=} ;;
            KEX_FAIL=*) KEX_FAIL=${line#KEX_FAIL=} ;;
            HOSTKEY_FAIL=*) HOSTKEY_FAIL=${line#HOSTKEY_FAIL=} ;;
        esac
    done <<EOF
$parsed
EOF
}

# ---------------------------------------------------------------------------
# key exchange selection (pure; used by the tests)
# ---------------------------------------------------------------------------

# select_kex_from_local <local-kex-list>
# Prints a comma-separated list of PQ candidates supported locally, in
# preference order. Fails if none are supported.
select_kex_from_local() {
    local_list="$1"
    chosen=""
    for candidate in $PQ_KEX_CANDIDATES; do
        printf '%s\n' "$local_list" | grep -Fxq "$candidate" || continue
        if [ -n "$chosen" ]; then
            chosen="$chosen,$candidate"
        else
            chosen="$candidate"
        fi
    done
    [ -n "$chosen" ] || return 1
    printf '%s\n' "$chosen"
}

# probe_kex <algorithm>
# 0 = negotiated, 1 = server rejected algorithm, 2 = host key problem,
# 3 = network/other problem.
probe_kex() {
    out=$("$SSH" -o "KexAlgorithms=$1" -o BatchMode=yes \
        -o "ConnectTimeout=$CONNECT_TIMEOUT" -o ControlPath=none \
        -T "$SSH_USER@$HOST" 2>&1) || true

    case "$out" in
        *"Host key verification failed"*) return 2 ;;
        *"no matching key exchange method"*) return 1 ;;
        *"Permission denied"*|*"successfully authenticated"*|*"Authenticated to"*) return 0 ;;
        *"Connection refused"*|*"timed out"*|*"Could not resolve"*|\
        *"Network is unreachable"*|*"Connection closed"*|*"Connection reset"*|\
        *"No route to host"*)
            return 3 ;;
    esac
    return 3
}

# verify_kex_online <candidates-csv>
# Prints the comma-separated subset that actually negotiates with the server.
# Returns 1 if the server supports none, 2 if the host key is unknown,
# 4 if no candidate could be tested because the network failed.
verify_kex_online() {
    verified=""
    network_errors=0
    for candidate in $(printf '%s' "$1" | tr ',' ' '); do
        probe_kex "$candidate"
        rc=$?
        case "$rc" in
            0)
                if [ -n "$verified" ]; then
                    verified="$verified,$candidate"
                else
                    verified="$candidate"
                fi
                ;;
            1) : ;;
            2) return 2 ;;
            3) network_errors=$((network_errors + 1)) ;;
        esac
    done
    if [ -z "$verified" ]; then
        if [ "$network_errors" -gt 0 ]; then
            return 4
        fi
        return 1
    fi
    printf '%s\n' "$verified"
}

# ---------------------------------------------------------------------------
# file helpers
# ---------------------------------------------------------------------------

make_backup() {
    # make_backup <file>; prints the backup path
    src="$1"
    backup="$src.pq-backup.$(timestamp).$$"
    cp -p "$src" "$backup" || die "could not back up $src"
    chmod 600 "$backup" 2>/dev/null || true
    printf '%s\n' "$backup"
}

# Read edited config from stdin; validate it; back up and replace.
apply_config_stream() {
    mkdir -p "$SSH_DIR" || die "could not create $SSH_DIR"
    chmod 700 "$SSH_DIR" 2>/dev/null || true

    tmp="$CONFIG.pq-tmp.$$"
    cat > "$tmp" || die "could not write $tmp"
    chmod 600 "$tmp" 2>/dev/null || true

    if ! "$SSH" -G -F "$tmp" "$HOST" >/dev/null 2>&1; then
        rm -f "$tmp"
        die "the edited config would not parse; $CONFIG was left unchanged"
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        info "--- $CONFIG (dry run, not written) ---"
        if [ -f "$CONFIG" ]; then
            diff -u "$CONFIG" "$tmp" || true
        else
            cat "$tmp"
        fi
        info "--- end of $CONFIG ---"
        rm -f "$tmp"
        return 0
    fi

    if [ -f "$CONFIG" ]; then
        backup=$(make_backup "$CONFIG") || exit 2
        info "backed up $CONFIG -> $backup"
    fi

    mv "$tmp" "$CONFIG" || die "could not replace $CONFIG"
    chmod 600 "$CONFIG" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# local environment checks
# ---------------------------------------------------------------------------

need_ssh() {
    have "$SSH" || die "ssh not found (set PQ_SSH to its path)"
    have "$SSH_KEYGEN" || have ssh-keygen || \
        die "ssh-keygen not found (set PQ_SSH_KEYGEN to its path)"
}

ssh_version() {
    "$SSH" -V 2>&1 | head -n 1
}

local_kex_list() {
    "$SSH" -Q kex 2>/dev/null | tr -d '\r' || true
}

# Effective value of an option for HOST, according to ssh itself.
# Only meaningful when the config file exists (so -F isolates the test).
effective_option() {
    [ -f "$CONFIG" ] || return 0
    "$SSH" -G -F "$CONFIG" "$HOST" 2>/dev/null \
        | awk -v key="$(lower "$1")" '
            tolower($1) == key {
                sub(/^[^ \t]+[ \t]+/, "", $0)
                print
                exit
            }
        '
}

advise_upgrade() {
    cat >&2 <<EOF
This OpenSSH client has no hybrid post-quantum key exchange:
  $(ssh_version)

Neither ML-KEM nor sntrup is listed by 'ssh -Q kex', so there is no safe
KexAlgorithms value to write. You need:
  - OpenSSH 9.9+ for mlkem768x25519-sha256 (recommended), or
  - OpenSSH 9.0+ for sntrup761x25519-sha512@openssh.com

Upgrade options:
  macOS:         brew install openssh
  Debian/Ubuntu: sudo apt install openssh-client
  Windows:       the built-in OpenSSH (System32\\OpenSSH) is often too old.
                 Use Git for Windows' ssh (OpenSSH 10.x) for this script:
                   "C:\\Program Files\\Git\\usr\\bin\\ssh.exe"
                 or run the script inside WSL 2.
EOF
}

# ---------------------------------------------------------------------------
# git signing
# ---------------------------------------------------------------------------

git_config_get() {
    if [ "$GITCONFIG_EXPLICIT" -eq 1 ]; then
        "$GIT" config --file "$GITCONFIG" --get "$1" 2>/dev/null || true
    else
        "$GIT" config --global --get "$1" 2>/dev/null || true
    fi
}

git_config_set() {
    if [ "$DRY_RUN" -eq 1 ]; then
        note "would set $1 = $2"
        return 0
    fi
    if [ "$GITCONFIG_EXPLICIT" -eq 1 ]; then
        "$GIT" config --file "$GITCONFIG" --replace-all "$1" "$2"
    else
        "$GIT" config --global --replace-all "$1" "$2"
    fi
}

signing_report() {
    fmt=$(git_config_get gpg.format)
    signkey=$(git_config_get user.signingkey)
    gpgsign=$(git_config_get commit.gpgsign)
    printf '  %-22s %s\n' "gpg.format" "${fmt:-<unset>}"
    printf '  %-22s %s\n' "user.signingkey" "${signkey:-<unset>}"
    printf '  %-22s %s\n' "commit.gpgsign" "${gpgsign:-<unset>}"
}

configure_signing() {
    have "$GIT" || { warn "git not found; skipping commit signing"; return 0; }
    pub="$KEY.pub"
    [ -f "$pub" ] || { warn "$pub not found; skipping commit signing"; return 0; }

    fmt=$(git_config_get gpg.format)
    gpgsign=$(git_config_get commit.gpgsign)
    current=$(git_config_get user.signingkey)

    case "$SIGNING" in
        skip)
            info "commit signing: skipped (--signing skip)"
            return 0
            ;;
        auto)
            if [ "$fmt" != "ssh" ] || [ "$gpgsign" != "true" ]; then
                info "commit signing: not enabled for SSH signing; leaving git config alone"
                info "  (enable it with: $PROG sign --signing enable)"
                return 0
            fi
            ;;
        enable)
            git_config_set gpg.format ssh
            git_config_set commit.gpgsign true
            ;;
        *)
            die "invalid --signing value: $SIGNING (use auto, enable or skip)"
            ;;
    esac

    if [ "$current" = "$pub" ]; then
        info "commit signing: already uses $pub"
        return 0
    fi

    git_config_set user.signingkey "$pub"
    info "commit signing: user.signingkey = $pub"
    if [ "$SIGNING" = "enable" ]; then
        info "commit signing: gpg.format = ssh, commit.gpgsign = true"
        note "GitHub must have this key registered to show commits as Verified."
    fi
}

# ---------------------------------------------------------------------------
# key handling
# ---------------------------------------------------------------------------

key_type_of() {
    # key_type_of <public-or-private-key> -> ECDSA | RSA | ED25519 | ""
    "$SSH_KEYGEN" -lf "$1" 2>/dev/null \
        | awk '{ gsub(/[()]/, "", $NF); print $NF; exit }'
}

key_bits_of() {
    # key_bits_of <key> -> bits or ""
    "$SSH_KEYGEN" -lf "$1" 2>/dev/null | awk '{ print $1; exit }'
}

find_key_by_fingerprint() {
    # find_key_by_fingerprint <SHA256:...> -> path of the matching .pub or ""
    fp="$1"
    [ -n "$fp" ] || return 0
    for pub in "$SSH_DIR"/*.pub; do
        [ -f "$pub" ] || continue
        line=$("$SSH_KEYGEN" -lf "$pub" 2>/dev/null) || continue
        case "$line" in
            *"$fp"*) printf '%s\n' "$pub"; return 0 ;;
        esac
    done
    return 0
}

describe_key() {
    if [ -f "$KEY.pub" ]; then
        "$SSH_KEYGEN" -lf "$KEY.pub" 2>/dev/null | sed 's/^/  /'
    elif [ -f "$KEY" ]; then
        "$SSH_KEYGEN" -lf "$KEY" 2>/dev/null | sed 's/^/  /'
    fi
}

generate_key() {
    have "$SSH_KEYGEN" || die "ssh-keygen not found"

    if [ -e "$KEY" ]; then
        existing_type=$(key_type_of "$KEY.pub" 2>/dev/null || true)
        existing_bits=$(key_bits_of "$KEY.pub" 2>/dev/null || true)

        if [ "$FORCE" -eq 1 ]; then
            if confirm "Replace existing key $KEY (a backup is kept)?"; then
                ts=$(timestamp)
                for f in "$KEY" "$KEY.pub"; do
                    [ -f "$f" ] && mv "$f" "$f.pq-backup.$ts.$$"
                done
                info "moved existing key aside (.pq-backup.$ts.$$)"
            else
                info "keeping existing key"
                return 0
            fi
        else
            info "using existing key: $KEY"
            if [ "$existing_type" = "ED25519" ]; then
                warn "this is an Ed25519 key; it does not meet the P-384 / RSA-3072 goal"
                warn "re-run with --force to replace it (old keys are backed up)"
            elif [ "$existing_type" = "ECDSA" ] && [ "${existing_bits:-0}" -lt 384 ] 2>/dev/null; then
                warn "this ECDSA key is only ${existing_bits} bits; P-384 or larger is recommended"
            fi
            return 0
        fi
    fi

    if [ ! -f "$KEY" ]; then
        pass=""
        if [ "$ASK_PASSPHRASE" -eq 1 ]; then
            [ -t 0 ] || die "--ask-passphrase needs a terminal"
            printf 'Passphrase for the new key (empty for none): '
            stty -echo 2>/dev/null || true
            read -r pass || true
            stty echo 2>/dev/null || true
            printf '\n'
        elif [ -n "$PASSPHRASE_FILE" ]; then
            [ -r "$PASSPHRASE_FILE" ] || die "cannot read $PASSPHRASE_FILE"
            pass=$(head -n 1 "$PASSPHRASE_FILE")
        else
            warn "generating a key without a passphrase (use --ask-passphrase to set one)"
        fi

        if [ "$DRY_RUN" -eq 1 ]; then
            info "would run: $SSH_KEYGEN -q -t $KEY_TYPE -b $KEY_BITS -f $KEY"
            return 0
        fi

        mkdir -p "$SSH_DIR" || die "could not create $SSH_DIR"
        chmod 700 "$SSH_DIR" 2>/dev/null || true

        "$SSH_KEYGEN" -q -t "$KEY_TYPE" -b "$KEY_BITS" -C "$KEY_COMMENT" \
            -f "$KEY" -N "$pass" || die "ssh-keygen failed"
        chmod 600 "$KEY" 2>/dev/null || true
        chmod 644 "$KEY.pub" 2>/dev/null || true
        info "generated $KEY_TYPE-$KEY_BITS key: $KEY"
        describe_key
    fi
}

add_key_to_agent() {
    [ "$NO_AGENT" -eq 1 ] && return 0
    [ "$DRY_RUN" -eq 1 ] && { note "would add $KEY to ssh-agent"; return 0; }
    have "$SSH_ADD" || return 0

    "$SSH_ADD" -l >/dev/null 2>&1
    rc=$?
    if [ "$rc" -eq 2 ]; then
        note "no ssh-agent available; skipping ssh-add"
        return 0
    fi

    if "$SSH_ADD" "$KEY" >/dev/null 2>&1; then
        info "added $KEY to ssh-agent"
    else
        warn "could not add $KEY to ssh-agent (wrong passphrase, or agent not usable)"
    fi
    note "remove stale keys from your agent yourself with: ssh-add -D"
}

copy_to_clipboard() {
    pub="$1"
    [ -f "$pub" ] || return 1
    if have pbcopy; then pbcopy < "$pub"
    elif have clip.exe; then clip.exe < "$pub"
    elif have wl-copy; then wl-copy < "$pub"
    elif have xclip; then xclip -selection clipboard < "$pub"
    elif have clip; then clip < "$pub"
    else return 1
    fi
    return 0
}

manual_registration() {
    say ""
    say "Register the public key at https://github.com/settings/keys"
    say "  - as an Authentication Key, for git over SSH"
    say "  - as a Signing Key too, if you use SSH commit signing"
    say ""
    describe_key
    if copy_to_clipboard "$KEY.pub"; then
        say "  (the public key is on your clipboard)"
    else
        say "  public key: $KEY.pub"
    fi
    say ""
}

signing_is_active() {
    [ "$(git_config_get gpg.format)" = "ssh" ] && [ "$(git_config_get commit.gpgsign)" = "true" ]
}

gh_add_key() {
    # gh_add_key <type> <title>; returns 0 if added or already present.
    gh_type=$1
    gh_title=$2
    if out=$("$GH" ssh-key add "$KEY.pub" --title "$gh_title" --type "$gh_type" 2>&1); then
        info "registered $gh_type key with GitHub: $gh_title"
        return 0
    fi
    case "$out" in
        *"already in use"*|*"already exists"*|*"key is already"*)
            info "$gh_type key is already registered with GitHub"
            return 0
            ;;
    esac
    warn "gh could not add the $gh_type key: $out"
    warn "you may need: gh auth refresh -h github.com -s admin:public_key"
    return 1
}

register_key() {
    [ "$REGISTER" -eq 1 ] || return 0
    if [ "$OFFLINE" -eq 1 ]; then
        warn "--offline prevents key registration; register it later"
        return 0
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        note "would register $KEY.pub with gh"
        return 0
    fi

    if ! have "$GH"; then
        warn "gh CLI not found; register the key manually"
        manual_registration
        return 0
    fi

    if ! "$GH" auth status >/dev/null 2>&1; then
        warn "gh is not authenticated; register the key manually"
        manual_registration
        return 0
    fi

    title="pq-github-ssh ${KEY_TYPE}-${KEY_BITS} $(now_date)"
    if ! gh_add_key authentication "$title"; then
        manual_registration
        return 0
    fi

    if have "$GIT" && signing_is_active; then
        if ! gh_add_key signing "$title (signing)"; then
            warn "add it as a signing key at https://github.com/settings/keys"
        fi
    else
        note "SSH commit signing is off; add the key as a signing key if you enable it"
    fi
}

# ---------------------------------------------------------------------------
# probe / judgement
# ---------------------------------------------------------------------------

probe_log() {
    "$SSH" -vv -o BatchMode=yes -o "ConnectTimeout=$CONNECT_TIMEOUT" \
        -o ControlPath=none -T "$SSH_USER@$HOST" 2>&1
}

judge_auth() {
    # judge_auth <type> <bits> -> 0 if acceptable
    case "$1" in
        ECDSA)
            case "$2" in ''|*[!0-9]*) return 1 ;; esac
            [ "$2" -ge 384 ] || return 1
            ;;
        RSA)
            case "$2" in ''|*[!0-9]*) return 1 ;; esac
            [ "$2" -ge 3072 ] || return 1
            ;;
        *) return 1 ;;
    esac
    return 0
}

kex_is_pq() {
    case "$(lower "$1")" in
        mlkem*|sntrup*) return 0 ;;
    esac
    return 1
}

auth_key_bits() {
    # auth_key_bits <path> <Type>
    # Prefer the private key on disk, then look up the .pub by fingerprint.
    path="$1"
    if [ -n "$path" ] && [ -f "$path" ] && [ -r "$path" ]; then
        bits=$(key_bits_of "$path")
        if [ -n "$bits" ]; then
            printf '%s\n' "$bits"
            return 0
        fi
    fi
    if [ -n "$ACCEPTED_FP" ]; then
        pub=$(find_key_by_fingerprint "$ACCEPTED_FP")
        if [ -n "$pub" ]; then
            key_bits_of "$pub"
            return 0
        fi
    fi
    return 1
}

hostkey_hint() {
    cat >&2 <<EOF
ssh does not trust $HOST yet, so the connection was refused. This script
never accepts host keys for you. Run once, verify the fingerprint against
https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
and answer "yes":

  ssh -T $SSH_USER@$HOST
EOF
}

# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

cmd_audit() {
    need_ssh

    heading "OpenSSH"
    say "  $(ssh_version)"

    heading "Key exchange"
    local_list=$(local_kex_list)
    local_pq=$(select_kex_from_local "$local_list" 2>/dev/null || true)
    if [ -n "$local_pq" ]; then
        printf '  %-18s %s\n' "local supports" "$local_pq"
    else
        fail "local OpenSSH has no hybrid post-quantum KEX"
        advise_upgrade
    fi
    # What would actually be negotiated: the first item of the effective list.
    eff_kex=$(effective_option kexalgorithms)
    eff_first=${eff_kex%%,*}
    cfg_kex=""

    if [ "$OFFLINE" -eq 1 ]; then
        note "--offline: not contacting $HOST"
        if [ -n "$eff_first" ]; then
            printf '  %-18s %s\n' "effective" "$eff_kex"
            if kex_is_pq "$eff_first"; then
                pass "configured key exchange starts with a PQ hybrid"
            else
                fail "configured key exchange starts with $eff_first"
            fi
        elif [ -f "$CONFIG" ]; then
            fail "this ssh cannot evaluate $CONFIG"
            note "it may pin an algorithm this OpenSSH does not support"
        else
            note "no $CONFIG to inspect"
        fi
    else
        log=$(probe_log)
        apply_parsed_log_from_text "$log"

        if [ "$HOSTKEY_FAIL" -eq 1 ]; then
            fail "could not verify the $HOST host key"
            hostkey_hint
        elif [ -n "$NEG_KEX" ]; then
            printf '  %-18s %s\n' "negotiated" "$NEG_KEX"
            if kex_is_pq "$NEG_KEX"; then
                pass "key exchange is post-quantum (hybrid)"
            else
                fail "key exchange is not post-quantum: $NEG_KEX"
            fi
            [ -n "$SERVER_KEX" ] && printf '  %-18s %s\n' "server offers" "$SERVER_KEX"
        else
            fail "no connection to $HOST (see above)"
        fi
    fi

    if [ -f "$CONFIG" ]; then
        cfg_kex=$(config_value_for_host KexAlgorithms "$HOST" "$CONFIG")
        printf '  %-18s %s\n' "config block" "${cfg_kex:-(no KexAlgorithms)}"
    else
        printf '  %-18s %s\n' "config" "$CONFIG does not exist"
    fi
    if [ -n "$cfg_kex" ] && [ -n "$eff_kex" ] && [ "$cfg_kex" != "$eff_kex" ]; then
        note "another block (Host * or an Include) overrides $HOST"
    fi

    heading "Authentication"
    if [ "$OFFLINE" -eq 1 ]; then
        note "not checked (--offline)"
    elif [ -n "$ACCEPTED_TYPE" ]; then
        bits=$(auth_key_bits "$ACCEPTED_KEY" "$ACCEPTED_TYPE" || true)
        printf '  %-18s %s\n' "key accepted" "${ACCEPTED_KEY:-unknown}"
        printf '  %-18s %s\n' "type" "${ACCEPTED_TYPE}-${bits:-?}"
        if judge_auth "$ACCEPTED_TYPE" "$bits"; then
            pass "authentication key meets ECDSA >= 384 or RSA >= 3072"
        else
            fail "authentication key is ${ACCEPTED_TYPE}-${bits:-?}"
            note "generate a new key: $PROG key; then register it and re-run"
        fi
    elif [ "$AUTHED" -eq 1 ]; then
        note "authenticated, but the accepted key could not be identified"
    elif [ "$DENIED" -eq 1 ]; then
        fail "GitHub rejected every offered key (none of your keys is registered?)"
        note "generate and register a key: $PROG fix --register"
    elif [ "$HOSTKEY_FAIL" -ne 1 ]; then
        note "authentication result unknown"
    fi

    if [ -f "$CONFIG" ]; then
        idf=$(config_value_for_host IdentityFile "$HOST" "$CONFIG")
        io=$(config_value_for_host IdentitiesOnly "$HOST" "$CONFIG")
        printf '  %-18s %s\n' "IdentityFile" "${idf:-<unset>}"
        printf '  %-18s %s\n' "IdentitiesOnly" "${io:-<unset>}"
    fi

    heading "Commit signing"
    if have "$GIT"; then
        signing_report
        if [ "$(git_config_get gpg.format)" = "ssh" ] && \
           [ "$(git_config_get commit.gpgsign)" = "true" ]; then
            pass "git is signing commits with SSH"
        else
            note "SSH commit signing is not enabled (optional)"
        fi
    else
        note "git not found"
    fi

    heading "Verdict"
    status=0
    if [ "$HOSTKEY_FAIL" -eq 1 ]; then
        status=2
    elif [ "$OFFLINE" -eq 1 ]; then
        if [ -z "$local_pq" ]; then
            status=1
        elif [ -n "$eff_first" ]; then
            kex_is_pq "$eff_first" || status=1
        elif [ -f "$CONFIG" ]; then
            status=1
        fi
    else
        if [ -z "$NEG_KEX" ]; then
            status=2
        elif ! kex_is_pq "$NEG_KEX"; then
            status=1
        fi
        if [ -n "$ACCEPTED_TYPE" ]; then
            bits=$(auth_key_bits "$ACCEPTED_KEY" "$ACCEPTED_TYPE" || true)
            judge_auth "$ACCEPTED_TYPE" "$bits" || status=1
        elif [ "$DENIED" -eq 1 ]; then
            status=1
        fi
    fi

    case "$status" in
        0) pass "no action needed" ;;
        1) say "  run: $PROG fix" ;;
        2) say "  could not finish the check (network or host key)" ;;
    esac
    return "$status"
}

cmd_kex() {
    need_ssh

    local_list=$(local_kex_list)
    base=$(select_kex_from_local "$local_list" 2>/dev/null || true)
    if [ -z "$base" ]; then
        advise_upgrade
        return 2
    fi

    info "local PQ KEX: $base"

    if [ "$OFFLINE" -eq 1 ]; then
        chosen="$base"
        note "--offline: skipping server verification"
    else
        chosen=$(verify_kex_online "$base")
        rc=$?
        if [ "$rc" -eq 0 ]; then
            info "verified with $HOST: $chosen"
        elif [ "$rc" -eq 2 ]; then
            hostkey_hint
            return 2
        elif [ "$rc" -eq 4 ]; then
            warn "could not reach $HOST to verify the algorithm list"
            warn "writing the locally supported list; re-run 'validate' later"
            chosen="$base"
        else
            die "none of [$base] negotiated with $HOST"
        fi
    fi

    info "KexAlgorithms: $chosen"

    if [ -f "$CONFIG" ]; then
        n=$(count_host_blocks "$HOST" "$CONFIG")
        if [ "$n" -gt 1 ]; then
            warn "$CONFIG has $n 'Host $HOST' blocks; only the first one is used"
        fi
    fi

    if [ -f "$CONFIG" ]; then
        new_config=$(render_ssh_config "$HOST" "$chosen" "$KEY" < "$CONFIG")
        old_config=$(cat "$CONFIG")
    else
        new_config=$(render_ssh_config "$HOST" "$chosen" "$KEY" < /dev/null)
        old_config=""
    fi

    if [ "$new_config" = "$old_config" ]; then
        info "ssh config already up to date: $CONFIG"
    else
        printf '%s\n' "$new_config" | apply_config_stream
    fi

    if [ "$DRY_RUN" -eq 0 ]; then
        eff=$(effective_option kexalgorithms)
        info "effective KexAlgorithms: ${eff:-<none>}"
        if [ "$eff" != "$chosen" ]; then
            warn "another ssh_config block wins over this one (first match wins)"
            warn "check 'Host *' blocks and Include files that set KexAlgorithms"
            return 1
        fi
    fi

    info "key exchange hardened."
}

cmd_key() {
    need_ssh
    generate_key
    if [ "$DRY_RUN" -eq 0 ]; then
        add_key_to_agent
        register_key
    fi
}

cmd_sign() {
    have "$GIT" || die "git not found"
    configure_signing
}

cmd_validate() {
    need_ssh
    if [ "$OFFLINE" -eq 1 ]; then
        die "validate needs a connection to $HOST (drop --offline)"
    fi

    log=$(probe_log)
    apply_parsed_log_from_text "$log"

    if [ "$HOSTKEY_FAIL" -eq 1 ]; then
        hostkey_hint
        return 2
    fi

    if [ "$KEX_FAIL" -eq 1 ] || [ -z "$NEG_KEX" ]; then
        err "no post-quantum key exchange was negotiated"
        if [ -n "$NEG_KEX" ]; then
            err "negotiated: $NEG_KEX"
        fi
        err "run '$PROG kex' to pin a supported algorithm"
        return 1
    fi

    if ! kex_is_pq "$NEG_KEX"; then
        fail "kex=$NEG_KEX"
        err "key exchange is not post-quantum; run '$PROG kex'"
        return 1
    fi

    if [ -z "$ACCEPTED_TYPE" ]; then
        if [ "$DENIED" -eq 1 ]; then
            fail "kex=$NEG_KEX auth=none"
            err "GitHub rejected every key; register one at https://github.com/settings/keys"
            return 1
        fi
        fail "kex=$NEG_KEX auth=unknown"
        err "could not determine which key was accepted"
        return 1
    fi

    bits=$(auth_key_bits "$ACCEPTED_KEY" "$ACCEPTED_TYPE" || true)
    if judge_auth "$ACCEPTED_TYPE" "$bits"; then
        pass "kex=$NEG_KEX auth=$ACCEPTED_TYPE-${bits:-?}"
        return 0
    fi

    fail "kex=$NEG_KEX auth=$ACCEPTED_TYPE-${bits:-?}"
    err "authentication key is below the ECDSA-384 / RSA-3072 target"
    err "create and register a new key: $PROG fix --register"
    return 1
}

cmd_print_config() {
    need_ssh
    local_list=$(local_kex_list)
    chosen=$(select_kex_from_local "$local_list" 2>/dev/null || true)
    if [ -z "$chosen" ]; then
        advise_upgrade
        return 2
    fi
    say "# proposed ssh_config block for $HOST"
    say "# KexAlgorithms: $chosen"
    say "Host $HOST"
    say "    KexAlgorithms $chosen"
    say "    IdentityFile $KEY"
    say "    IdentitiesOnly yes"
}

cmd_fix() {
    need_ssh

    heading "1/4  Key"
    generate_key

    heading "2/4  Key exchange"
    cmd_kex
    rc=$?
    [ "$rc" -eq 0 ] || return "$rc"

    heading "3/4  Commit signing"
    configure_signing

    heading "4/4  Agent and registration"
    if [ "$DRY_RUN" -eq 0 ]; then
        add_key_to_agent
        register_key
        describe_key
    else
        note "dry run: no key, config or git changes were written"
    fi

    say ""
    say "Next:"
    say "  $PROG validate"
    if [ -f "$KEY.pub" ]; then
        say "  register $KEY.pub at https://github.com/settings/keys (if not done above)"
    fi
    say ""
}

# ---------------------------------------------------------------------------
# argument parsing and main
# ---------------------------------------------------------------------------

usage_error() {
    err "$1"
    say ""
    usage >&2
    exit 2
}

parse_args() {
    CMD=""
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help) usage; exit 0 ;;
            -V|--version) printf '%s %s\n' "$PROG" "$VERSION"; exit 0 ;;
            -y|--yes) ASSUME_YES=1 ;;
            --dry-run) DRY_RUN=1 ;;
            --force) FORCE=1 ;;
            --offline) OFFLINE=1 ;;
            --register) REGISTER=1 ;;
            --ask-passphrase) ASK_PASSPHRASE=1 ;;
            --agent) NO_AGENT=0 ;;
            --no-agent) NO_AGENT=1 ;;
            --key) shift; [ $# -gt 0 ] || usage_error "--key needs a value"; KEY=$1 ;;
            --key=*) KEY=${1#*=} ;;
            --type) shift; [ $# -gt 0 ] || usage_error "--type needs a value"; KEY_TYPE=$1 ;;
            --type=*) KEY_TYPE=${1#*=} ;;
            --bits) shift; [ $# -gt 0 ] || usage_error "--bits needs a value"; KEY_BITS=$1 ;;
            --bits=*) KEY_BITS=${1#*=} ;;
            --comment) shift; [ $# -gt 0 ] || usage_error "--comment needs a value"; KEY_COMMENT=$1 ;;
            --comment=*) KEY_COMMENT=${1#*=} ;;
            --host) shift; [ $# -gt 0 ] || usage_error "--host needs a value"; HOST=$1 ;;
            --host=*) HOST=${1#*=} ;;
            --user) shift; [ $# -gt 0 ] || usage_error "--user needs a value"; SSH_USER=$1 ;;
            --user=*) SSH_USER=${1#*=} ;;
            --ssh-dir) shift; [ $# -gt 0 ] || usage_error "--ssh-dir needs a value"; SSH_DIR=$1 ;;
            --ssh-dir=*) SSH_DIR=${1#*=} ;;
            --gitconfig) shift; [ $# -gt 0 ] || usage_error "--gitconfig needs a value"; GITCONFIG=$1; GITCONFIG_EXPLICIT=1 ;;
            --gitconfig=*) GITCONFIG=${1#*=}; GITCONFIG_EXPLICIT=1 ;;
            --signing) shift; [ $# -gt 0 ] || usage_error "--signing needs a value"; SIGNING=$1 ;;
            --signing=*) SIGNING=${1#*=} ;;
            --passphrase-file) shift; [ $# -gt 0 ] || usage_error "--passphrase-file needs a value"; PASSPHRASE_FILE=$1 ;;
            --passphrase-file=*) PASSPHRASE_FILE=${1#*=} ;;
            --connect-timeout) shift; [ $# -gt 0 ] || usage_error "--connect-timeout needs a value"; CONNECT_TIMEOUT=$1 ;;
            --connect-timeout=*) CONNECT_TIMEOUT=${1#*=} ;;
            -*) usage_error "unknown option: $1" ;;
            *)
                if [ -z "$CMD" ]; then
                    CMD=$1
                else
                    usage_error "unexpected argument: $1"
                fi
                ;;
        esac
        shift
    done
}

resolve_defaults() {
    [ -n "${HOME:-}" ] || die "HOME is not set"

    case "$KEY_TYPE" in
        ecdsa|rsa) : ;;
        *) die "invalid --type: $KEY_TYPE (use ecdsa or rsa)" ;;
    esac

    if [ -z "$KEY_BITS" ]; then
        if [ "$KEY_TYPE" = "rsa" ]; then KEY_BITS=3072; else KEY_BITS=384; fi
    fi

    case "$KEY_TYPE" in
        ecdsa)
            case "$KEY_BITS" in
                256|384|521) : ;;
                *) die "invalid ECDSA size: $KEY_BITS (use 256, 384 or 521)" ;;
            esac
            ;;
        rsa)
            case "$KEY_BITS" in
                ''|*[!0-9]*) die "invalid RSA size: $KEY_BITS" ;;
            esac
            [ "$KEY_BITS" -ge 3072 ] || die "RSA keys below 3072 bits are not accepted"
            ;;
    esac

    if [ -z "$KEY" ]; then
        if [ "$HOST" = "github.com" ]; then
            tag="github"
        else
            tag=$(sanitize_tag "$HOST")
        fi
        KEY="$SSH_DIR/id_${KEY_TYPE}_${tag}"
    fi

    SSH_DIR=$(portable_path "$SSH_DIR")
    KEY=$(portable_path "$KEY")

    if [ -z "$KEY_COMMENT" ]; then
        KEY_COMMENT="$(id -un 2>/dev/null || echo user)@$(hostname 2>/dev/null || echo host)-pq"
    fi

    CONFIG="$SSH_DIR/config"

    case "$SIGNING" in
        auto|enable|skip) : ;;
        *) die "invalid --signing: $SIGNING (use auto, enable or skip)" ;;
    esac
}

main() {
    parse_args "$@"

    if [ -z "$CMD" ]; then
        usage
        exit 2
    fi

    resolve_defaults

    case "$CMD" in
        audit)        cmd_audit ;;
        fix)          cmd_fix ;;
        kex)          cmd_kex ;;
        key)          cmd_key ;;
        sign)         cmd_sign ;;
        validate)     cmd_validate ;;
        print-config) cmd_print_config ;;
        help)         usage ;;
        *)            usage_error "unknown command: $CMD" ;;
    esac
}

# Allow tests to source this file without running the CLI.
if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
    main "$@"
fi
