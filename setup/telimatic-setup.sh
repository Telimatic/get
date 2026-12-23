#!/usr/bin/env bash
# telimatic-setup.sh: set up a teammate's Mac (or Linux machine) for Telimatic in one command.
#
#   everything:   curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash
#   just look:    curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --show
#   remove:       curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --uninstall
#
# It does five things, in this order, and prints them all before it changes anything:
#   1. CA TRUST. The Telimatic internal root CA goes into the System keychain (Linux: the system
#      anchors, plus Chrome's own NSS store), so *.telimatic.internal sites open without a warning.
#      This is the only part that needs sudo.
#   2. STEP. The smallstep CLI (`step`). A `step` already on PATH (for example from Homebrew) is
#      used as it is. Otherwise the script downloads ONE pinned release from
#      github.com/smallstep/cli, checks it against the SHA-256 written below, and installs it to
#      ~/.local/bin/step, with no Homebrew and no sudo. It adds ~/.local/bin to PATH in your shell's
#      login file (~/.zprofile for zsh), so new terminals find it.
#   3. STEP SETTINGS. step's own defaults (`$(step path)/config/defaults.json`): the CA URL
#      https://ssh-ca.telimatic.internal and this certificate as its root, so `step ssh login`
#      needs no --ca-url or --root. `step ca bootstrap` cannot do it: it saves step-ca's OWN root,
#      but that name is served by nginx with a certificate of THIS CA (ADR-0038
#      ca-on-runner-host), so every later step command would refuse the connection.
#   4. SSH HOST TRUST. One `@cert-authority` line in ~/.ssh/known_hosts: ssh then checks every
#      *.telimatic.internal host by its host certificate, so a first login to a host our CA signed
#      asks no "authenticity of host" question. And a file of our own, ~/.ssh/telimatic_config,
#      sets StrictHostKeyChecking yes for *.telimatic.internal, so ssh REFUSES a host whose key
#      our CA did not sign ("Host key verification failed") instead of asking. One Include line at
#      the top of ~/.ssh/config reads it; your settings for other hosts do not change. ssh matches
#      it against the name you TYPE: an alias of your own (Host b1 / HostName
#      b1.<...>.telimatic.internal) is not covered. If ssh still asks the "authenticity of host"
#      question for one of our hosts, answer no and report it, and put StrictHostKeyChecking yes
#      in your alias block. No sudo.
#   5. SIGN-IN. It runs `step ssh login`. A browser opens: you choose your telimatic.com Google
#      account. It asks you NOTHING else. Your username on our servers is not always the part of
#      your email before the @, but the login server knows it and puts it into your certificate.
#      The script reads the name there and adds it to the file of
#      part 4, in lines that hold ONLY WHILE the certificate is in your key agent: without one, ssh
#      uses your own settings and keys, as before. It puts a small command, `telimatic-login`,
#      into ~/.local/bin: it gets the next certificate, because one lasts 16 hours. With
#      --host <name> it ends with one real login to that host. The file also makes short names work
#      (`ssh web1.oci`) and lets ssh in a terminal open the browser when the certificate has ended.
#      An outside person (a username that starts with `ext-`) gives --user, and signs in through the `google-outside` provisioner; everybody else through `google`
#      (ansible docs/runbooks/ssh-certificates.md, "Get step on your laptop (staff, Mac or Windows)").
#
# Options: --show (print the plan, change nothing), --verify (check each part, change nothing;
# exit 0 only when all are in place), --host <name> (one real login to that host at the end),
# --ca-only (part 1 only), --step (parts 2-5, no sudo), --uninstall, --no-login,
# --user <username>, --yes (no "press Enter" pause). --email is still accepted and not needed.
# Run it again at any time: a part that is already done says so and changes nothing.
#
# WHAT YOU ARE TRUSTING, IN ONE PARAGRAPH. The certificate below is PUBLIC: the CA's public half.
# The private key that signs with it lives only in Oracle Cloud vaults and is not in this script,
# this repository, or on any server. The certificate carries a CRITICAL X.509 name constraint
# permitting DNS:telimatic.internal and nothing else, which means a correct TLS client REJECTS
# anything this CA signs for any other name: it cannot vouch for google.com, your bank, or your
# employer's real domain. That constraint is what makes installing it on a personal machine
# reasonable. Read "What this does and does not give away" in the README beside this script.
#
# FIREFOX IS NOT COVERED. Firefox ships its own trust store and ignores the operating system's.
# Set its `security.enterprise_roots.enabled` preference to true (about:config), or import the
# certificate by hand under Settings -> Privacy & Security -> Certificates -> Authorities.
#
# THE WHOLE SCRIPT IS ONE BRACE GROUP, from the `{` below to the `}` on its last line. With
# `curl | bash`, bash runs a script while it is still downloading, one command at a time; it runs a
# brace group only once it has read the whole group. So a download cut short runs nothing at all
# (a cut just after `main` would otherwise run `main` with no options: an install in place of a
# --show). And every command that could read standard input gets /dev/tty or /dev/null, because
# standard input IS the rest of this script.
{
set -euo pipefail

CERT_NAME="Telimatic Internal Root CA"
LINUX_ANCHOR="/usr/local/share/ca-certificates/telimatic-internal-root-ca.crt"
STEP_CA_URL="https://ssh-ca.telimatic.internal"

# ---------------------------------------------------------------------------
# THE PIN. This is the SHA-256 fingerprint of the certificate embedded below,
# written out separately on purpose: if the two ever disagree, this script
# refuses to install anything.
#
# BE HONEST ABOUT WHAT THAT BUYS. Anyone who could swap the certificate in this
# file could swap this line too, so the pin is NOT protection against a hostile
# copy of the script: the HTTPS origin you fetched it from is what protects you
# there. What it does catch is a truncated download, a mangled copy-and-paste,
# and a certificate quietly replaced in a diff nobody read. It also gives you
# something to compare out of band: ask a colleague to read you the fingerprint
# the script printed, or check it against
# roles/internal-ca-trust/files/telimatic-internal-root-ca.crt in the Telimatic
# ansible repository, which is where this certificate is version-controlled.
# ---------------------------------------------------------------------------
EXPECTED_FP="4A107FF153744DA64C70DD19F51EE9F622190698 6FE3FBD113AE180195C26C79"
EXPECTED_FP="${EXPECTED_FP// /}"   # split only so it fits a line; compared without spaces

read -r -d '' CERT_PEM <<'PEM' || true
-----BEGIN CERTIFICATE-----
MIICHDCCAaGgAwIBAgIUe5COTVkn4ecwL5uE2jQbdnfJNYgwCgYIKoZIzj0EAwIw
OTESMBAGA1UECgwJVGVsaW1hdGljMSMwIQYDVQQDDBpUZWxpbWF0aWMgSW50ZXJu
YWwgUm9vdCBDQTAgFw0yNjA3MTAxNjU0NTNaGA8yMTI2MDcxMDE2NTQ1M1owOTES
MBAGA1UECgwJVGVsaW1hdGljMSMwIQYDVQQDDBpUZWxpbWF0aWMgSW50ZXJuYWwg
Um9vdCBDQTB2MBAGByqGSM49AgEGBSuBBAAiA2IABOEbM3/YrbaLxsDzdgecH8Sp
1LFWN3noU1Urg2mkLKZ1hd+GKRYDsAzWBPJofn7XBdRHQtidMlXbfMiHyuSXN1Et
lqxhlWU5x7IV8qXfUWWy6qy6PFKe7i8SPlIyh0YkMqNoMGYwDwYDVR0TAQH/BAUw
AwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFF00HPA9U489H9npsNug2byZ
sHWyMCQGA1UdHgEB/wQaMBigFjAUghJ0ZWxpbWF0aWMuaW50ZXJuYWwwCgYIKoZI
zj0EAwIDaQAwZgIxAINH/nDjdu3H4kgi0CTQ95Ab2he2N7lWHYNlT0psY9e7v7MD
FIqNGw0QBWZeMcGrSwIxAIcKvXqEwf/BgZt+ecwvrKd2XNGt4rTDPJgRSVTwrf/6
eEy3+n7pKVPbPM2VXNWR3A==
-----END CERTIFICATE-----
PEM

# ---------------------------------------------------------------------------
# THE STEP RELEASE. One version, and the SHA-256 of each archive this script may
# install, copied from that release's checksums.txt
# (https://github.com/smallstep/cli/releases/download/v0.31.0/checksums.txt, sha256
# 10220d8de700735ac6afcd0f3d914be74a9711c1e43de3c094b4a6c91059ef38). That file's
# sigstore signature was checked against the certificate GitHub's OIDC issued to
# smallstep/cli's release workflow for the tag v0.31.0, and each value equals the
# digest GitHub's release API reports for the asset (2026-11-17). A download whose
# SHA-256 differs is refused: nothing is installed.
#
# TO MOVE TO A NEW VERSION: change STEP_VERSION and the four values here, and
# $StepVersion and its two values in telimatic-setup.ps1, from the new release's
# checksums.txt, in one commit (tests/team-setup-rig checks both files name the
# same version).
# ---------------------------------------------------------------------------
STEP_VERSION="0.31.0"
STEP_SHA256_DARWIN_ARM64="91963c7c1ef6654dda61ff2f99cff2b8e95efce198d8c7b3532a00a8f253bf41"
STEP_SHA256_DARWIN_AMD64="4b928a936e9d2ff3bfa6f7638003a9e46c702a27cf515169c6e5996ade8cd23e"
STEP_SHA256_LINUX_ARM64="9937964c7d47de47a511cd775bd07101b8ee9854db210abd402c69093f0a6fd4"
STEP_SHA256_LINUX_AMD64="a7e13726efa8782f3d5459174dacf602ab3514b9431f2d42a6a75950b7685e5f"
STEP_RELEASE_URL="https://github.com/smallstep/cli/releases/download/v${STEP_VERSION}"

# The marker on the one line this script adds to a shell login file. The line is
# found again by this marker, so a second run adds nothing.
PATH_MARK="# added by telimatic-setup: the step CLI"

# ---------------------------------------------------------------------------
# THE SSH HOST CA. Every Telimatic host presents an SSH host certificate, signed by
# step-ca's host CA, that names the host's <name>.telimatic.internal record. With the
# ONE line below in ~/.ssh/known_hosts, ssh checks each host by that certificate:
# no "authenticity of host ... can't be established" question on a first login to a
# host our CA signed. A host that shows a key this CA did not sign for the name you
# dialled is NOT refused by ssh's default (StrictHostKeyChecking ask): ssh falls back
# to the plain key and asks the usual question. So part 4 also writes SSH_CONFIG_LINES
# (below) for ssh to read first: StrictHostKeyChecking yes for these names
# only, and then ssh refuses such a host (decided 2026-12-14).
#
# This is the CA's PUBLIC key. It can check a host certificate; it cannot sign
# anything, and it gives no access to any host. The pattern is the private names
# only (*.telimatic.internal), which answer only over WARP. The version-controlled
# source is ssh_host_ca_public_key in the Telimatic ansible repository
# (inventory/group_vars/all/vars.yml); ssh/known_hosts beside this script holds the
# same line, and tests/team-setup-rig checks that both scripts equal that file.
# SHA-256 fingerprint of the key: SHA256:Vg7bjM2AUVjUzv1JsCfBC3s+nGR3/ZF+o8BdBxaMoUQ
# ---------------------------------------------------------------------------
HOST_CA_KEY='ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF8JNgZmEjwbuJu/MdTGhrttdvBPYBrquN4NX2dQzn5gU/AR1L3GkuXe6UCehDQaX99a3yBU5Q9B+HSzEsngIlw='
HOST_CA_LINE="@cert-authority *.telimatic.internal ${HOST_CA_KEY}"
# The comment line written above it, so a person reading known_hosts knows where it came from.
HOST_CA_MARK="# added by telimatic-setup: the Telimatic SSH host CA (get.telimatic.com/setup)"

# The ssh settings for our servers. They are in a file of our own, ~/.ssh/telimatic_config, and one
# Include line at the TOP of ~/.ssh/config reads it: ssh uses the FIRST value it reads for each
# option, so a "Host *" or a global "StrictHostKeyChecking no" further down cannot win over ours.
# A file, and not these lines in ~/.ssh/config itself: a "Host" line holds for every line after it,
# up to the next "Host" or "Match". Your own first lines, when they have no "Host" above them, would
# then hold for our servers only. An older run wrote the lines there, with a closing "Host *" against
# that. ssh keeps the "Host" and "Match" of an included file inside that file, so your other hosts
# do not change and no "Host *" is needed. A run replaces the older block (one
# that holds your username: only after a sign-in that worked).
#
# Our file has the strict host-key lines. The other lines go in only after a sign-in that worked:
#   * "Host *.*.oci *.*.aws": the short name of a server works (`ssh web1.east.oci` for
#     web1.east.oci.telimatic.internal). A name that your own config or known_hosts already has is left out
#     ("!name"): .aws is also a public top-level domain, and another company can have names under both.
#     CanonicalizeHostname makes ssh read the file a second time under the full name, so your own
#     "Host *.telimatic.internal" lines hold for the short name too. CanonicalizeMaxDots 1: with no DNS
#     question, because the full name has more dots. (Not CanonicalDomains, which asks DNS for the full
#     name and only then reads its lines: your own "Host *" lines, a 1Password agent there, would win.)
#   * "Match ... exec": ssh runs `telimatic-login --auto` at each connection to one of our names. With a
#     valid certificate in your key agent it answers yes at once. With none, and a person at a
#     terminal, it opens the browser for the next one. Else it answers no, and your own settings,
#     keys and agent hold for our servers, as if these lines were not there. With another name before the
#     @ (`ssh ubuntu@<server>`) ssh does not run it: "user" lists your name here and your name there.
#     ssh runs it in both of its readings of the file (a short name; an alias of yours when your own lines
#     canonicalize names): telimatic-login asks and speaks only once for one ssh.
#   * User: your username on our servers, so `ssh <server>` needs no name.
#   * IdentityAgent SSH_AUTH_SOCK, IdentitiesOnly no: a config that sends every host to another agent
#     (1Password's "IdentityAgent ..."), or that says "IdentitiesOnly yes", would hide the certificate,
#     and ssh would say "Permission denied" with a good certificate.
# Every program that reads this file follows it: ssh, scp, rsync, git over ssh, VS Code Remote-SSH.
# (Not `step ssh proxycommand`: it asks the login server at each login, so every ssh would need it.)
SSH_CONFIG_BEGIN="# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>"
SSH_CONFIG_END="# <<< telimatic-setup <<<"
SSH_CONFIG_STRICT="Host *.telimatic.internal
    StrictHostKeyChecking yes"
SSH_CONFIG_SHORT="Host *.*.oci *.*.aws"
SSH_CONFIG_MATCH="Match host *.telimatic.internal user"
# shellcheck disable=SC2088  # the shell that ssh starts for `exec` expands the ~
SSH_CONFIG_AUTO='exec "~/.local/bin/telimatic-login --auto"'
SSH_OURS_MARK="# written by telimatic-setup (get.telimatic.com/setup): ssh settings for our servers only"
ssh_config_lines() { # [USERNAME USERNAMES-FOR-MATCH SHORT-NAMES-LEFT-OUT]
    SSH_CONFIG_LINES="${SSH_OURS_MARK}
${SSH_CONFIG_STRICT}${1:+
${SSH_CONFIG_SHORT}${3:-}
    HostName %h.telimatic.internal
    StrictHostKeyChecking yes
    CanonicalizeHostname yes
    CanonicalizeMaxDots 1
${SSH_CONFIG_MATCH} ${2:-$1} ${SSH_CONFIG_AUTO}
    User $1
    IdentityAgent SSH_AUTH_SOCK
    IdentitiesOnly no}"
}
ssh_config_lines

# The certificate's name in the key agent (`ssh-add -l`), and the small command for the next one.
CERT_COMMENT="telimatic-ssh"
LOGIN_CMD_MARK="# written by telimatic-setup (get.telimatic.com/setup): a new SSH certificate for our servers"

usage() {
    # Printed inline rather than read out of $0: with `curl | bash`, $0 is "bash".
    cat <<'USAGE'
telimatic-setup.sh: trust the Telimatic internal CA, install and set up the step CLI, trust
our SSH host CA, and sign in for an SSH certificate. Every part that is already done is left
as it is.

  everything   curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash
  look only    curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --show
  CA only      curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --ca-only
  step only    curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --step       (no sudo)
  remove       curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --uninstall
  check        curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --verify --host <host>

  --user <username>            your username on our servers (not needed: the login server tells it;
                               an outside person, ext-..., must give it)
  --no-login                   do not sign in at the end
  --yes                        do not pause before the changes
  --verify                     check each part and change nothing; exit 0 only when all are in place
  --host <host>                also log in to <host>.telimatic.internal once, after the sign-in or with
                               --verify: the proof that a server lets you in

--show prints the certificate, then each change the script would make, and changes nothing.

The certificate in this script is PUBLIC. The signing key is not in it, and is not on any
machine this script touches. The certificate is name-constrained to telimatic.internal, so it
cannot vouch for any other website.

Firefox uses its own trust store and is NOT covered: set security.enterprise_roots.enabled to
true in about:config, or import the certificate by hand.
USAGE
}

say()  { printf '%s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# A terminal to ask questions on. With `curl | bash` standard input is the script, so every
# question is read from /dev/tty, and there is no question at all without one.
have_tty() { { : </dev/tty; } 2>/dev/null; }

ask() {
    local answer=""
    printf '%s' "$1" >/dev/tty
    IFS= read -r answer </dev/tty || answer=""
    printf '%s' "${answer}"
}

# The one rule for a username, wherever it comes from (--user, the login server's refusal, the
# certificate): it goes into a shell script and into ~/.ssh/config. The letters are written out
# because [a-z] holds upper-case letters in some locales.
valid_user() {
    case "$1" in
        ""|-*|*[!abcdefghijklmnopqrstuvwxyz0123456789_-]*) return 1 ;;
    esac
}

valid_host() {
    case "$1" in
        ""|-*|*[!A-Za-z0-9.-]*) return 1 ;;
    esac
}

parse_args() {
    ACTION="install"
    NO_LOGIN=0
    ASSUME_YES=0
    EMAIL=""
    LOGIN_USER=""
    VERIFY_HOST=""
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --uninstall|-u) ACTION="uninstall" ;;
            --show|-s)      ACTION="show" ;;
            --verify)       ACTION="verify" ;;
            --ca-only)      ACTION="ca-only" ;;
            --step)         ACTION="step" ;;
            --no-login)     NO_LOGIN=1 ;;
            --yes|-y)       ASSUME_YES=1 ;;
            --email)        [ "$#" -ge 2 ] || die "--email needs a value"; EMAIL="$2"; shift ;;
            --email=*)      EMAIL="${1#--email=}" ;;
            --user)         [ "$#" -ge 2 ] || die "--user needs a value"; LOGIN_USER="$2"; shift ;;
            --user=*)       LOGIN_USER="${1#--user=}" ;;
            --host)         [ "$#" -ge 2 ] || die "--host needs a value"; VERIFY_HOST="$2"; shift ;;
            --host=*)       VERIFY_HOST="${1#--host=}" ;;
            --help|-h)      usage; exit 0 ;;
            *)              die "unknown option: $1 (try --help)" ;;
        esac
        shift
    done
}

# ==========================================================================
# The certificate: write it out and CHECK IT BEFORE ANYTHING TRUSTS IT.
# ==========================================================================
check_cert() {
    CERT_FILE="${TMPDIR_SELF}/telimatic-internal-root-ca.crt"
    printf '%s\n' "${CERT_PEM}" > "${CERT_FILE}"

    openssl x509 -in "${CERT_FILE}" -noout >/dev/null 2>&1 \
        || die "the certificate embedded in this script is not a readable certificate: your copy is damaged. Download it again."

    ACTUAL_FP="$(openssl x509 -in "${CERT_FILE}" -noout -fingerprint -sha256 \
        | cut -d= -f2 | tr -d ':' | tr '[:lower:]' '[:upper:]')"

    if [ "${ACTUAL_FP}" != "${EXPECTED_FP}" ]; then
        die "FINGERPRINT MISMATCH: refusing to trust anything.
  this script pins : ${EXPECTED_FP}
  the certificate  : ${ACTUAL_FP}
Your copy of this script has been altered or truncated. Do not run it. Fetch it again
from the original link, and if it still mismatches, tell whoever gave you the link."
    fi

    local subject not_after constraints
    subject="$(openssl x509 -in "${CERT_FILE}" -noout -subject | cut -d= -f2-)"  # drops "subject="
    not_after="$(openssl x509 -in "${CERT_FILE}" -noout -enddate | cut -d= -f2-)"
    constraints="$(openssl x509 -in "${CERT_FILE}" -noout -text | awk '/X509v3 Name Constraints/{f=1;next} f&&/DNS:/{print $0; exit}' | tr -d ' ')"

    say "Telimatic internal root CA"
    say "  subject      : ${subject}"
    say "  expires      : ${not_after}"
    say "  SHA-256      : ${ACTUAL_FP}"
    say "  limited to   : ${constraints:-NONE (see the warning below)}"
    if [ -z "${constraints}" ]; then
        say ""
        say "  WARNING: this certificate declares NO name constraint, which means trusting it"
        say "  would let it vouch for ANY website. That is not what this CA is supposed to be."
        say "  Stop and ask before continuing."
        exit 1
    fi
    say ""
}

# ==========================================================================
# Part 1: CA trust. macOS: the System keychain. Linux: the OS anchor store,
# plus the NSS database Chrome actually reads.
# ==========================================================================
macos_hash_present() {
    local found=""
    found="$(/usr/bin/security find-certificate -a -Z -c "${CERT_NAME}" \
        /Library/Keychains/System.keychain 2>/dev/null </dev/null)" || true
    grep -qi "SHA-256 hash: ${ACTUAL_FP}" <<<"${found}"
}

# TRUSTED, not only present. `security add-trusted-cert` adds the certificate to the keychain
# FIRST and saves its trust setting SECOND (Apple Security, SecurityTool/macOS/trusted_cert_add.c:
# SecCertificateAddToKeychain, then SecTrustSettingsSetTrustSettings). When the second step fails
# (the person cancels the "System Certificate Trust Settings" dialog, or there is no desktop
# session, as over SSH), the certificate stays in the keychain with no trust. So "done" is a trust
# evaluation of the certificate itself: `verify-cert` exits 0 only for a trust result of Proceed or
# Unspecified (SecurityTool/macOS/verify_cert.c); -l because the certificate is a CA, -L for no
# network fetch, -q for no output. (Read from Apple's source; not yet run on a Mac.)
macos_trusted() {
    /usr/bin/security verify-cert -c "${CERT_FILE}" -l -L -q >/dev/null 2>&1 </dev/null
}

linux_anchor_present() {
    [ -f "${LINUX_ANCHOR}" ] \
        && [ "$(openssl x509 -in "${LINUX_ANCHOR}" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 | tr -d ':' | tr '[:lower:]' '[:upper:]')" = "${ACTUAL_FP}" ]
}

ca_present() {
    case "${OS}" in
        Darwin) macos_hash_present && macos_trusted ;;
        Linux)  linux_anchor_present ;;
    esac
}

ca_supported() {
    case "${OS}" in
        Darwin|Linux) return 0 ;;
        *) die "unsupported operating system: ${OS}. On Windows use telimatic-setup.ps1 instead." ;;
    esac
}

macos_install() {
    if macos_hash_present && macos_trusted; then
        say "CA trust: already trusted in the System keychain, nothing to do."
        say "(If Chrome still warns, quit and reopen it: it caches trust decisions.)"
        return 0
    fi
    local was_there=0 rc=0
    if macos_hash_present; then was_there=1; fi
    say "CA trust: adding to the System keychain. macOS asks for your password unless you are root,"
    say "          then shows a dialog to change the trust settings: approve it."
    ${SUDO} /usr/bin/security add-trusted-cert -d -r trustRoot \
        -k /Library/Keychains/System.keychain "${CERT_FILE}" </dev/null || rc=$?
    # Read the write back as a TRUST evaluation, not presence: see macos_trusted. A profile or MDM
    # policy can also undo the write, and a return code alone would not show either.
    if macos_hash_present && macos_trusted; then
        say "CA trust: installed and trusted. Quit and reopen Chrome for it to take effect."
        return 0
    fi
    # Half done: in the keychain, not trusted. Take out what this run added, so that no later run
    # (or person) reads the certificate's presence as trust.
    if [ "${was_there}" = 0 ] && macos_hash_present; then
        ${SUDO} /usr/bin/security delete-certificate -Z "${ACTUAL_FP}" \
            /Library/Keychains/System.keychain </dev/null >/dev/null 2>&1 || true
    fi
    die "the certificate is NOT trusted (security add-trusted-cert exit ${rc}). The usual cause: the macOS
dialog for the trust settings was cancelled, or this Terminal is not on the Mac's own desktop (an SSH
session cannot show it). Run the script again in Terminal on the Mac and approve the dialog. If this
Mac is managed, an MDM configuration profile may control the trust store: ask IT."
}

macos_uninstall() {
    if ! macos_hash_present; then
        say "CA trust: not in the System keychain, nothing to remove."
        return 0
    fi
    say "CA trust: removing from the System keychain. macOS asks for your password unless you are root."
    # -t: remove the certificate's trust settings too (without it they stay behind: Apple
    # SecurityTool/macOS/keychain_delete.c removes trust settings only with -t).
    ${SUDO} /usr/bin/security delete-certificate -t -Z "${ACTUAL_FP}" \
        /Library/Keychains/System.keychain </dev/null
    if macos_hash_present; then
        die "the certificate is still in the System keychain after removing it."
    fi
    say "CA trust: removed. Quit and reopen Chrome."
}

linux_refresh() {
    if command -v update-ca-certificates >/dev/null 2>&1; then
        ${SUDO} update-ca-certificates >/dev/null </dev/null
    elif command -v update-ca-trust >/dev/null 2>&1; then
        ${SUDO} update-ca-trust extract </dev/null
    else
        die "neither update-ca-certificates (Debian/Ubuntu) nor update-ca-trust (RHEL/Fedora) is present, so this script cannot refresh the system trust store on this distribution. Install the certificate by hand."
    fi
}

linux_nss() {
    # Chrome and Chromium on Linux read ~/.pki/nssdb, NOT the system store.
    # Handled only when certutil is present: it ships in libnss3-tools, and
    # installing packages is not this script's business.
    command -v certutil >/dev/null 2>&1 || {
        say "NOTE: certutil is not installed, so Chrome's own trust store was not updated."
        say "      Chrome and Chromium on Linux read ~/.pki/nssdb rather than the system store."
        say "      Install libnss3-tools (or nss-tools) and re-run this script to cover them."
        return 0
    }
    mkdir -p "${HOME}/.pki/nssdb"
    [ -f "${HOME}/.pki/nssdb/cert9.db" ] || certutil -d "sql:${HOME}/.pki/nssdb" -N --empty-password >/dev/null 2>&1 </dev/null || true
    if [ "$1" = "install" ]; then
        certutil -d "sql:${HOME}/.pki/nssdb" -D -n "${CERT_NAME}" >/dev/null 2>&1 </dev/null || true
        certutil -d "sql:${HOME}/.pki/nssdb" -A -t "C,," -n "${CERT_NAME}" -i "${CERT_FILE}" </dev/null
        say "CA trust: added to Chrome's own trust store (~/.pki/nssdb)."
    else
        certutil -d "sql:${HOME}/.pki/nssdb" -D -n "${CERT_NAME}" >/dev/null 2>&1 </dev/null || true
        say "CA trust: removed from Chrome's own trust store (~/.pki/nssdb)."
    fi
}

linux_install() {
    if linux_anchor_present; then
        say "CA trust: already at ${LINUX_ANCHOR}, nothing to do for the system store."
    else
        say "CA trust: installing to ${LINUX_ANCHOR}. Your password may be requested."
        ${SUDO} install -m 0644 "${CERT_FILE}" "${LINUX_ANCHOR}" </dev/null
        linux_refresh
        say "CA trust: installed into the system trust store."
    fi
    linux_nss install
}

linux_uninstall() {
    if [ -f "${LINUX_ANCHOR}" ]; then
        say "CA trust: removing ${LINUX_ANCHOR}. Your password may be requested."
        ${SUDO} rm -f "${LINUX_ANCHOR}" </dev/null
        linux_refresh
        say "CA trust: removed from the system trust store."
    else
        say "CA trust: not at ${LINUX_ANCHOR}, nothing to remove from the system store."
    fi
    linux_nss uninstall
}

# NOT `[ cond ] && install || uninstall`: under `set -e` that idiom runs the
# UNINSTALL branch whenever the install branch returns non-zero, which is the
# opposite of what a failed install should do.
ca_install() {
    case "${OS}" in
        Darwin) macos_install ;;
        Linux)  linux_install ;;
    esac
    # Drop sudo's cached password: the downloaded step and the sign-in run next, in this terminal.
    if [ -n "${SUDO}" ]; then sudo -k </dev/null || true; fi
}

ca_uninstall() {
    case "${OS}" in
        Darwin) macos_uninstall ;;
        Linux)  linux_uninstall ;;
    esac
}

# ==========================================================================
# Part 2: the step CLI. Never under sudo: under sudo, HOME is still the
# person's on macOS, so every file would be made root-owned in their home,
# and later step commands run as them would fail on them.
# ==========================================================================
step_as_sudo() {
    [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]
}

# The first line of `step version`, read whole before it is looked at: a `| grep -q` that
# stops reading early can kill the writer with SIGPIPE, and under pipefail that reads as a
# failure.
step_version_line() {
    local v=""
    v="$("$1" version 2>/dev/null </dev/null)" || true
    printf '%s\n' "${v%%$'\n'*}"
}

is_smallstep() {
    case "$(step_version_line "$1")" in
        "Smallstep CLI/"*) return 0 ;;
    esac
    return 1
}

# STEP = the step to use, or empty. A `step` on PATH first (Homebrew's, or ours
# from an earlier run); then ours in STEP_BIN_DIR when PATH does not have it yet.
# OUR copy (STEP_BIN_DIR/step, from an earlier run) is used only when it is the pinned version:
# when the pin moves (a security fix), the next run installs the new one; a copy that does not
# run at all is replaced too. Any other step on PATH (Homebrew's) is the person's, used as it is unless it is too old.
find_step() {
    STEP=""
    STEP_TOO_OLD=""
    local on_path=""
    on_path="$(command -v step 2>/dev/null)" || on_path=""
    if [ -n "${on_path}" ] && [ "${on_path}" != "${STEP_BIN_DIR}/step" ]; then
        is_smallstep "${on_path}" \
            || die "the program named step at ${on_path} is not the smallstep CLI (\`step version\` does not say \"Smallstep CLI\"). Remove or rename it, then run this script again."
        # `step ssh login --comment` came with step 0.26.2: an older one is left alone, and ours
        # goes beside it.
        if grep -q -e '--comment' <<<"$("${on_path}" ssh login --help </dev/null 2>/dev/null)"; then
            STEP="${on_path}"
            return 0
        fi
        STEP_TOO_OLD="${on_path}"
    fi
    if [ -x "${STEP_BIN_DIR}/step" ] && is_pinned_step "${STEP_BIN_DIR}/step"; then
        STEP="${STEP_BIN_DIR}/step"
    fi
}

is_pinned_step() {
    case "$(step_version_line "$1")" in
        "Smallstep CLI/${STEP_VERSION} "*) return 0 ;;
    esac
    return 1
}

# Prints "<archive name> <sha256>" for this machine, or fails.
step_asset() {
    local os arch
    case "${OS}" in
        Darwin) os="darwin" ;;
        Linux)  os="linux" ;;
        *) return 1 ;;
    esac
    arch="$(uname -m)"
    # A Terminal under Rosetta says x86_64 on an Apple Silicon Mac; the arm64 build is the right one.
    if [ "${OS}" = "Darwin" ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = "1" ]; then
        arch="arm64"
    fi
    case "${os}/${arch}" in
        darwin/arm64)          printf '%s %s\n' "step_darwin_${STEP_VERSION}_arm64.tar.gz" "${STEP_SHA256_DARWIN_ARM64}" ;;
        darwin/x86_64)         printf '%s %s\n' "step_darwin_${STEP_VERSION}_amd64.tar.gz" "${STEP_SHA256_DARWIN_AMD64}" ;;
        linux/aarch64|linux/arm64) printf '%s %s\n' "step_linux_${STEP_VERSION}_arm64.tar.gz" "${STEP_SHA256_LINUX_ARM64}" ;;
        linux/x86_64)          printf '%s %s\n' "step_linux_${STEP_VERSION}_amd64.tar.gz" "${STEP_SHA256_LINUX_AMD64}" ;;
        *) return 1 ;;
    esac
}

sha256_of() {
    openssl dgst -sha256 "$1" | awk '{print $NF}' | tr '[:upper:]' '[:lower:]'
}

step_install() {
    local asset_line asset sum file got
    asset_line="$(step_asset)" \
        || die "there is no pinned step build for $(uname -s) $(uname -m). Install step yourself (https://smallstep.com/docs/step-cli/installation), then run this script again with --step."
    asset="${asset_line%% *}"
    sum="${asset_line##* }"
    file="${TMPDIR_SELF}/${asset}"
    command -v curl >/dev/null 2>&1 || die "curl is not installed, so step cannot be downloaded."
    say "step: downloading ${asset} from ${STEP_RELEASE_URL}/"
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "${file}" "${STEP_RELEASE_URL}/${asset}" </dev/null \
        || die "the download of ${STEP_RELEASE_URL}/${asset} failed. Nothing was installed."
    got="$(sha256_of "${file}")"
    if [ "${got}" != "${sum}" ]; then
        die "SHA-256 MISMATCH for ${asset}: refusing to install it.
  this script pins : ${sum}
  the download     : ${got}
Nothing was installed. Run the script again later; if it still mismatches, tell whoever gave you the link."
    fi
    say "step: SHA-256 matches the pin (${sum})."
    tar -xzf "${file}" -C "${TMPDIR_SELF:?}" "step_${STEP_VERSION}/bin/step" </dev/null \
        || die "could not unpack step from ${asset}. Nothing was installed."
    # The unpacked file must run, and be the pinned version, BEFORE it goes in place: a file that
    # does not run must not be left on PATH.
    local unpacked="${TMPDIR_SELF}/step_${STEP_VERSION}/bin/step" version
    version="$(step_version_line "${unpacked}")"
    case "${version}" in
        "Smallstep CLI/${STEP_VERSION} "*) ;;
        *) die "the unpacked step answered \`step version\` with \"${version}\", not Smallstep CLI/${STEP_VERSION}. Nothing was installed." ;;
    esac
    mkdir -p "${STEP_BIN_DIR}"
    install -m 0755 "${unpacked}" "${STEP_BIN_DIR}/step"
    STEP="${STEP_BIN_DIR}/step"
    # Read it back: the installed file is the pinned version.
    is_pinned_step "${STEP}" || die "${STEP} does not answer Smallstep CLI/${STEP_VERSION} after the install."
    say "step: installed ${STEP} (${version})."
}

# The login file of the person's shell that PATH goes in, or empty when the
# shell is not one this script knows.
path_rc_file() {
    case "$(basename "${SHELL:-}")" in
        zsh)  printf '%s\n' "${ZDOTDIR:-${HOME}}/.zprofile" ;;
        bash)
            # bash reads only the FIRST of these that exists: a new ~/.bash_profile would stop
            # an existing ~/.profile from being read at all.
            local f
            for f in "${HOME}/.bash_profile" "${HOME}/.bash_login" "${HOME}/.profile"; do
                if [ -f "${f}" ]; then printf '%s\n' "${f}"; return 0; fi
            done
            if [ "${OS}" = "Darwin" ]; then printf '%s\n' "${HOME}/.bash_profile"; else printf '%s\n' "${HOME}/.profile"; fi
            ;;
        *) printf '\n' ;;
    esac
}

on_path() {
    case ":${PATH}:" in *":${STEP_BIN_DIR}:"*) return 0 ;; esac
    return 1
}

# shellcheck disable=SC2016  # the line is written with a literal $HOME and $PATH on purpose
PATH_LINE='export PATH="$HOME/.local/bin:$PATH"'

path_fix() {
    on_path && return 0
    local rc
    rc="$(path_rc_file)"
    if [ -z "${rc}" ]; then
        say "NOTE: your shell (${SHELL:-unknown}) is not zsh or bash, so PATH was not changed."
        say "      Add ${STEP_BIN_DIR} to PATH in your shell's settings."
    elif [ -f "${rc}" ] && grep -qF "${PATH_MARK}" "${rc}"; then
        :   # an earlier run added it; this terminal started before that, or did not read it
    else
        printf '\n%s  %s\n' "${PATH_LINE}" "${PATH_MARK}" >> "${rc}"
        say "step: added ${STEP_BIN_DIR} to PATH in ${rc} (new terminals)."
    fi
    say "      For THIS terminal, run:  export PATH=\"${STEP_BIN_DIR}:\$PATH\""
}

# ==========================================================================
# Part 3: step's settings: its default CA URL and root, in the person's own
# step directory (`step path`, ~/.step unless STEPPATH says otherwise). step
# checks the TLS of the CA against the ONE root file it is given, never the
# OS store, so part 1 does not reach it.
# ==========================================================================
step_files() {
    if [ -n "${STEP}" ]; then
        STEP_DIR="$("${STEP}" path </dev/null)"
    else
        STEP_DIR="${STEPPATH:-${HOME}/.step}"   # step's own default, for a plan before it is installed
    fi
    # Only an absolute path: a program named `step` that is not the smallstep CLI
    # (or an empty answer) must not make us write under the current directory or /.
    case "${STEP_DIR}" in
        /?*) ;;
        *) die "\`step path\` did not answer an absolute directory, so this \`step\` is not the smallstep CLI; nothing written for step." ;;
    esac
    STEP_ROOT="${STEP_DIR}/certs/telimatic-internal-root-ca.crt"
    STEP_DEFAULTS="${STEP_DIR}/config/defaults.json"
}

step_ours() {
    [ -f "${STEP_DEFAULTS}" ] \
        && grep -qE "\"ca-url\"[[:space:]]*:[[:space:]]*\"${STEP_CA_URL}\"" "${STEP_DEFAULTS}"
}

step_config_done() {
    step_ours && [ -f "${STEP_ROOT}" ] && cmp -s "${CERT_FILE}" "${STEP_ROOT}"
}

step_config() {
    step_files
    if step_config_done; then
        say "step settings: already point at ${STEP_CA_URL}, nothing to do."
        return 0
    fi
    mkdir -p "${STEP_DIR}/certs" "${STEP_DIR}/config"
    # The root goes in its own file name, which no other CA's settings use.
    install -m 0644 "${CERT_FILE}" "${STEP_ROOT}"
    if [ -f "${STEP_DEFAULTS}" ] && ! step_ours; then
        say "NOTE: ${STEP_DEFAULTS} already points step at another CA; it is left as it is."
        say "      Use --ca-url ${STEP_CA_URL} --root ${STEP_ROOT} on each step command instead."
        STEP_OTHER_CA=1
        return 0
    fi
    # Our file, with keys of the person's own beside ours: keep a copy before we replace it.
    if [ -f "${STEP_DEFAULTS}" ] && [ "$(grep -oE '"[A-Za-z_-]+"[[:space:]]*:' "${STEP_DEFAULTS}" | wc -l)" -gt 2 ]; then
        cp "${STEP_DEFAULTS}" "${STEP_DEFAULTS}.bak"
        say "NOTE: ${STEP_DEFAULTS} had more settings than ours; the old file is kept as ${STEP_DEFAULTS}.bak."
    fi
    printf '{\n  "ca-url": "%s",\n  "root": "%s"\n}\n' "${STEP_CA_URL}" "${STEP_ROOT}" > "${STEP_DEFAULTS}"
    say "step settings: written to ${STEP_DEFAULTS} (CA ${STEP_CA_URL}, root ${STEP_ROOT})."
}

step_unconfig() {
    find_step
    step_files   # with no usable step, step's own default directory (STEPPATH, else ~/.step)
    if step_ours; then
        rm -f "${STEP_DEFAULTS}" "${STEP_ROOT}"
        say "step settings: removed (${STEP_CA_URL})."
    else
        say "step settings: not ours, nothing to remove."
    fi
    if [ -e "${STEP_BIN_DIR}/step" ]; then
        say "NOTE: step itself stays at ${STEP_BIN_DIR}/step. To remove it too: rm ${STEP_BIN_DIR}/step"
        say "      and delete the line ending \"${PATH_MARK}\" in your shell's login file."
    fi
}

# ==========================================================================
# Part 4: SSH host trust: one @cert-authority line (HOST_CA_LINE, above) in the
# person's own ~/.ssh/known_hosts, under a comment line that says where it came
# from. No sudo. --uninstall takes out exactly those two lines.
# ==========================================================================
known_hosts_file() {
    KNOWN_HOSTS="${HOME}/.ssh/known_hosts"
}

host_ca_present() {
    [ -f "${KNOWN_HOSTS}" ] && grep -qxF -- "${HOST_CA_LINE}" "${KNOWN_HOSTS}"
}

# The key's fingerprint, to compare out of band (the comment above HOST_CA_KEY has it).
# Empty when ssh-keygen is not installed.
host_ca_fingerprint() {
    command -v ssh-keygen >/dev/null 2>&1 || return 0
    printf '%s\n' "${HOST_CA_KEY}" > "${TMPDIR_SELF:?}/host-ca.pub"
    ssh-keygen -l -f "${TMPDIR_SELF:?}/host-ca.pub" </dev/null 2>/dev/null | awk '{print $2}'
}

host_ca_install() {
    known_hosts_file
    stale_copy_check "${KNOWN_HOSTS}"
    if host_ca_present; then
        say "SSH host CA: already in ${KNOWN_HOSTS}, nothing to do."
        return 0
    fi
    if [ ! -d "${HOME}/.ssh" ]; then
        mkdir -m 0700 "${HOME}/.ssh"
    fi
    # A last line with no newline would have our comment line joined onto it.
    if [ -s "${KNOWN_HOSTS}" ] && [ -n "$(tail -c 1 "${KNOWN_HOSTS}")" ]; then
        printf '\n' >> "${KNOWN_HOSTS}"
    fi
    printf '%s\n%s\n' "${HOST_CA_MARK}" "${HOST_CA_LINE}" >> "${KNOWN_HOSTS}"
    host_ca_present || die "the SSH host CA line is not in ${KNOWN_HOSTS} after it was written."
    say "SSH host CA: added to ${KNOWN_HOSTS} (*.telimatic.internal)."
}

host_ca_uninstall() {
    known_hosts_file
    stale_copy_check "${KNOWN_HOSTS}"
    if [ ! -f "${KNOWN_HOSTS}" ] || ! grep -qxF -e "${HOST_CA_MARK}" -e "${HOST_CA_LINE}" "${KNOWN_HOSTS}"; then
        say "SSH host CA: not in ${KNOWN_HOSTS}, nothing to remove."
        return 0
    fi
    local kept="" rc=0
    kept="$(mktemp "${TMPDIR_SELF:?}/known_hosts.XXXXXX")" || die "mktemp made no file in ${TMPDIR_SELF}."
    [ -f "${kept}" ] || die "mktemp made no file in ${TMPDIR_SELF}."
    grep -vxF -e "${HOST_CA_MARK}" -e "${HOST_CA_LINE}" "${KNOWN_HOSTS}" > "${kept}" || rc=$?
    # grep exits 1 when no line is left (the file held only our two lines): that is fine.
    [ "${rc}" -le 1 ] || die "could not read ${KNOWN_HOSTS} (grep exit ${rc}); nothing was changed."
    write_through_copy "${KNOWN_HOSTS}" "${kept}"
    if grep -qxF -e "${HOST_CA_MARK}" -e "${HOST_CA_LINE}" "${KNOWN_HOSTS}"; then
        die "the SSH host CA line is still in ${KNOWN_HOSTS} after it was removed."
    fi
    say "SSH host CA: removed from ${KNOWN_HOSTS}."
}


# Our file (SSH_CONFIG_LINES, above) and the block in ~/.ssh/config that reads it. "Done" means that
# our file has the lines, and that ~/.ssh/config STARTS with the block: further down it would lose
# to a value read before it. (The path is written out: `~` in an Include is the home directory of the
# password database, and this script writes to $HOME.)
ssh_config_file() {
    SSH_CONFIG="${HOME}/.ssh/config"
    SSH_OURS="${HOME}/.ssh/telimatic_config"
    SSH_CONFIG_BLOCK="${SSH_CONFIG_BEGIN}
Include \"${SSH_OURS}\"
${SSH_CONFIG_END}"
}

ssh_config_on_top() {
    [ -f "${SSH_CONFIG}" ] && [ "$(head -n 3 "${SSH_CONFIG}")" = "${SSH_CONFIG_BLOCK}" ]
}

ssh_ours_is_ours() {
    [ -f "${SSH_OURS}" ] && [ "$(head -n 1 "${SSH_OURS}")" = "${SSH_OURS_MARK}" ]
}

# Sets SSH_CONFIG_LINES to today's lines. The username that an earlier run wrote stays, unless this run
# knows a newer one.
ssh_config_today() {
    [ -z "${SSH_CONFIG_USER_KNOWN:-}" ] || return 0
    local user=""
    user="$(ssh_config_user_line)"
    if [ -n "${user}" ]; then
        ssh_config_lines "${user}" "$(ssh_config_our_lines | sed -n 's/^Match host [^ ]* user \([^ ]*\) exec .*/\1/p')" \
            "$(ssh_config_our_lines | awk -v h="${SSH_CONFIG_SHORT}" 'index($0, h) == 1 { print substr($0, length(h) + 1); exit }')"
    else
        ssh_config_lines
    fi
}

# Lines of an older script that hold a username. A run leaves them as they are until its sign-in has worked
# (ssh_config_signed_in then writes today's lines): a sign-in that fails takes nothing away.
ssh_config_older() {
    [ -z "${SSH_CONFIG_USER_KNOWN:-}" ] && [ -n "$(ssh_config_user_line)" ] || return 1
    ssh_config_today
    [ "$(ssh_config_our_lines)" != "${SSH_CONFIG_LINES}" ]
}

ssh_config_done() {
    ssh_config_today
    ssh_config_on_top && ssh_ours_is_ours && [ "$(cat "${SSH_OURS}")" = "${SSH_CONFIG_LINES}" ]
}

# Our lines as they are now: in our file, or in the block itself when an older run wrote them there.
# And the username in them, or empty.
ssh_config_our_lines() {
    local old=""
    if [ -f "${SSH_CONFIG}" ]; then
        old="$(awk -v b="${SSH_CONFIG_BEGIN}" -v e="${SSH_CONFIG_END}" '
            $0 == b { on = 1 } $0 == e { on = 0 }
            on' "${SSH_CONFIG}")"
    fi
    case "${old}" in
        *"${SSH_CONFIG_STRICT}"*) printf '%s\n' "${old}" ;;
        *) if ssh_ours_is_ours; then cat "${SSH_OURS}"; fi ;;
    esac
}

ssh_config_user_line() {
    ssh_config_our_lines | awk '$1 == "User" && !seen { print $2; seen = 1 }'
}

# What the person's OWN config (without our block) says for our names, one line for each:
#   user NAME, agent PATH   only where it differs from ssh's own default
#   short PATTERN           a name under .oci or .aws that the person has already, so it is not ours to
#                           take: in the config or in known_hosts, and not known there as our server
#                           (<name>.telimatic.internal). "Host *.oci" alone, with no HostName, is no such name.
# ssh itself answers: with -v it names each file it reads (so an Include counts), and -G prints what it
# would use and connects nowhere. The names: every Host and Match pattern of those files, and known_hosts.
ssh_config_own() {
    [ -f "${SSH_CONFIG}" ] && command -v ssh >/dev/null 2>&1 || return 0
    local own="${TMPDIR_SELF:?}/ssh_config_own" names="${TMPDIR_SELF:?}/ssh_names" name="" default="" f="" got=""
    ssh_config_rewrite "${own}" none
    default="$(ssh -G -F /dev/null host.telimatic.internal </dev/null 2>/dev/null | awk '$1 == "user" || $1 == "identityagent"')"
    {
        printf 'host.telimatic.internal\n'
        ssh -v -G -F "${own}" host.telimatic.internal </dev/null 2>&1 | tr -d '\r' |
            sed -n 's/^debug1: Reading configuration data //p' | sort -u |
            while IFS= read -r f; do
                [ -r "${f}" ] || continue
                awk 'tolower($1) == "host" || tolower($1) == "match" {
                         for (i = 2; i <= NF; i++) { n = split($i, p, ","); for (j = 1; j <= n; j++) print p[j] }
                     }' "${f}"
            done
        [ ! -f "${KNOWN_HOSTS}" ] || awk '$1 !~ /^[@#|]/ { n = split($1, p, ","); for (j = 1; j <= n; j++) print p[j] }' "${KNOWN_HOSTS}"
    } | tr -d '"[]!' | sed -e 's/:[0-9]*$//' | sort -u > "${names}"
    { sed 's/[*?]/x/g' "${names}" | grep -E '^[A-Za-z0-9.-]+[.]telimatic[.]internal$' | sort -u | head -n 100 || true; } |
        while IFS= read -r name; do
            ssh -G -F "${own}" "${name}" </dev/null 2>/dev/null | awk '$1 == "user" || $1 == "identityagent"' || true
        done | { grep -vxF -e "${default:-none}" -e "identityagent SSH_AUTH_SOCK" || true; } | sed 's/^identityagent /agent /' | sort -u
    { grep -E '^[A-Za-z0-9.*?-]+[.](oci|aws)$' "${names}" | head -n 500 || true; } |
        while IFS= read -r name; do
            f="$(tr '*?[:upper:]' 'xx[:lower:]' <<<"${name}")"
            got="$(ssh -G -F "${own}" "${f}" </dev/null 2>/dev/null | awk '$1 == "hostname" { print $2; exit }')" || true
            case "${got}" in ""|"${f}.telimatic.internal") continue ;; esac
            if [ "${got}" = "${f}" ]; then
                case "${name}" in "*.oci"|"*.aws"|"*.*.oci"|"*.*.aws") continue ;; esac
                if grep -qixF -- "${f}.telimatic.internal" "${names}"; then continue; fi
            fi
            printf 'short %s\n' "${name}"
        done
}

# After the sign-in: the lines for the short names, the username and the agent go into our file.
ssh_config_signed_in() {
    ssh_config_file
    known_hosts_file
    OWN_SETTINGS="$(ssh_config_own)"
    # The name that ssh uses when none is typed: ssh says it, and any unusual letter becomes "?".
    local me=""
    me="$(ssh -G -F /dev/null host.telimatic.internal </dev/null 2>/dev/null | sed -n 's/^user //p' | sed 's/[^A-Za-z0-9._-]/?/g')" || true
    case "${me}" in ""|"${LOGIN_USER}") me="${LOGIN_USER}" ;; *) me="${me},${LOGIN_USER}" ;; esac
    ssh_config_lines "${LOGIN_USER}" "${me}" "$(sed -n 's/^short / !/p' <<<"${OWN_SETTINGS}" | tr -d '\n')"
    SSH_CONFIG_USER_KNOWN=1
    if [ -e "${SSH_CONFIG}" ] && [ ! -w "${SSH_CONFIG}" ]; then
        ssh_config_install      # it prints the block to add by hand
    else
        ssh_config_install >/dev/null
    fi
    # ssh says whether it follows the lines: it runs `exec` with the person's own shell.
    if [ "$(ssh_would_use host.telimatic.internal user)" = "${LOGIN_USER}" ]; then SSH_FOLLOWS=1; fi
}

# One setting that ssh would use for a name. Connects nowhere.
ssh_would_use() {
    ssh -G "$1" </dev/null 2>/dev/null | awk -v k="$2" '$1 == k && !seen { print $2; seen = 1 }' || true
}

# How many of our marker lines the file holds: "0 0" (none), "1 1" (one block), else broken.
ssh_config_markers() {
    local b=0 e=0
    if [ -f "${SSH_CONFIG}" ]; then
        b="$(grep -cxF -- "${SSH_CONFIG_BEGIN}" "${SSH_CONFIG}")" || true
        e="$(grep -cxF -- "${SSH_CONFIG_END}" "${SSH_CONFIG}")" || true
    fi
    printf '%s %s\n' "${b}" "${e}"
}

# Writes the file with our block taken out to $1, and with the block on top when $2 is "top".
ssh_config_rewrite() {
    local out="$1" where="$2" markers=""
    markers="$(ssh_config_markers)"
    case "${markers}" in
        "0 0") ;;
        "1 1")
            # The end line must come after the start line, or awk below would drop the rest of the file.
            [ "$(grep -nxF -- "${SSH_CONFIG_BEGIN}" "${SSH_CONFIG}" | cut -d: -f1)" -lt \
              "$(grep -nxF -- "${SSH_CONFIG_END}" "${SSH_CONFIG}" | cut -d: -f1)" ] ||
                die "${SSH_CONFIG} holds a broken telimatic-setup block (its end line comes first). Fix it by hand: delete the lines \"${SSH_CONFIG_BEGIN}\" and \"${SSH_CONFIG_END}\" and what is between them, then run the script again." ;;
        *) die "${SSH_CONFIG} holds a broken telimatic-setup block (${markers% *} start and ${markers#* } end lines). Fix it by hand: delete the lines from \"${SSH_CONFIG_BEGIN}\" to \"${SSH_CONFIG_END}\", then run the script again." ;;
    esac
    : > "${out}"
    if [ "${where}" = "top" ]; then
        printf '%s\n' "${SSH_CONFIG_BLOCK}" >> "${out}"
    fi
    if [ -f "${SSH_CONFIG}" ]; then
        # Every line but ours, in order. A last line with no newline gets one.
        awk -v b="${SSH_CONFIG_BEGIN}" -v e="${SSH_CONFIG_END}" '
            $0 == b { skip = 1; next }
            skip && $0 == e { skip = 0; next }
            !skip { print }' "${SSH_CONFIG}" >> "${out}"
    fi
}

# A copy left by an earlier run that was cut while it wrote FILE: stop, and name it. A new run
# must not copy over it (the copy is the person's file as it was).
stale_copy_check() {
    local f="$1"
    if [ -e "${f}.telimatic-setup.bak" ]; then
        die "an earlier run was cut while it wrote ${f}. Your file as it was is ${f}.telimatic-setup.bak: compare the two, put back what you need, delete the .telimatic-setup.bak copy, then run the script again. Nothing was changed."
    fi
}

# Writes FILE from NEW through a copy, keeping FILE's owner and mode (cat, not mv): the copy
# stays beside it until the write is done, so a cut write loses nothing (stale_copy_check
# finds it on the next run). A write that fails with FILE unchanged removes the copy again.
write_through_copy() {
    local f="$1" new="$2"
    cp -p "${f}" "${f}.telimatic-setup.bak" || die "could not make a copy of ${f}; nothing was changed."
    if ! cat "${new}" > "${f}"; then
        if cmp -s "${f}" "${f}.telimatic-setup.bak"; then
            rm -f "${f}.telimatic-setup.bak"
            die "could not write ${f}; nothing was changed."
        fi
        die "could not write ${f}. Your file as it was is ${f}.telimatic-setup.bak: put it back by hand."
    fi
    rm -f "${f}.telimatic-setup.bak"
}

# Puts $1 in place as ~/.ssh/config (write_through_copy), or makes a new file, mode 0600.
ssh_config_write() {
    local new="$1"
    if [ -f "${SSH_CONFIG}" ]; then
        write_through_copy "${SSH_CONFIG}" "${new}"
    else
        ( umask 077 && cat "${new}" > "${SSH_CONFIG}" )
    fi
}

# Writes our file in one step, mode 0600: ssh never reads half of it.
ssh_ours_write() {
    local new=""
    if [ -e "${SSH_OURS}" ] && ! ssh_ours_is_ours; then
        die "${SSH_OURS} is not a file of this script, so it was not changed. Give it another name, then run the script again."
    fi
    new="$(mktemp "${SSH_OURS}.XXXXXX")" || die "could not make a file in ${HOME}/.ssh."
    printf '%s\n' "${SSH_CONFIG_LINES}" > "${new}"
    mv -f "${new}" "${SSH_OURS}"
}

ssh_config_install() {
    ssh_config_file
    stale_copy_check "${SSH_CONFIG}"
    if ssh_config_done; then
        say "SSH config: ${SSH_CONFIG} already reads our settings (${SSH_OURS}) at the top, nothing to do."
        return 0
    fi
    local new="" by_hand=""
    if [ ! -d "${HOME}/.ssh" ]; then
        mkdir -m 0700 "${HOME}/.ssh"
    fi
    new="$(mktemp "${TMPDIR_SELF:?}/ssh_config.XXXXXX")" || die "mktemp made no file in ${TMPDIR_SELF}."
    [ -f "${new}" ] || die "mktemp made no file in ${TMPDIR_SELF}."
    if [ -e "${SSH_CONFIG}" ] && [ ! -w "${SSH_CONFIG}" ]; then
        by_hand=1
    else
        ssh_config_rewrite "${new}" top      # before our file: it stops on a broken block
    fi
    if ssh_config_older; then
        say "SSH config: the lines of an earlier run stay as they are. A sign-in that works replaces them."
        return 0
    fi
    ssh_ours_write
    if ! ssh_config_on_top; then
        if [ -n "${by_hand}" ]; then
            # A file this user may not write (a read-only link, as Nix home-manager makes): say what
            # to add, and go on to the sign-in.
            say "SSH config: ${SSH_CONFIG} is not writable, so it was NOT changed. Add these lines at its top yourself:"
            printf '%s\n' "${SSH_CONFIG_BLOCK}" | sed 's/^/    /'
            return 0
        fi
        ssh_config_write "${new}"
    fi
    ssh_config_done || die "${SSH_CONFIG} does not read ${SSH_OURS} at the top after it was written."
    say "SSH config: ${SSH_CONFIG} now reads ${SSH_OURS} at the top (strict host keys for *.telimatic.internal only)."
}

ssh_config_uninstall() {
    ssh_config_file
    stale_copy_check "${SSH_CONFIG}"
    if [ "$(ssh_config_markers)" = "0 0" ]; then
        say "SSH config: no telimatic-setup block in ${SSH_CONFIG}, nothing to remove."
        ssh_ours_remove
        return 0
    fi
    local new=""
    new="$(mktemp "${TMPDIR_SELF:?}/ssh_config.XXXXXX")" || die "mktemp made no file in ${TMPDIR_SELF}."
    [ -f "${new}" ] || die "mktemp made no file in ${TMPDIR_SELF}."
    ssh_config_rewrite "${new}" none
    ssh_config_write "${new}"
    [ "$(ssh_config_markers)" = "0 0" ] || die "the telimatic-setup block is still in ${SSH_CONFIG} after it was removed."
    say "SSH config: removed the telimatic-setup block from ${SSH_CONFIG}."
    ssh_ours_remove
}

ssh_ours_remove() {
    if ssh_ours_is_ours; then
        rm -f "${SSH_OURS}"
        say "SSH config: removed ${SSH_OURS}."
    fi
}

# What ssh itself will do for a *.telimatic.internal name: `ssh -G` prints the settings it
# would use, read from every config file, and connects nowhere. Prints "true" (refuse an
# unknown key), "ask", "false", ... or nothing when no ssh client is installed.
ssh_strict_effective() {
    command -v ssh >/dev/null 2>&1 || return 0
    # No "exit" in awk: it would leave while ssh still writes, and under pipefail the SIGPIPE
    # ssh then gets would be this function's exit code.
    ssh -G "${1:-host.telimatic.internal}" </dev/null 2>/dev/null | awk '$1 == "stricthostkeychecking" && !seen { print $2; seen = 1 }'
}

# The plain "Host" names in ~/.ssh/config (no * ? !) that ssh sends to a *.telimatic.internal
# HostName with a StrictHostKeyChecking other than yes, one per line. Our block cannot cover
# them: ssh matches "Host" against the name typed, not against HostName. An Include is not read.
ssh_alias_gaps() {
    ssh_config_file
    [ -f "${SSH_CONFIG}" ] || return 0
    command -v ssh >/dev/null 2>&1 || return 0
    local name="" out="" hn="" st=""
    while IFS= read -r name; do
        case "${name}" in ""|*.telimatic.internal) continue ;; esac
        out="$(ssh -G "${name}" </dev/null 2>/dev/null)" || continue
        hn="$(awk '$1 == "hostname" && !seen { print $2; seen = 1 }' <<<"${out}")"
        st="$(awk '$1 == "stricthostkeychecking" && !seen { print $2; seen = 1 }' <<<"${out}")"
        case "${hn}" in
            *.telimatic.internal) [ "${st}" = "true" ] || printf '%s\n' "${name}" ;;
        esac
    done < <(awk 'tolower($1) == "host" { for (i = 2; i <= NF; i++) if ($i !~ /[*?!]/) print $i }' "${SSH_CONFIG}" | sort -u)
}

# ==========================================================================
# --verify: check each part and change nothing. Exit 0 only when every part is
# in place. With --host, also log in to that host with ssh in batch mode (no
# question, no password), with strict host-key checking: the login works only
# when the host CA vouches for the host AND the CA signed you a certificate.
# ==========================================================================
verify_host() {
    local name="${VERIFY_HOST}" target="" out="" rc=0
    case "${name}" in *.telimatic.internal) ;; *) name="${name}.telimatic.internal" ;; esac
    target="${name}"
    [ -n "${LOGIN_USER}" ] && target="${LOGIN_USER}@${name}"
    out="$(ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=20 "${target}" true </dev/null 2>&1)" || rc=$?
    if [ "${rc}" -eq 0 ]; then
        say "  6. login         : ok, ssh ${target} logged in, and the host CA vouched for the host."
        return 0
    fi
    if grep -q 'Host key verification failed' <<<"${out}"; then
        say "  6. login         : FAILED: ssh did not accept the host key of ${name}."
        say "                     Check part 4, and that ~/.ssh/config sets no UserKnownHostsFile for it."
    elif grep -q 'Permission denied' <<<"${out}"; then
        say "  6. login         : FAILED: the host key is fine (the host CA vouched for it), but ${name}"
        say "                     refused the login. Check the username (--user), part 5, and that your"
        say "                     account may log in to this host."
    else
        say "  6. login         : FAILED (ssh exit ${rc}): $(printf '%s\n' "${out}" | tail -n 1)"
        say "                     Is WARP on? Is the host name right?"
    fi
    return 1
}

verify() {
    local bad=0
    if step_as_sudo; then
        die "run --verify as yourself, not under sudo: it reads your own step settings, known_hosts and SSH agent."
    fi
    if [ -n "${LOGIN_USER}" ]; then
        valid_user "${LOGIN_USER}" || die "\"${LOGIN_USER}\" is not a username (lower-case letters, digits, - and _ only)."
    fi
    say "Checking this machine (nothing is changed):"
    if ca_present; then
        say "  1. CA trust      : ok."
    else
        say "  1. CA trust      : MISSING. Run the script with no options (it needs sudo for this part)."
        bad=1
    fi
    find_step
    step_files
    if [ -n "${STEP}" ]; then
        say "  2. step          : ok, ${STEP} ($(step_version_line "${STEP}"))."
    else
        say "  2. step          : MISSING. Run the script with --step."
        bad=1
    fi
    if step_config_done; then
        say "  3. step settings : ok, ${STEP_DEFAULTS} points at ${STEP_CA_URL}."
        if [ -z "${STEP}" ]; then
            say "                     (the CA was not asked: step is missing, part 2)"
        elif "${STEP}" ca health >/dev/null 2>&1 </dev/null; then
            say "                     ${STEP_CA_URL} answers."
        else
            say "                     ${STEP_CA_URL} does NOT answer: turn on WARP (Cloudflare One)."
            bad=1
        fi
    else
        say "  3. step settings : MISSING. Run the script with --step."
        bad=1
    fi
    known_hosts_file
    if host_ca_present; then
        say "  4. SSH host CA   : ok, in ${KNOWN_HOSTS}."
    else
        say "  4. SSH host CA   : MISSING from ${KNOWN_HOSTS}. Run the script with --step."
        bad=1
    fi
    local strict=""
    strict="$(ssh_strict_effective "${VERIFY_HOST:+${VERIFY_HOST%.telimatic.internal}.telimatic.internal}")"
    if [ "${strict}" = "true" ]; then
        say "                     ok, ssh refuses an unknown host key for *.telimatic.internal (ssh -G)."
    elif [ -z "${strict}" ]; then
        say "                     CANNOT CHECK: ssh -G printed no StrictHostKeyChecking (no ssh client, or one too old)."
        bad=1
    else
        ssh_config_file
        say "                     NOT strict: ssh -G says StrictHostKeyChecking ${strict} for *.telimatic.internal."
        if ssh_config_done; then
            say "                     Our settings are at the top of ${SSH_CONFIG}, so ssh reads another file: it takes"
            say "                     ~/.ssh/config from the home directory in the password database, not from \$HOME."
        else
            say "                     Run the script with --step: it puts our settings at the top of ${SSH_CONFIG}."
        fi
        bad=1
    fi
    local alias=""
    while IFS= read -r alias; do
        [ -n "${alias}" ] || continue
        say "                     NOT strict for your alias ${alias}: it goes to a *.telimatic.internal host, and ssh"
        say "                     matches our settings only against the name you type. Add StrictHostKeyChecking yes"
        say "                     to your \"Host ${alias}\" block, or ssh to the full name."
        bad=1
    done <<<"$(ssh_alias_gaps)"
    if cert_read; then
        say "  5. sign-in       : ok, the key agent holds the certificate of \"${CERT_USER}\", valid until ${CERT_END}."
        [ -n "${LOGIN_USER}" ] || LOGIN_USER="${CERT_USER}"
    else
        say "  5. sign-in       : NO certificate in the key agent. One lasts 16 hours: run telimatic-login, or this"
        say "                     script again."
        bad=1
    fi
    if [ -n "${VERIFY_HOST}" ]; then
        verify_host || bad=1
    fi
    say ""
    if [ "${bad}" -eq 0 ]; then
        say "--verify: every part is in place."
        return 0
    fi
    say "--verify: some parts are missing or failed (above). Nothing was changed."
    return 1
}

# ==========================================================================
# Part 5: sign in. The principal rule is the CA's (services/ssh-ca/templates in the
# ansible repository): one certificate carries exactly one name, the person's username
# from the `users` list, never derived from the email. A request with no name gets that
# name, and this script reads it from the certificate. A request with another name is
# refused, and the refusal NAMES the right one ("... signs only the one principal <name>
# for this account").
# ==========================================================================
login_provisioner() {
    case "${LOGIN_USER}" in
        ext-*) printf 'google-outside\n' ;;
        *)     printf 'google\n' ;;
    esac
}

trim() {
    printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

login_check_input() {
    LOGIN_USER="$(trim "${LOGIN_USER}")"
    if [ -n "${LOGIN_USER}" ]; then
        valid_user "${LOGIN_USER}" || die "\"${LOGIN_USER}\" is not a username (lower-case letters, digits, - and _ only)."
    fi
    if [ -n "${EMAIL}" ]; then
        say "NOTE: --email is not needed any more: you choose your Google account in the browser."
        say ""
    fi
}

login_command() {
    printf 'step ssh login --provisioner %s%s --comment %s' "$(login_provisioner)" "${LOGIN_USER:+ --principal ${LOGIN_USER}}" "${CERT_COMMENT}"
}

# One sign-in. step's words go to the person and to LOGIN_OUT. Exit code: step's.
login_once() {
    local -a cmd
    cmd=("${STEP}" ssh login --provisioner "$(login_provisioner)" --comment "${CERT_COMMENT}")
    if [ -n "${LOGIN_USER}" ]; then cmd+=(--principal "${LOGIN_USER}"); fi
    LOGIN_OUT="${TMPDIR_SELF:?}/login.out"
    # The refusal that names the username is no error for the person: it stays in LOGIN_OUT only.
    # grep, not awk: mawk (Ubuntu's awk) holds the lines back until step ends, and step waits for the
    # browser with the address in them.
    if have_tty; then
        "${cmd[@]}" 2>&1 </dev/tty | tee "${LOGIN_OUT}" | login_filter
    else
        "${cmd[@]}" 2>&1 </dev/null | tee "${LOGIN_OUT}" | login_filter
    fi
}

login_filter() {
    grep --line-buffered -v -e 'signs only the one principal' -e 'Re-run with STEPDEBUG' || true
}

# The username in the CA's refusal, or empty.
login_told_user() {
    sed -nE 's/.*signs only the one principal ([a-z0-9_][a-z0-9_-]*) for this account.*/\1/p' "${LOGIN_OUT}" | head -n 1
}

# Reads our certificate back from the key agent: CERT_USER, CERT_END (local time), CERT_POS (how
# many keys the agent offers before it). Fails when the agent holds none.
cert_read() {
    local all="" text=""
    CERT_USER=""; CERT_END=""; CERT_POS=0
    all="$(ssh-add -L </dev/null 2>/dev/null)" || true
    printf '%s\n' "${all}" | awk -v c="${CERT_COMMENT}" '$1 ~ /-cert-v01@openssh[.]com$/ && $NF == c { l = $0 } END { if (l != "") print l }' > "${TMPDIR_SELF:?}/cert.pub"
    [ -s "${TMPDIR_SELF:?}/cert.pub" ] || return 1
    CERT_POS="$(printf '%s\n' "${all}" | awk -v c="${CERT_COMMENT}" '$1 ~ /-cert-v01@openssh[.]com$/ && $NF == c { n = NR - 1 } END { print n + 0 }')"
    text="$(ssh-keygen -L -f "${TMPDIR_SELF:?}/cert.pub" </dev/null 2>/dev/null)" || return 1
    CERT_USER="$(awk 'on { print $1; exit } $1 == "Principals:" { on = 1 }' <<<"${text}")"
    # It goes into a script and into the ssh config, so a certificate with any other name stops here.
    if [ -n "${CERT_USER}" ] && ! valid_user "${CERT_USER}"; then
        die "the certificate in your key agent names an unexpected username, so nothing was written with it. Say so in #engineering on Slack."
    fi
    CERT_END="$(awk '$1 == "Valid:" { print $NF; exit }' <<<"${text}" | tr 'T' ' ')"
    [ -n "${CERT_USER}" ]
}

# ~/.local/bin/telimatic-login: the same sign-in in one word, for the next day.
login_cmd_file() {
    LOGIN_CMD="${STEP_BIN_DIR}/telimatic-login"
}

login_cmd_install() {
    login_cmd_file
    if [ -e "${LOGIN_CMD}" ] && ! grep -qF -- "${LOGIN_CMD_MARK}" "${LOGIN_CMD}"; then
        say "NOTE: ${LOGIN_CMD} exists and is not ours, so it was not changed, and ssh gets no lines that need it."
        return 1
    fi
    mkdir -p "${STEP_BIN_DIR}"
    {
        printf '#!/usr/bin/env bash\n%s.\n' "${LOGIN_CMD_MARK}"
        printf 'STEP=%q\nPROVISIONER=%q\nLOGIN_USER=%q\nCOMMENT=%q\nCA_URL=%q\nCA_ROOT=%q\n' \
            "${STEP}" "$(login_provisioner)" "${LOGIN_USER}" "${CERT_COMMENT}" "${STEP_CA_URL}" "${STEP_ROOT}"
        declare -f agent_takes_certificate
        cat <<'CMD'
# telimatic-login          a new certificate when yours has ended (one lasts 16 hours); --force: now
# telimatic-login --auto   what ~/.ssh/config runs at each connection to one of our servers: exit 0 when
#                          the key agent holds a valid certificate, and only with a person at a
#                          terminal the browser for a new one. Else exit 1: ssh uses your own settings.
set -u
export LC_ALL=C
PATH="${PATH:+${PATH}:}/usr/bin:/bin:/usr/sbin:/sbin"     # a GUI program can start ssh with less
STATE="${HOME}/.cache/telimatic-login"

tell() { printf 'telimatic-login: %s\n' "$*" >&2; }

# A certificate of ours that has not ended (an agent can keep one that has).
held() {
    local line="" end="" now=""
    ssh-add -l </dev/null 2>/dev/null | grep -q " ${COMMENT} (.*-CERT)" || return 1
    now="$(date +%Y-%m-%dT%H:%M:%S)"
    while IFS= read -r line; do
        case "${line}" in *-cert-v01@openssh.com\ *" ${COMMENT}") ;; *) continue ;; esac
        end="$(ssh-keygen -L -f - <<<"${line}" 2>/dev/null | awk '$1 == "Valid:" { print $NF; exit }')"
        if [[ -n "${end}" && "${end}" > "${now}" ]]; then return 0; fi
    done <<<"$(ssh-add -L </dev/null 2>/dev/null)"
    return 1
}

# The command line of a process, and its parent. Linux has /proc, and maybe no ps; a Mac has ps.
args_of() { if [ -r "/proc/$1/cmdline" ]; then tr '\0' ' ' < "/proc/$1/cmdline"; else ps -o args= -p "$1"; fi 2>/dev/null; }
parent_of() { if [ -r "/proc/$1/status" ]; then awk '$1 == "PPid:" { print $2 }' "/proc/$1/status"; else ps -o ppid= -p "$1" | tr -d ' '; fi 2>/dev/null; }
started_of() { if [ -r "/proc/$1/stat" ]; then awk '{ print $22 }' "/proc/$1/stat"; else ps -o lstart= -p "$1"; fi 2>/dev/null; }

# Is a person at a terminal waiting for this ssh? Not when ssh's errors go to a file or a program
# (ansible, cron, a GUI program, VS Code), in a session on another computer (no browser there), or
# when the ssh command says BatchMode, or -G or -O (it logs in nowhere). The command for the server counts
# too (`ssh web1 ls -G` opens no browser): ps on a Mac prints the words with no quotes, so where the
# options end is not sure, and a wrong guess would open a browser where nobody waits.
person() {
    [ "${TELIMATIC_LOGIN_AUTO:-}" != no ] && [ "${GIT_TERMINAL_PROMPT:-1}" != 0 ] || return 1
    [ -t 2 ] && [ -z "${SSH_CONNECTION:-}" ] || return 1
    local p="${PPID}" args="" n=0
    while :; do
        args="$(args_of "${p}")" || return 1
        case "${args%% *}" in ssh|*/ssh) break ;; esac
        n=$((n + 1))
        [ "${n}" -lt 4 ] || return 1
        p="$(parent_of "${p}")"
        [ -n "${p}" ] || return 1
    done
    SSH_PID="${p}"
    local asks=' -[46AaCfgKkMNnqsTtVvXxYy]*(G|O ?[a-z]+)( |$)' batch='[Bb][Aa][Tt][Cc][Hh][Mm][Oo][Dd][Ee][ =]+[Yy]'
    [[ ! "${args}" =~ ${asks} && ! "${args}" =~ ${batch} ]]
}

ca_answers() {
    command -v curl >/dev/null 2>&1 &&
        curl -fsS -o /dev/null --connect-timeout 2 --max-time 2 --cacert "${CA_ROOT}" "${CA_URL}/health" </dev/null >/dev/null 2>&1
}

sign_in() { "${STEP}" ssh login --provisioner "${PROVISIONER}" --principal "${LOGIN_USER}" --comment "${COMMENT}" "$@"; }

# One sign-in at a time: the others wait for it. step itself gives up after 2 minutes.
lock() {
    local pid="" n=0
    until mkdir "${STATE}/lock" 2>/dev/null; do
        pid="$(cat "${STATE}/lock/pid" 2>/dev/null)"
        if [ -n "${pid}" ] && ! kill -0 "${pid}" 2>/dev/null; then rm -rf "${STATE:?}/lock"; continue; fi
        if [ "${n}" -ge 150 ]; then
            if [ -n "${pid}" ]; then
                tell "another ssh still holds the sign-in, so ssh goes on with your own settings. To sign in now: telimatic-login"
                return 1
            fi
            rm -rf "${STATE:?}/lock"
            n=0
            continue
        fi
        [ "${n}" -gt 0 ] || tell "another ssh is signing in; this one waits for it."
        sleep 1
        n=$((n + 1))
    done
    trap 'rm -rf "${STATE:?}/lock"' EXIT
    trap 'exit 130' INT TERM HUP
    echo "$$" > "${STATE}/lock/pid"
}

# No new try while the file "pause" says so: until the time in it, 1 minute after a refused sign-in; or,
# with "nobody" in it, until a certificate is there again, because nobody answered the browser (a
# program that runs ssh in a terminal at night must not open one again and again).
paused() {
    local t=""
    t="$(cat "${STATE}/pause" 2>/dev/null)"
    case "${t}" in nobody) return 0 ;; ""|*[!0-9]*) return 1 ;; esac
    [ "$(date +%s)" -lt "${t}" ]
}

auto() {
    if held; then
        [ ! -e "${STATE}/pause" ] || rm -f "${STATE}/pause"
        return 0
    fi
    person || return 1
    mkdir -p "${STATE}/asked" 2>/dev/null || return 1
    # ssh runs this in both of its readings of the file: the second time for the same ssh, it asks nothing
    # and says nothing (a sign-in that worked the first time is "held" above).
    local began="" mark="${STATE}/asked/${SSH_PID}"
    began="$(started_of "${SSH_PID}")"
    if [ -n "${began}" ] && [ "$(cat "${mark}" 2>/dev/null)" = "${began}" ]; then return 1; fi
    find "${STATE}/asked" -type f -mmin +60 -exec rm -f {} + 2>/dev/null
    [ -z "${began}" ] || echo "${began}" > "${mark}"
    if ! paused; then
        lock || return 1
        held && return 0
    fi
    if paused; then
        tell "the last sign-in did not work, so ssh goes on with your own settings. To try again now: telimatic-login"
        return 1
    fi
    if ! ca_answers; then
        tell "no valid certificate, and the login server does not answer (is WARP on?). ssh goes on with your own settings."
        return 1
    fi
    local start="" end=""
    start="$(date +%s)"
    TMPDIR_SELF="$(mktemp -d)" || return 1
    if ! agent_takes_certificate; then
        rm -rf "${TMPDIR_SELF:?}"
        echo "$((start + 60))" > "${STATE}/pause"
        tell "the key agent of this terminal cannot hold a certificate. Run the setup script again: it says what to do."
        return 1
    fi
    rm -rf "${TMPDIR_SELF:?}"
    tell "no valid certificate: a browser opens for the next one. Choose your Google account for our servers. (Ctrl-C stops. ssh <other name>@<server> does not ask.)"
    sign_in </dev/null >&2 || true
    if held; then
        rm -f "${STATE}/pause"
        return 0
    fi
    end="$(date +%s)"
    if [ "$((end - start))" -ge 110 ]; then     # step gives up after 2 minutes
        echo nobody > "${STATE}/pause"
        tell "nobody answered the browser. ssh goes on with your own settings, and opens no browser until you ran telimatic-login."
        return 1
    fi
    echo "$((end + 60))" > "${STATE}/pause"
    tell "the sign-in did not work. ssh goes on with your own settings. To try again: telimatic-login"
    return 1
}

if [ "${1:-}" = "--auto" ]; then
    auto
    exit
fi
if ! "${STEP}" ca health >/dev/null 2>&1; then
    echo "The login server does not answer. Turn on WARP (Cloudflare One), then run telimatic-login again."
    exit 1
fi
sign_in "$@" || exit
if ! held; then
    echo "Sign-in FAILED: the key agent of this terminal holds no certificate (SSH_AUTH_SOCK=${SSH_AUTH_SOCK:-empty})."
    echo "The 1Password agent cannot hold one. Run the setup script again: it says what to do."
    exit 1
fi
rm -f "${STATE}/pause"
CMD
    } > "${TMPDIR_SELF:?}/telimatic-login"
    install -m 0755 "${TMPDIR_SELF:?}/telimatic-login" "${LOGIN_CMD}"
}

login_cmd_uninstall() {
    login_cmd_file
    if [ -f "${LOGIN_CMD}" ] && grep -qF -- "${LOGIN_CMD_MARK}" "${LOGIN_CMD}"; then
        rm -f "${LOGIN_CMD}"
        rm -rf "${HOME:?}/.cache/telimatic-login"
        say "telimatic-login: removed."
    fi
}

# Can the key agent hold a certificate? A throw-away key and certificate go in and come out again,
# BEFORE the browser opens. 1Password's agent takes none. No ssh-keygen: not checked.
agent_takes_certificate() {
    local k="${TMPDIR_SELF:?}/agent-test" rc=1
    rm -f "${k}" "${k}.pub" "${k}-cert.pub"
    if ! ssh-keygen -q -t ecdsa -N '' -C telimatic-setup-test -f "${k}" </dev/null >/dev/null 2>&1 ||
       ! ssh-keygen -q -s "${k}" -I test -n test -V +5m "${k}.pub" </dev/null >/dev/null 2>&1; then
        return 0
    fi
    ssh-add -q -t 60 "${k}" </dev/null >/dev/null 2>&1 || true
    if grep -qF -- "$(cut -d' ' -f2 "${k}-cert.pub")" <<<"$(ssh-add -L </dev/null 2>/dev/null)"; then rc=0; fi
    ssh-add -q -d "${k}" </dev/null >/dev/null 2>&1 || true
    return "${rc}"
}

agent_help() {
    if [ "${OS}" = "Darwin" ]; then
        say "  Your Mac has an agent that can. In this terminal, run:"
        say "    export SSH_AUTH_SOCK=\"\$(launchctl getenv SSH_AUTH_SOCK)\""
        say "  then run this script again. For new terminals: take the line that sets SSH_AUTH_SOCK out of your"
        say "  shell's startup file (~/.zshrc). 1Password itself needs only its IdentityAgent line in ~/.ssh/config."
    else
        say "  Run eval \"\$(ssh-agent)\", then run this script again in the same terminal. The certificate is then"
        say "  only in this terminal: other terminals and VS Code need an agent that your desktop starts."
    fi
}

login_failed() {
    say ""
    say "Sign-in FAILED. What to do:"
    if grep -qiE 'people list|only for an account of the|is not allowed|not authorized|lacked necessary authorization' "${LOGIN_OUT}"; then
        say "  The Google account that you chose has no login on our servers."
        say "  - Do you have more than one Google account? Run this again and choose the one that ends in @telimatic.com."
        say "    (No list to choose from? Open the address above in a private browser window.)"
        say "  - It was the right account? Say in #engineering on Slack which address you used."
        say "  - You do not work at Telimatic? Run this again with --user ext-<your name>."
    elif grep -qiE 'ssh.?agent' "${LOGIN_OUT}"; then
        say "  The key agent of this terminal did not take the certificate (SSH_AUTH_SOCK=${SSH_AUTH_SOCK:-empty})."
        agent_help
    else
        say "  - Did the browser open? If not, open the address above by hand, on this same computer."
        say "  - Is WARP on? Then run this again. If it fails again, post the lines above in #engineering on Slack."
    fi
    say "  Your ssh works as it did before this sign-in."
    LOGIN_FAILED=1
}

login() {
    [ "${NO_LOGIN}" = 1 ] && return 0
    if [ -n "${STEP_OTHER_CA:-}" ]; then
        say "Sign-in: skipped, because step's settings point at another CA. With WARP on, run:"
        say "  $(login_command) --ca-url ${STEP_CA_URL} --root ${STEP_ROOT}"
        return 0
    fi
    if ! "${STEP}" ca health >/dev/null 2>&1 </dev/null; then
        say "Sign-in: ${STEP_CA_URL} does not answer. Turn on WARP (Cloudflare One), then run this script again."
        LOGIN_FAILED=1
        return 0
    fi
    if [ -z "${SSH_AUTH_SOCK:-}" ]; then
        say "Sign-in: no key agent in this terminal (SSH_AUTH_SOCK is empty)."
        agent_help
        LOGIN_FAILED=1
        return 0
    fi
    if ! agent_takes_certificate; then
        say "Sign-in: the key agent of this terminal cannot hold a certificate (SSH_AUTH_SOCK=${SSH_AUTH_SOCK})."
        say "  The 1Password agent is one that cannot."
        agent_help
        LOGIN_FAILED=1
        return 0
    fi
    # A name from an earlier run. (Without one, a login server of before 2026-12-23 refuses the first sign-in
    # and names it, and a second one follows. The server of today signs for the right name at once.)
    ssh_config_file
    if [ -z "${LOGIN_USER}" ]; then LOGIN_USER="$(ssh_config_user_line)"; fi
    say "Sign-in: a browser opens. Choose your Google account that ends in @telimatic.com."
    say "  No password for our servers exists, and you do not need to know your username there."
    local rc=0 told=""
    login_once || rc=$?
    if [ "${rc}" -ne 0 ]; then
        told="$(login_told_user)"
        if [ -n "${told}" ] && [ "${told}" != "${LOGIN_USER}" ]; then
            say ""
            say "The login server told us your username: \"${told}\". The browser opens ONE more time."
            say "Choose the same Google account again."
            LOGIN_USER="${told}"
            rc=0
            login_once || rc=$?
        fi
    fi
    if [ "${rc}" -ne 0 ]; then
        login_failed
        return 0
    fi
    # Read it back: the agent must now hold the certificate, and the certificate says who we are.
    if ! cert_read; then
        login_failed
        return 0
    fi
    LOGIN_USER="${CERT_USER}"
    step_files
    # The command first: the lines in the ssh config call it.
    if login_cmd_install; then ssh_config_signed_in; fi
    login_done
    if [ -n "${VERIFY_HOST}" ]; then
        say ""
        say "The proof, one real login:"
        verify_host || LOGIN_FAILED=1
    fi
}

login_done() {
    local next="telimatic-login"
    on_path || next="${LOGIN_CMD}"
    say ""
    say "DONE. You are signed in. Your username on our servers is \"${LOGIN_USER}\"."
    local server="<server>" at="" own_user="" own_agent="" own_left=""
    if [ -n "${VERIFY_HOST}" ]; then server="${VERIFY_HOST%.telimatic.internal}"; fi
    # No username in the ssh config (a file this script may not write), or an ssh that does not follow
    # it: the username goes before the @.
    if [ -z "$(ssh_config_user_line)" ] || [ -z "${SSH_FOLLOWS:-}" ]; then at="${LOGIN_USER}@"; fi
    if [ -n "${at}" ] || [ "$(ssh_would_use "${server}" hostname)" != "${server}.telimatic.internal" ]; then
        server="${server}.telimatic.internal"
    fi
    say "  Log in      : ssh ${at}${server}"
    if [ -z "${at}" ]; then
        say "                The short name works too, without .telimatic.internal: ssh <name>.<region>.oci"
        say "                Every name <x>.<y>.oci or <x>.<y>.aws now goes to our servers. To keep one of your own,"
        say "                add a Host line for it to ~/.ssh/config and run this again."
    elif [ -n "$(ssh_config_user_line)" ]; then
        say "  NOTE        : ssh does not follow the new lines in ${SSH_OURS} (it runs them with your shell,"
        say "                ${SHELL:-unknown}), so write your username before the @."
    fi
    say "  Also for    : scp, rsync, git over ssh, VS Code Remote-SSH, and a jump:"
    say "                ssh -J ${at}<server>.telimatic.internal ${at}<server>.telimatic.internal"
    own_user="$(sed -n 's/^user //p' <<<"${OWN_SETTINGS}" | grep -vxF -- "${LOGIN_USER}" | tr '\n' ' ')" || true
    own_agent="$(sed -n 's/^agent //p' <<<"${OWN_SETTINGS}" | tr '\n' ' ')"
    if [ -n "${own_user}" ] && [ -z "${at}" ]; then
        own_user="${own_user% }"
        say "  Changed     : your own ssh config logs in to our servers as ${own_user}. While you are signed in, ssh"
        say "                uses ${LOGIN_USER}. For the old one, write ${own_user%% *}@ before the server's name."
    fi
    if [ -n "${own_agent}" ] && [ -z "${at}" ]; then
        say "  Changed     : while you are signed in, a login as ${LOGIN_USER} uses the keys of this terminal's key"
        say "                agent, not those of ${own_agent% }."
    fi
    own_left="$(sed -n 's/^short //p' <<<"${OWN_SETTINGS}" | awk 'NR <= 5 { l = l $0 " " } END { if (NR > 5) l = l "and " NR - 5 " more "; print l }')"
    if [ -n "${own_left}" ] && [ -z "${at}" ]; then
        say "  Not changed : your own ssh config or known_hosts has these names, so they go where they went before:"
        say "                ${own_left% }. If one of them is our server, type its full name."
    fi
    say "  Until       : ${CERT_END}."
    if [ -z "${at}" ]; then
        say "  After that  : ssh in a terminal opens the browser for the next certificate by itself. For VS Code or"
        say "                another program with no terminal, run first: ${next}"
    else
        say "  Then run    : ${next}"
    fi
    if [ "${CERT_POS}" -gt 4 ]; then
        say "  WARNING     : your key agent offers ${CERT_POS} other keys before the certificate, and a server stops"
        say "                after 3 to 6 tries (\"Too many authentication failures\"). If you see that, run"
        say "                ssh-add -D (it empties the agent, no file is deleted), then ${next}."
    fi
}

# ==========================================================================
# The plan: what each part would change, printed by --show and before any change.
# ==========================================================================
plan() {
    say "What this script does on this machine:"
    if [ "${ACTION}" != "step" ]; then
        if ca_present; then
            say "  1. CA trust      : already trusted, no change."
        elif [ "${OS}" = "Darwin" ] && macos_hash_present; then
            say "  1. CA trust      : in the System keychain but NOT trusted: set its trust${SUDO:+ (sudo: your Mac password)}."
        elif [ "${OS}" = "Darwin" ]; then
            say "  1. CA trust      : add the certificate above to the System keychain${SUDO:+ (sudo: your Mac password)}."
        else
            say "  1. CA trust      : install it to ${LINUX_ANCHOR}${SUDO:+ (sudo)}, and Chrome's ~/.pki/nssdb if certutil exists."
        fi
    fi
    [ "${ACTION}" = "ca-only" ] && { say ""; return 0; }
    if step_as_sudo; then
        say "  2-5. step, SSH   : skipped under sudo. Run this script as yourself with --step for them."
        say ""
        return 0
    fi
    find_step
    if [ -n "${STEP}" ]; then
        say "  2. step          : use ${STEP} ($(step_version_line "${STEP}")), no download."
    else
        local asset_line
        [ -z "${STEP_TOO_OLD}" ] || say "  2. step          : ${STEP_TOO_OLD} is too old (no --comment); it stays as it is."
        if asset_line="$(step_asset)"; then
            say "  2. step          : download ${asset_line%% *} from github.com/smallstep/cli,"
            say "                     check its SHA-256 against ${asset_line##* },"
            say "                     install it to ${STEP_BIN_DIR}/step."
        else
            say "  2. step          : NO pinned build for $(uname -s) $(uname -m): the script stops here."
        fi
    fi
    if ! on_path && { [ -z "${STEP}" ] || [ "${STEP}" = "${STEP_BIN_DIR}/step" ]; }; then
        local rc
        rc="$(path_rc_file)"
        if [ -n "${rc}" ] && [ -f "${rc}" ] && grep -qF "${PATH_MARK}" "${rc}"; then
            say "                     PATH: ${rc} already adds ${STEP_BIN_DIR}, no change."
        elif [ -n "${rc}" ]; then
            say "                     PATH: add one line to ${rc}: ${PATH_LINE}"
        else
            say "                     PATH: your shell is not zsh or bash; add ${STEP_BIN_DIR} to PATH yourself."
        fi
    fi
    step_files
    if step_config_done; then
        say "  3. step settings : already point at ${STEP_CA_URL}, no change."
    elif [ -f "${STEP_DEFAULTS}" ] && ! step_ours; then
        say "  3. step settings : ${STEP_DEFAULTS} points at another CA: left as it is."
    else
        say "  3. step settings : write ${STEP_DEFAULTS} (ca-url ${STEP_CA_URL}) and ${STEP_ROOT}."
    fi
    known_hosts_file
    if host_ca_present; then
        say "  4. SSH host CA   : already in ${KNOWN_HOSTS}, no change."
    else
        say "  4. SSH host CA   : add one @cert-authority line for *.telimatic.internal to ${KNOWN_HOSTS}"
        say "                     (key $(host_ca_fingerprint))."
    fi
    ssh_config_file
    if ssh_config_older; then
        say "                     The lines of an earlier run stay as they are. A sign-in that works replaces them."
    elif ssh_config_done; then
        say "                     ${SSH_CONFIG} already reads our settings (${SSH_OURS}) at the top, no change."
    else
        say "                     Write ${SSH_OURS}, for our servers only:"
        printf '%s\n' "${SSH_CONFIG_LINES}" | sed 's/^/                       | /'
        say "                     Put these lines at the top of ${SSH_CONFIG} (the rest of the file stays as it is):"
        printf '%s\n' "${SSH_CONFIG_BLOCK}" | sed 's/^/                       | /'
    fi
    say "                     ssh matches it against the name you type: for an alias of your own that goes"
    say "                     to one of our hosts, add StrictHostKeyChecking yes to that alias. If ssh still asks"
    say "                     \"authenticity of host\" for one of our hosts, answer no and report it."
    if [ "${NO_LOGIN}" = 1 ]; then
        say "  5. sign-in       : skipped (--no-login)."
    else
        say "  5. sign-in       : a browser opens: choose your @telimatic.com Google account. No question is asked here."
        say "                     Then, only when it worked: lines for your username and this terminal's key agent"
        say "                     into our file above, which hold only while the certificate is there (16 hours),"
        say "                     and the command telimatic-login into ${STEP_BIN_DIR}. Then \"ssh <name>.<region>.oci\" and"
        say "                     \"ssh <name>.<region>.aws\" work with no .telimatic.internal, and ssh in a terminal opens the"
        say "                     browser by itself when the certificate has ended."
        [ -z "${VERIFY_HOST}" ] || say "                     At the end, one login to ${VERIFY_HOST} as the proof."
    fi
    say ""
}

pause() {
    [ "${ASSUME_YES}" = 1 ] && return 0
    have_tty || return 0
    ask "Press Enter to go on, or Ctrl-C to stop. " >/dev/null
    say ""
}

main() {
    parse_args "$@"
    if [ -n "${VERIFY_HOST}" ]; then
        valid_host "${VERIFY_HOST}" || die "\"${VERIFY_HOST}\" is not a host name."
        case "${ACTION}${NO_LOGIN}" in
            verify*|show*|install0|step0) ;;
            *) die "--host works only with a sign-in or with --verify." ;;
        esac
    fi
    OS="$(uname -s)"
    STEP_BIN_DIR="${HOME}/.local/bin"
    STEP_OTHER_CA=""
    OWN_SETTINGS=""
    LOGIN_FAILED=""

    # ALREADY ROOT MEANS NO sudo, AND THAT IS NOT A CONVENIENCE. Many Linux boxes
    # (containers and minimal server images especially) run as root and do not have
    # sudo installed at all, where a hard-coded `sudo` fails with "command not found"
    # AFTER the script has already printed "Installing...". Found by running this
    # script in a clean ubuntu:24.04 container.
    if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

    command -v openssl >/dev/null 2>&1 || die "openssl is not installed, so this script cannot verify the certificate before trusting it. Install openssl and re-run."
    ca_supported

    TMPDIR_SELF="$(mktemp -d)" || die "mktemp -d made no directory (TMPDIR=${TMPDIR-unset})."
    [ -d "${TMPDIR_SELF}" ] || die "mktemp -d made no directory (TMPDIR=${TMPDIR-unset})."
    trap 'rm -rf "${TMPDIR_SELF:?}"' EXIT

    check_cert

    case "${ACTION}" in
        show)
            login_check_input
            plan
            say "--show: nothing was changed."
            return 0
            ;;
        uninstall)
            ca_uninstall
            if step_as_sudo; then
                say "NOTE: run under sudo, so step's settings, the SSH host CA line and the SSH config block were not removed. Run this script again as yourself with --uninstall."
            else
                login_cmd_uninstall
                step_unconfig
                host_ca_uninstall
                ssh_config_uninstall
            fi
            return 0
            ;;
        verify)
            verify || exit 1
            return 0
            ;;
    esac

    if [ "${ACTION}" != "ca-only" ] && ! step_as_sudo; then
        login_check_input
    fi
    plan
    pause

    if [ "${ACTION}" != "step" ]; then
        ca_install
        # Here, not at the end: the last thing on the screen is how to log in.
        say "Firefox keeps its own trust store and ignores the operating system's."
        say "Set security.enterprise_roots.enabled to true in about:config, or import the"
        say "certificate under Settings -> Privacy & Security -> Certificates -> Authorities."
        say ""
    fi
    if [ "${ACTION}" != "ca-only" ]; then
        if step_as_sudo; then
            say "NOTE: run under sudo, so step was not set up. Run this script again as yourself with --step."
        else
            find_step
            if [ -n "${STEP}" ]; then
                say "step: using ${STEP} ($(step_version_line "${STEP}"))."
            else
                step_install
            fi
            if [ "${STEP}" = "${STEP_BIN_DIR}/step" ]; then path_fix; fi
            step_config
            host_ca_install
            ssh_config_install
            login
        fi
    fi

    if [ -n "${LOGIN_FAILED}" ]; then
        exit 1
    fi
}

main "$@"
exit
}
