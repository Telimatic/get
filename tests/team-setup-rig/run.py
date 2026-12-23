#!/usr/bin/env python3
"""Run setup/telimatic-setup.sh against a temporary HOME and fake commands.

    python3 tests/team-setup-rig/run.py             # hermetic: no network, no sudo, no real step
    python3 tests/team-setup-rig/run.py --network   # also the REAL download from github.com/smallstep

Hermetic part (CI). `step`, `ssh-add`, `curl`, `uname`, `sysctl`, `id` and `sudo` are fakes on
PATH, and each case runs a copy of the script in which `/usr/bin/security` (the macOS keychain
tool) is a fake too. The fake `id` says uid 1000 and the fake `sudo` REFUSES and records every
call, so no case can reach the system trust store, whatever the script does: each case asserts
that sudo was never called, except the macOS CA cases, where sudo runs the fake `security`. The
session has no terminal (start_new_session), so no question is asked. It asserts:
  - macOS CA trust: "done" means TRUSTED, not only present: when the trust step fails (a
    cancelled dialog), the run fails, the certificate it added is taken out again, and the next
    run tries again; --uninstall removes the trust setting too (-t);
  - under sudo the step parts are skipped; --uninstall removes our step settings and leaves
    another CA's;
  - a download cut short (just after `main`, or mid-way) runs nothing;
  - --show writes nothing, and names the right archive and pin for each OS and processor;
  - --step writes step's defaults.json (the CA URL, and the root beside it, which is the
    certificate in ca/telimatic-internal-root-ca.crt), then signs in with the principal rule of
    services/ssh-ca/templates: `google` for a staff username, `google-outside` for `ext-`;
  - a second run changes nothing (same bytes, same mtime);
  - a defaults.json for another CA is left byte for byte, and no sign-in is tried;
  - the CA not answering, or step's sign-in failing, ends with exit 1;
  - a download whose SHA-256 is not the pin (a VALID archive holding a step) is refused and
    installs nothing; our own step copy at another version is replaced, not used;
  - the PATH line goes into the right login file, once (zsh: ~/.zprofile; bash: the first of
    ~/.bash_profile, ~/.bash_login, ~/.profile that exists);
  - a bad --user value is refused before anything is written;
  - the sign-in asks nothing and opens one browser: the username comes from the certificate, which the
    real ssh-keygen makes and reads (the fake step answers as the CA's template does; an older CA
    refuses, names the username, and a second sign-in follows); it goes into our file ~/.ssh/telimatic_config, in lines that hold only while the certificate
    is in the (real) ssh-agent, so a failed sign-in changes no login; telimatic-login signs in again;
  - part 4's ssh settings: they are in ~/.ssh/telimatic_config, and an Include block at the TOP of
    ~/.ssh/config reads them (the REAL `ssh -G` on the temporary config then says strict for
    *.telimatic.internal, and prints for other hosts, byte for byte, what it printed before), once; a
    block further down is moved back up; an older block that held the lines itself, with a closing
    "Host *", is replaced; a broken block stops the run with the files unchanged; --uninstall takes
    out exactly the block and our file; --verify reads `ssh -G` and fails when a line above the block wins;
  - static: both scripts pin the same step version, embed the same certificate as
    ca/telimatic-internal-root-ca.crt, and the .ps1 is ASCII and has
    no `exit` (inside `irm | iex` it would close the person's PowerShell window).
When `pwsh` is on PATH it also runs tests/team-setup-rig/pwsh-rig.ps1 (the .ps1's functions).

--network part (hand-run). The real curl downloads the pinned archives: this machine's Linux
build installs and `step version` reads back 0.31.0; the macOS arm64 and amd64 builds pass the
SHA-256 pin, but cannot run here, so the script stops at its version check of the unpacked file
and installs NOTHING (a file that does not run must not be left on PATH).

Prints each case; exits 1 on a failure.
"""
import io
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SH = os.path.join(REPO, "setup/telimatic-setup.sh")
PS1 = os.path.join(REPO, "setup/telimatic-setup.ps1")
ROLE_CERT = os.path.join(REPO, "ca/telimatic-internal-root-ca.crt")
KNOWN_HOSTS_FILE = os.path.join(REPO, "ssh/known_hosts")
CA_URL = "https://ssh-ca.telimatic.internal"

# The pins, read off the release's checksums.txt by hand (2026-11-17), NOT from the script:
# a test that read them from the script would pass whatever the script says.
PINS = {
    ("Darwin", "arm64"): ("step_darwin_0.31.0_arm64.tar.gz", "91963c7c1ef6654dda61ff2f99cff2b8e95efce198d8c7b3532a00a8f253bf41"),
    ("Darwin", "x86_64"): ("step_darwin_0.31.0_amd64.tar.gz", "4b928a936e9d2ff3bfa6f7638003a9e46c702a27cf515169c6e5996ade8cd23e"),
    ("Linux", "aarch64"): ("step_linux_0.31.0_arm64.tar.gz", "9937964c7d47de47a511cd775bd07101b8ee9854db210abd402c69093f0a6fd4"),
    ("Linux", "x86_64"): ("step_linux_0.31.0_amd64.tar.gz", "a7e13726efa8782f3d5459174dacf602ab3514b9431f2d42a6a75950b7685e5f"),
}

FAKE_STEP = r"""#!/bin/sh
# A fake smallstep CLI: the four calls telimatic-setup.sh makes, and nothing else.
case "$1" in
  version) echo "Smallstep CLI/0.31.0 (fake/rig)"; echo "Release Date: rig" ;;
  path)    echo "${STEPPATH:-$HOME/.step}" ;;
  ca)      [ "$2" = "health" ] || { echo "fake step: unexpected: $*" >&2; exit 99; }
           exit "${FAKE_CA_HEALTH_RC:-0}" ;;
  ssh)     [ "$2" = "login" ] || { echo "fake step: unexpected: $*" >&2; exit 99; }
           [ "$3" = "--help" ] && { echo "${FAKE_LOGIN_HELP:---comment=value  --principal=name}"; exit 0; }
           printf '%s\n' "$@" > "$FAKE_LOG_DIR/step-login"
           echo "$*" >> "$FAKE_LOG_DIR/step-logins"
           [ -z "${FAKE_LOGIN_SAYS:-}" ] || { echo "$FAKE_LOGIN_SAYS" >&2; exit 1; }
           # As the CA does (ansible services/ssh-ca/templates/google-ssh.tpl): this Google account has ONE
           # username. A request with no name gets it, one with another name is refused with it. FAKE_CA_OLD:
           # the CA of before 2026-12-23, which refused a request with no name too.
           me="${FAKE_CA_USER:-sam}"; want=""; comment=""; force=""
           while [ "$#" -gt 0 ]; do
             case "$1" in --principal) want="$2"; shift ;; --comment) comment="$2"; shift ;; --force) force=1 ;; esac
             shift
           done
           if [ -z "$force$FAKE_OLD_ENDED" ] && ssh-add -l 2>/dev/null | grep -q " $comment (.*-CERT)"; then
             echo "The key is already present in the SSH agent."; exit 0
           fi
           # As step does: an ended certificate goes out of the agent.
           [ -z "${FAKE_OLD_ENDED:-}" ] || ssh-add -q -D 2>/dev/null
           # The browser: the address first, then step waits for the person.
           echo x >> "$FAKE_LOG_DIR/step-visits"
           echo "Your default web browser has been opened to visit:" >&2; echo "https://google.example/auth" >&2
           if [ -n "${FAKE_BROWSER_FIFO:-}" ]; then read -r _ < "$FAKE_BROWSER_FIFO"; fi
           [ -z "${FAKE_BROWSER_CLOCK:-}" ] || echo "$FAKE_BROWSER_CLOCK" > "$FAKE_LOG_DIR/clock"
           [ -z "${FAKE_BROWSER_NO:-}" ] || { echo "oauth: no answer" >&2; exit 1; }
           if [ "$want" != "$me" ] && [ -n "$want$FAKE_CA_OLD" ]; then
             echo "The request could not be completed: google signs only the one principal $me for this account (step ssh login --principal $me)." >&2
             echo "Re-run with STEPDEBUG=1 for more info." >&2
             exit 1
           fi
           # step's own words when the agent refuses the certificate; it ends with 0 (login.go, v0.31.0).
           [ -z "${FAKE_AGENT_REFUSES:-}" ] || { echo "x SSH Agent: agent refused operation" >&2; exit 0; }
           # A real certificate, made by the real ssh-keygen, in the real agent: the script reads it back.
           k="$FAKE_LOG_DIR/key"
           rm -f "$k" "$k.pub" "$k-cert.pub"
           ssh-keygen -q -t ecdsa -N '' -C "$comment" -f "$k" &&
             ssh-keygen -q -s "$k" -I "$me@example.org" -n "${FAKE_CERT_NAME:-$me}" -V "${FAKE_CERT_TIME:-20300101080000:20300102000000}" "$k.pub" || exit 98
           { ssh-add -q -C "$k" 2>/dev/null || ssh-add -q "$k" 2>/dev/null; } || exit 97 ;;   # -C: the certificate only, as step
  *)       echo "fake step: unexpected: $*" >&2; exit 99 ;;
esac
"""

# The clock of the pause between two sign-ins: `date +%s` reads the file "clock" when there is one.
FAKE_DATE = r"""#!/bin/sh
[ "$1" = "+%s" ] && [ -f "$FAKE_LOG_DIR/clock" ] && exec cat "$FAKE_LOG_DIR/clock"
PATH="/usr/bin:/bin" exec date "$@"
"""

# An agent that takes no certificate and no key, as 1Password's: ssh-add says so, and lists nothing.
REFUSING_SSH_ADD = r"""#!/bin/sh
case "$1" in
  -L|-l) echo "The agent has no identities."; exit 1 ;;
  -d)    exit 1 ;;
  *)     echo "Could not add identity: agent refused operation" >&2; exit 1 ;;
esac
"""

FAKE_CURL = r"""#!/bin/sh
out=""
while [ "$#" -gt 1 ]; do
  [ "$1" = "-o" ] && { out="$2"; shift; }
  shift
done
printf '%s\n' "$1" >> "$FAKE_LOG_DIR/curl-urls"
case "$1" in */health) exit "${FAKE_CA_HEALTH_RC:-0}" ;; esac
cp "$FAKE_CURL_BODY" "$out"
"""

FAKE_UNAME = r"""#!/bin/sh
case "$1" in
  -s) echo "${FAKE_UNAME_S:-Linux}" ;;
  -m) echo "${FAKE_UNAME_M:-x86_64}" ;;
  *)  exec /bin/uname "$@" ;;
esac
"""

FAKE_SYSCTL = "#!/bin/sh\necho 0\n"

# A fake ssh for --verify --host: records its arguments and answers as FAKE_SSH_MODE says, with
# the words OpenSSH prints for each outcome (ssh exits 255 on both failures).
#
# `ssh -G NAME` (what --verify asks to learn the StrictHostKeyChecking ssh would use) is NOT faked:
# it runs the REAL ssh client on the case's own ~/.ssh/config (-F, so neither the box's system
# file nor root's own config is read). FAKE_SSH_NO_G models an ssh too old for -G.
FAKE_SSH = r"""#!/bin/sh
export SHELL="${FAKE_SSH_SHELL:-/bin/sh}"   # ssh runs the block's `exec` line with it, and the case's zsh may not be here
[ "$1" = "-v" ] && exec "$FAKE_REAL_SSH" "$@"
if [ "$1" = "-G" ]; then
  printf '%s\n' "$*" >> "$FAKE_LOG_DIR/ssh-G"
  [ -n "${FAKE_SSH_NO_G:-}" ] && { echo "ssh: unknown option -- G" >&2; exit 255; }
  [ "$2" = "-F" ] && exec "$FAKE_REAL_SSH" "$@"
  cfg="$HOME/.ssh/config"; [ -f "$cfg" ] || cfg=/dev/null
  exec "$FAKE_REAL_SSH" -G -F "$cfg" "$2"
fi
printf '%s\n' "$@" > "$FAKE_LOG_DIR/ssh-argv"
case "${FAKE_SSH_MODE:-ok}" in
  ok)      exit 0 ;;
  hostkey) echo "Host key verification failed." >&2; exit 255 ;;
  denied)  echo "sam@host1.example.telimatic.internal: Permission denied (publickey)." >&2; exit 255 ;;
  *)       echo "fake ssh: unexpected mode" >&2; exit 99 ;;
esac
"""

FAKE_ID = r"""#!/bin/sh
[ "$1" = "-u" ] && { echo "${FAKE_UID:-1000}"; exit 0; }
exec /usr/bin/id "$@"
"""

# Records every call. Refuses, unless the case allows it (the macOS CA cases, whose privileged
# command is the fake security). `sudo -k` (drop the cached password) always succeeds.
FAKE_SUDO = r"""#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_LOG_DIR/sudo"
[ "$1" = "-k" ] && exit 0
[ "${FAKE_SUDO_ALLOW:-0}" = 1 ] || { echo "fake sudo: refused: $*" >&2; exit 1; }
exec "$@"
"""

# The macOS keychain tool, as trusted_cert_add.c orders it: add-trusted-cert ADDS the certificate,
# THEN saves its trust; FAKE_TRUST_RC=1 makes the second step fail (a cancelled dialog).
FAKE_SECURITY = r"""#!/bin/sh
kc="$FAKE_LOG_DIR/kc"; mkdir -p "$kc"
printf '%s\n' "$*" >> "$FAKE_LOG_DIR/security"
case "$1" in
  find-certificate) [ -f "$kc/present" ] && echo "SHA-256 hash: $FAKE_FP"; exit 0 ;;
  verify-cert)      [ -f "$kc/trusted" ] ;;
  add-trusted-cert) : > "$kc/present"
                    if [ "${FAKE_TRUST_RC:-0}" = 0 ]; then : > "$kc/trusted"; exit 0; fi
                    echo "SecTrustSettingsSetTrustSettings: The authorization was canceled by the user." >&2; exit 1 ;;
  delete-certificate) rm -f "$kc/present"
                    case " $* " in *" -t "*) rm -f "$kc/trusted" ;; esac; exit 0 ;;
  *) echo "fake security: unexpected: $*" >&2; exit 99 ;;
esac
"""

ROLE_FP = subprocess.run(["openssl", "x509", "-in", ROLE_CERT, "-noout", "-fingerprint", "-sha256"],
                         capture_output=True, text=True).stdout.strip().split("=")[-1].replace(":", "")

CASES_MADE = []

# The real OpenSSH client, for `ssh -G` (FAKE_SSH). Found before any case puts its fakes on PATH.
REAL_SSH = shutil.which("ssh", path="/usr/bin:/bin:/usr/local/bin") or ""


class Case:
    """One temporary HOME, a log directory for the fakes, and a fake bin directory."""

    def __init__(self, root, step=True, uname=None, curl=True, allow_sudo=False):
        self.root = root
        self.home = os.path.join(root, "home")
        self.logs = os.path.join(root, "logs")
        self.bin = os.path.join(root, "bin")
        self.tmp = os.path.join(root, "tmp")
        for d in (self.home, self.logs, self.bin, self.tmp):
            os.makedirs(d)
        fakes = {"sysctl": FAKE_SYSCTL, "id": FAKE_ID, "sudo": FAKE_SUDO,
                 "security": FAKE_SECURITY, "ssh": FAKE_SSH}
        fakes["date"] = FAKE_DATE
        if step:
            fakes["step"] = FAKE_STEP
        if curl:
            fakes["curl"] = FAKE_CURL
        if uname:
            fakes["uname"] = FAKE_UNAME
        for name, body in fakes.items():
            self.write_exec(os.path.join(self.bin, name), body)
        # The script under test, with only the keychain tool's absolute path changed.
        self.script = os.path.join(root, "telimatic-setup.sh")
        with open(SH) as f:
            text = f.read()
        with open(self.script, "w") as f:
            f.write(text.replace("/usr/bin/security", os.path.join(self.bin, "security")))
        archive = os.path.join(root, "fake-archive.tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            info = tarfile.TarInfo("step_0.31.0/bin/step")
            body = FAKE_STEP.encode()
            info.size, info.mode = len(body), 0o755
            t.addfile(info, io.BytesIO(body))
        self.allow_sudo = allow_sudo
        CASES_MADE.append(self)
        self.env = {
            "HOME": self.home,
            "PATH": self.bin + ":/usr/bin:/bin",
            "SHELL": "/bin/zsh",
            "TMPDIR": self.tmp,
            "TZ": "UTC",
            "LANG": "C",
            "FAKE_LOG_DIR": self.logs,
            "SSH_AUTH_SOCK": self.start_agent(),
            "FAKE_CURL_BODY": archive,
            "FAKE_FP": ROLE_FP,
            "FAKE_REAL_SSH": REAL_SSH,
        }
        if allow_sudo:
            self.env["FAKE_SUDO_ALLOW"] = "1"
        if uname:
            self.env["FAKE_UNAME_S"], self.env["FAKE_UNAME_M"] = uname

    def start_agent(self):
        """The real ssh-agent, empty. In /tmp: a socket's path may have about 104 letters on macOS.
        ssh-agent starts the command only when it listens, so the line with its process number says
        that it is ready. It lives as long as the command: `cat` ends when this rig is gone, however
        it ended (also with SIGKILL); then the shell ends the agent and removes its folder."""
        self.agent_dir = tempfile.mkdtemp(prefix="tsr-", dir="/tmp")
        sock = os.path.join(self.agent_dir, "a")
        life = 'echo "$SSH_AGENT_PID"; cat; kill "$SSH_AGENT_PID"; rm -rf "$0"'
        self.agent_life = subprocess.Popen(["ssh-agent", "-a", sock, "sh", "-c", life, self.agent_dir],
                                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.agent_life.stdout.readline()     # its process number: it listens now
        return sock

    def stop(self):
        self.agent_life.communicate()     # closes its input: `cat` ends, and the shell ends the agent

    def agent(self, *args):
        return subprocess.run(["ssh-add", *args], env=self.env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60).stdout

    @staticmethod
    def write_exec(path, body):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o755)

    def run(self, *args, **extra_env):
        env = dict(self.env, **extra_env)
        # start_new_session: no controlling terminal, so the script asks nothing (as in CI).
        # The timeout is a hang guard only: every fake answers at once.
        return subprocess.run(["bash", self.script, *args], env=env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, start_new_session=True, timeout=120)

    def run_stdin(self, text, *args):
        # The `curl | bash -s` shape: the script (or a prefix of it) on standard input.
        return subprocess.run(["bash", "-s", "--", *args], input=text, env=self.env, capture_output=True,
                              text=True, start_new_session=True, timeout=120)

    def log(self, name):
        p = os.path.join(self.logs, name)
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return f.read().splitlines()

    def kc(self, name):
        return os.path.exists(os.path.join(self.logs, "kc", name))

    def files(self):
        out = []
        for d, _, names in os.walk(self.home):
            out += [os.path.relpath(os.path.join(d, n), self.home) for n in names]
        return sorted(out)

    def read(self, rel):
        p = os.path.join(self.home, rel)
        if not os.path.exists(p):
            return b"<missing>"
        with open(p, "rb") as f:
            return f.read()

    def login_argv(self):
        p = os.path.join(self.logs, "step-login")
        if not os.path.exists(p):
            return None
        with open(p) as f:
            return f.read().splitlines()

    def logins(self):
        return self.log("step-logins")

    def visits(self):
        """How many times a browser opened."""
        return len(self.log("step-visits"))

    def curl_urls(self):
        p = os.path.join(self.logs, "curl-urls")
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return f.read().splitlines()


def role_cert():
    with open(ROLE_CERT, "rb") as f:
        return f.read()


def out_of(r):
    return f"exit {r.returncode}\n--- stdout\n{r.stdout}\n--- stderr\n{r.stderr}"


def case_show_writes_nothing(root):
    c = Case(root)
    r = c.run("--show")
    return [
        (r.returncode == 0, "--show exits 0\n" + out_of(r)),
        (c.files() == [], f"--show writes nothing in HOME (found {c.files()})"),
        ("5. sign-in       : a browser opens" in r.stdout and "telimatic-login" in r.stdout,
         "--show names the sign-in and the command it installs\n" + r.stdout),
        (c.login_argv() is None, "--show does not sign in"),
        ("nothing was changed" in r.stdout, "--show says it changed nothing"),
        ("| Host *.telimatic.internal\n" in r.stdout and "|     StrictHostKeyChecking yes\n" in r.stdout
         and f'| Include "{c.home}/.ssh/telimatic_config"\n' in r.stdout and "| Host *\n" not in r.stdout,
         "--show prints our file and the ~/.ssh/config block it would write\n" + r.stdout),
    ]


def case_show_names_the_pinned_archive(root):
    checks = []
    for (s, m), (name, sha) in PINS.items():
        c = Case(os.path.join(root, f"{s}-{m}"), step=False, uname=(s, m))
        r = c.run("--show")
        checks.append((r.returncode == 0 and name in r.stdout and sha in r.stdout,
                       f"--show on {s}/{m} names {name} and its pin {sha}\n" + out_of(r)))
        checks.append((c.curl_urls() == [], f"--show on {s}/{m} downloads nothing"))
    c = Case(os.path.join(root, "unknown"), step=False, uname=("Linux", "riscv64"))
    r = c.run("--show")
    checks.append(("NO pinned build" in r.stdout, "--show on an unknown processor says there is no pinned build\n" + out_of(r)))
    return checks


FIRST_LOGIN = "ssh login --provisioner google --comment telimatic-ssh"


def case_step_writes_settings_and_signs_in(root):
    """No username and no email given (what a person runs): ONE sign-in, with no name in it. The script
    reads the username from the certificate, and says it."""
    c = Case(root)
    r = c.run("--step", FAKE_CA_USER="jsmith")
    checks = [(r.returncode == 0, "--step exits 0\n" + out_of(r))]
    try:
        defaults = json.loads(c.read(".step/config/defaults.json"))
    except (OSError, ValueError) as e:
        return checks + [(False, f"defaults.json is not readable JSON: {e}")]
    root_path = os.path.join(c.home, ".step/certs/telimatic-internal-root-ca.crt")
    checks += [
        (defaults == {"ca-url": CA_URL, "root": root_path}, f"defaults.json is the CA URL and the root path: {defaults}"),
        (c.read(".step/certs/telimatic-internal-root-ca.crt") == role_cert(),
         "the root step trusts is byte for byte ca/telimatic-internal-root-ca.crt"),
        (c.logins() == [FIRST_LOGIN] and c.visits() == 1 and "ONE more time" not in r.stdout,
         f"one sign-in, with no name, and the browser opens once: {c.logins()}, {c.visits()}\n" + out_of(r)),
        ('Your username on our servers is "jsmith"' in r.stdout and "Until       : 2030-01-02 00:00:00" in r.stdout,
         "it says the username and the end time, read from the certificate\n" + r.stdout),
        (ssh_g(c, "host1.telimatic.internal", "user") == "jsmith" and ssh_g(c, "other.example.org", "user") != "jsmith",
         "ssh -G: the username for our servers, and not for another host"),
        (ssh_g(c, "host1.telimatic.internal", "identityagent") == "SSH_AUTH_SOCK",
         "ssh -G: our servers use the agent that holds the certificate"),
        ("telimatic-setup-test" not in c.agent("-l"), "the throw-away key of the agent test is out again\n" + c.agent("-l")),
        (not any(f.startswith((".zprofile", ".profile", ".bash_profile")) for f in c.files()),
         f"a step already on PATH changes no login file: {c.files()}"),
    ]
    return checks


def case_outside_person_uses_google_outside(root):
    c = Case(root)
    r = c.run("--step", "--user", "ext-jdoe", FAKE_CA_USER="ext-jdoe")
    c.agent("-D")
    subprocess.run([os.path.join(c.home, ".local/bin/telimatic-login")], env=dict(c.env, FAKE_CA_USER="ext-jdoe"), capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
    return [(r.returncode == 0 and c.logins()[:1] == ["ssh login --provisioner google-outside --comment telimatic-ssh --principal ext-jdoe"],
             f"an ext- username signs in through google-outside: {c.logins()}\n" + out_of(r)),
            (c.logins()[1:] == ["ssh login --provisioner google-outside --principal ext-jdoe --comment telimatic-ssh"], f"telimatic-login does the same: {c.logins()}")]


def case_wrong_username_is_corrected(root):
    c = Case(root)
    r = c.run("--step", "--user", "john", FAKE_CA_USER="jsmith")
    return [(r.returncode == 0 and c.logins() == [FIRST_LOGIN + " --principal john", FIRST_LOGIN + " --principal jsmith"]
             and 'Your username on our servers is "jsmith"' in r.stdout,
             f"a wrong --user is corrected by the CA's answer: {c.logins()}\n" + out_of(r))]


def case_login_server_of_before(root):
    """A login server that refuses a request with no name: the script learns the username from the refusal,
    and signs in once more with it."""
    c = Case(root)
    r = c.run("--step", FAKE_CA_USER="jsmith", FAKE_CA_OLD="1")
    return [
        (r.returncode == 0 and c.logins() == [FIRST_LOGIN, FIRST_LOGIN + " --principal jsmith"]
         and 'Your username on our servers is "jsmith"' in r.stdout,
         f"one sign-in with no name, then one with the name the CA told: {c.logins()}\n" + out_of(r)),
        ("could not be completed" not in r.stdout + r.stderr and "ONE more time" in r.stdout,
         "the refusal that names the username is not shown as an error; the second browser is announced\n" + out_of(r)),
    ]


def case_second_login_uses_the_name(root):
    """The username that the first run wrote into our ssh file goes into the second run's request, and a
    second run writes the same files."""
    c = Case(root)
    c.run("--step", FAKE_CA_USER="jsmith")
    cfg = ssh_files(c)
    n = len(c.logins())
    r = c.run("--step", FAKE_CA_USER="jsmith")
    return [
        (n == 1, f"control: the first run signs in once ({n})"),
        (r.returncode == 0 and c.logins()[n:] == [FIRST_LOGIN + " --principal jsmith"], f"the second run once: {c.logins()[n:]}\n" + out_of(r)),
        (ssh_files(c) == cfg and cfg[1].count("User jsmith") == 1, f"both files stay as they are\n{cfg}"),
    ]


OWN_CONFIG = ("Include {inc}\nMatch host *.east.telimatic.internal\n    User ubuntu\nHost *\n"
              "    IdentityAgent /somewhere/1password.sock\n    IdentitiesOnly yes\n")


def own_config(c):
    """A person's config with a User for our names in a Match block and in an included file, and
    another key agent for every host. Returns what ssh makes of it for two of our names."""
    inc = write_home(c, ".ssh/more", "Host web*.example.telimatic.internal\n    User admin\n")
    write_home(c, ".ssh/config", OWN_CONFIG.format(inc=inc))
    return own_view(c)


def own_view(c):
    out = []
    for name in ("db1.east.telimatic.internal", "web1.example.telimatic.internal", "other.example.org"):
        g = ssh_config_of(c, name)
        out.append({k: g.get(k) for k in ("user", "identityagent", "identitiesonly", "identityfile", "proxyjump")})
    return out


def case_own_settings_come_back(root):
    """The User and agent lines hold only while the certificate is in the agent. Without one, ssh uses
    what the person's own config says, so an old key in another agent works as before."""
    c = Case(root)
    before = own_config(c)
    r = c.run("--step", FAKE_CA_USER="jsmith")
    during = own_view(c)
    old_name = ssh_config_of(c, "ubuntu@db1.east.telimatic.internal")
    c.agent("-D")
    after = own_view(c)
    return [
        ([b["user"] for b in before[:2]] == ["ubuntu", "admin"] and before[0]["identityagent"] == "/somewhere/1password.sock",
         f"control: the person's own config counts for our names: {before}"),
        (r.returncode == 0 and [(d["user"], d["identityagent"], d["identitiesonly"]) for d in during[:2]] == [("jsmith", "SSH_AUTH_SOCK", "no")] * 2,
         f"ssh -G with the certificate: our username and the agent that holds it: {during}\n" + out_of(r)),
        ((old_name["user"], old_name["identityagent"], old_name["identitiesonly"]) == ("ubuntu", "/somewhere/1password.sock", "yes"),
         "ssh ubuntu@<server> with the certificate: the person's own agent and keys, so the old login works"),
        (during[2] == before[2], f"another host keeps every own setting: {during[2]}"),
        (after == before, f"ssh -G with no certificate: the person's own settings again: {after}"),
        ("your own ssh config logs in to our servers as admin ubuntu" in r.stdout and "write admin@" in r.stdout
         and "not those of /somewhere/1password.sock" in r.stdout, "the change is said in words, with both own usernames\n" + r.stdout),
        ("ssh <server>.telimatic.internal" in r.stdout and "jsmith@<server>" not in r.stdout,
         "the command to log in is right as printed: no username needed\n" + r.stdout),
    ]


def case_failed_sign_in_changes_no_login(root):
    checks = []
    for args, env in [(("--no-login",), {}), ((), {"FAKE_LOGIN_SAYS": "refused"}), ((), {"FAKE_CA_HEALTH_RC": "1"}),
                      ((), {"FAKE_AGENT_REFUSES": "1"}), ((), {"SSH_AUTH_SOCK": ""})]:
        c = Case(os.path.join(root, str(len(checks))))
        before = own_config(c)
        r = c.run("--step", *args, FAKE_CA_USER="sam", **env)
        text = ssh_files(c)
        checks.append((own_view(c) == before and text == (ssh_block(c) + OWN_CONFIG.format(inc=os.path.join(c.home, ".ssh/more")), SSH_OURS),
                       f"no certificate ({args or env}): username, agent and keys as before; only the strict host-key lines are new\n{text}\n" + out_of(r)))
        checks.append((r.returncode == (0 if args else 1), f"and exit {r.returncode}"))
    return checks


def case_certificate_names_are_checked(root):
    """The username in the certificate goes into a script and into the ssh config: any other form stops."""
    checks = []
    for name in ('a;touch$IFS$HOME/PWNED;#', 'a"b', "-oProxyCommand", "Sam", "a$(id)"):
        c = Case(os.path.join(root, str(len(checks))))
        r = c.run("--step", "--user", "sam", FAKE_CERT_NAME=name)
        checks.append((r.returncode == 1 and "unexpected username" in r.stderr and ssh_files(c) == (ssh_block(c), SSH_OURS)
                       and not os.path.exists(os.path.join(c.home, ".local/bin/telimatic-login")),
                       f"a certificate for {name!r}: exit 1, nothing written with it\n" + out_of(r)))
    return checks


def case_agent_that_takes_no_certificate(root):
    """1Password's agent: found BEFORE the browser, with words that help on this system."""
    checks = []
    for uname, want in [(("Darwin", "arm64"), "launchctl getenv SSH_AUTH_SOCK"), (("Linux", "x86_64"), 'eval "$(ssh-agent)"')]:
        c = Case(os.path.join(root, uname[0]), uname=uname)
        c.write_exec(os.path.join(c.bin, "ssh-add"), REFUSING_SSH_ADD)
        r = c.run("--step", "--user", "sam")
        checks.append((r.returncode == 1 and c.visits() == 0 and c.logins() == [] and "cannot hold a certificate" in r.stdout and want in r.stdout,
                       f"{uname[0]}: no browser opens, exit 1, says {want!r}\n" + out_of(r)))
    c = Case(os.path.join(root, "later"))
    c.run("--step", "--user", "sam")
    c.agent("-D")
    p = subprocess.run([os.path.join(c.home, ".local/bin/telimatic-login")], env=dict(c.env, FAKE_AGENT_REFUSES="1"),
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    checks.append((p.returncode == 1 and "Sign-in FAILED" in p.stdout, "telimatic-login: no certificate after the sign-in is exit 1\n" + out_of(p)))
    return checks


def case_address_is_shown_while_step_waits(root):
    """On a real terminal, as a person runs it: "Press Enter" is asked, and the address of the sign-in is
    on the screen WHILE step waits for the browser. The browser answers only after the address was read."""
    c = Case(root)
    fifo = os.path.join(root, "browser")
    os.mkfifo(fifo)
    t = Terminal(["bash", c.script, "--step", "--user", "sam"], dict(c.env, FAKE_BROWSER_FIFO=fifo))
    asked = t.read_until("Press Enter")
    t.type("\n")
    shown = t.read_until("https://google.example/auth")
    if shown:
        answer_browser(fifo)
    rc = t.end()
    return [(asked and shown and rc == 0 and "DONE. You are signed in" in t.seen,
             f"the address is shown before step ends, then DONE (exit {rc})\n" + t.seen)]


def answer_browser(fifo):
    with open(fifo, "w") as f:      # opens when step reads it
        f.write("done\n")


class Terminal:
    """A program on a terminal of its own, as a person runs it. Each wait has one deadline."""
    def __init__(self, argv, env):
        self.seen, self.closed = "", False
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.execvpe(argv[0], argv, env)
            finally:
                os._exit(127)

    def type(self, text):
        os.write(self.fd, text.encode())

    def read_until(self, text, seconds=120):
        """Reads until TEXT was shown (True), or the program closed the terminal or time is up (False)."""
        end = time.monotonic() + seconds
        while text is None or text not in self.seen:
            if time.monotonic() > end:
                return False
            if not select.select([self.fd], [], [], 1)[0]:
                continue
            try:
                data = os.read(self.fd, 4096)
            except OSError:      # Linux: the other side is closed
                data = b""
            if not data:
                self.closed = True
                return False
            self.seen += data.decode(errors="replace")
        return True

    def end(self):
        self.read_until(None)
        if not self.closed:
            os.kill(self.pid, signal.SIGKILL)
        os.close(self.fd)
        return os.waitstatus_to_exitcode(os.waitpid(self.pid, 0)[1])


def signed_in_case(root, own=None, uname=None):
    """A person who signed in yesterday: the lines are in the ssh config, the certificate is gone."""
    c = Case(root, uname=uname)
    if own:
        write_home(c, ".ssh/config", own)
    c.first = c.run("--step", FAKE_CA_USER="jsmith")
    c.agent("-D")
    c.write_exec(os.path.join(c.bin, "went"), '#!/bin/sh\necho "$1@$2" >> "$FAKE_LOG_DIR/went"\nexit 1\n')
    c.begin = c.visits()
    return c


def real_ssh(c, *args, **env):
    """The argv and env of the REAL ssh with the case's config. It connects nowhere: its ProxyCommand
    writes the user and the host that ssh decided on, and ends."""
    argv = [REAL_SSH, "-F", os.path.join(c.home, ".ssh/config"), "-o", "ProxyCommand=" + os.path.join(c.bin, "went") + " %r %h", *args]
    e = dict(c.env, SHELL="/bin/sh", FAKE_CA_USER="jsmith", **env)
    e.pop("SSH_CONNECTION", None) if "SSH_CONNECTION" not in env else None
    return argv, e


def ssh_on_terminal(c, *args, **env):
    """What a person sees who types ssh ARGS: (user@host that ssh went to, browsers opened, the screen)."""
    n = c.visits()
    t = Terminal(*real_ssh(c, *args, **env))
    t.end()
    return (c.log("went") or [""])[-1], c.visits() - n, t.seen


SHORT, FULL = "web1.example.oci", "web1.example.oci.telimatic.internal"


def case_ssh_signs_in_by_itself(root):
    """With no valid certificate, ssh in a terminal opens the browser once, also for a short name."""
    c = signed_in_case(root)
    first = ssh_on_terminal(c, SHORT)
    second = ssh_on_terminal(c, SHORT)
    aws = ssh_on_terminal(c, "web1.example.aws")
    strict = ssh_config_of(c, SHORT)
    c.agent("-D")
    other = ssh_on_terminal(c, "other.example.org")
    # An agent can keep a certificate that has ended.
    subprocess.run([os.path.join(c.bin, "step"), "ssh", "login", "--principal", "jsmith", "--comment", "telimatic-ssh"],
                   env=dict(c.env, FAKE_CA_USER="jsmith", FAKE_CERT_TIME="20200101080000:20200102000000"), check=True, capture_output=True, timeout=120)
    ended = ssh_on_terminal(c, FULL, FAKE_OLD_ENDED="1")
    return [
        (first[:2] == ("jsmith@" + FULL, 1) and "https://google.example/auth" in first[2], f"a short name with no certificate: one browser, then our username and the full name: {first}"),
        (second[:2] == ("jsmith@" + FULL, 0) and "telimatic-login" not in second[2], f"the next ssh opens none and says nothing: {second}"),
        (aws[:2] == ("jsmith@web1.example.aws.telimatic.internal", 0), f"the other short form: {aws}"),
        ((strict["hostname"], strict["stricthostkeychecking"], strict.get("identityagent")) == (FULL, "true", "SSH_AUTH_SOCK"),
         f"ssh -G for a short name: strict host keys and the agent with the certificate: {strict['stricthostkeychecking']}"),
        (other[1] == 0 and other[0].endswith("@other.example.org") and not other[0].startswith("jsmith@"), f"another host: no browser, no change: {other}"),
        (ended[:2] == ("jsmith@" + FULL, 1), f"a certificate that has ended but is still in the agent counts as none: {ended}"),
    ]


def case_ssh_opens_no_browser_without_a_person(root):
    c = signed_in_case(root, "Host *.telimatic.internal\n    User ubuntu\n")
    checks = []
    for name, args, env in [("BatchMode", ("-o", "BatchMode=yes", FULL), {}), ("-oBatchMode", ("-oBatchMode=yes", FULL), {}), ("-G", ("-G", FULL), {}), ("-vG", ("-vG", FULL), {}),
                            ("another username typed", ("admin@" + FULL,), {}), ("a session on another computer", (FULL,), {"SSH_CONNECTION": "192.0.2.1 1 192.0.2.2 22"}),
                            ("TELIMATIC_LOGIN_AUTO=no", (FULL,), {"TELIMATIC_LOGIN_AUTO": "no"}), ("GIT_TERMINAL_PROMPT=0", (FULL,), {"GIT_TERMINAL_PROMPT": "0"})]:
        went, visits, screen = ssh_on_terminal(c, *args, **env)
        want = "" if "G" in name[:3] and name.startswith("-") else ("admin@" if "typed" in name else "ubuntu@") + FULL
        checks.append((visits == 0 and (went == want or not want), f"{name}: no browser, the person's own user: {(went, visits, screen)}"))
    for option in [("-o", "BatchMode yes"), ("-4", "-l", "jsmith", "-o", "BatchMode=yes")]:
        for args in [(*option, FULL), (FULL, *option), (FULL, *option, "ls")]:
            got = ssh_on_terminal(c, *args)
            checks.append((got[1] == 0, f"{args}: no browser: {got}"))
    argv, env = real_ssh(c, FULL)
    n = c.visits()
    p = subprocess.run(argv, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    checks.append((c.visits() == n and c.log("went")[-1] == "ubuntu@" + FULL and "telimatic-login" not in p.stderr,
                   "errors go to a program (ansible, cron, VS Code): no browser, not a word, the person's own user\n" + out_of(p)))
    t = Terminal(["bash", c.script, "--verify", "--host", SHORT], dict(c.env, FAKE_CA_USER="jsmith"))
    t.end()
    checks.append((c.visits() == n and "5. sign-in" in t.seen, "--verify --host on a terminal opens none\n" + t.seen))
    down = ssh_on_terminal(c, FULL, FAKE_CA_HEALTH_RC="7")
    checks.append((down[:2] == ("ubuntu@" + FULL, 0) and "WARP" in down[2], f"the login server does not answer: it says WARP, own user: {down}"))
    with open(os.path.join(c.home, ".local/bin/telimatic-login")) as f:
        checks.append(("--max-time 2 " in f.read(), "the question to the login server has a limit of 2 seconds"))
    os.remove(os.path.join(c.home, ".local/bin/telimatic-login"))
    gone = ssh_on_terminal(c, FULL)
    checks.append((gone[:2] == ("ubuntu@" + FULL, 0) and "telimatic-login" in gone[2], f"telimatic-login deleted by hand: ssh works as before, and the shell names it: {gone}"))
    return checks


def case_refused_sign_in_pauses(root):
    """A sign-in that did not work leaves the person's own user, and the next ones do not ask at once."""
    c = signed_in_case(root, "Host *.telimatic.internal\n    User ubuntu\n")
    clock = os.path.join(c.logs, "clock")

    def at(t):
        with open(clock, "w") as f:
            f.write(str(t))
    at(1000)
    refused = ssh_on_terminal(c, SHORT, FAKE_BROWSER_NO="1")
    at(1059)
    soon = ssh_on_terminal(c, FULL)
    at(1060)
    later = ssh_on_terminal(c, FULL, FAKE_BROWSER_NO="1", FAKE_BROWSER_CLOCK="1180")    # nobody answered for 2 minutes
    at(1180 + 90 * 86400)
    night = ssh_on_terminal(c, FULL)
    p = subprocess.run([os.path.join(c.home, ".local/bin/telimatic-login")], env=dict(c.env, FAKE_CA_USER="jsmith"), capture_output=True,
                       text=True, stdin=subprocess.DEVNULL, timeout=120)
    c.agent("-D")
    after = ssh_on_terminal(c, FULL)
    pause = write_home(c, ".cache/telimatic-login/pause", "nobody\n")
    c.agent("-D")
    again = c.run("--step", FAKE_CA_USER="jsmith")
    c.agent("-D")
    by_setup = ssh_on_terminal(c, FULL)
    with open(pause, "w") as f:
        f.write("nobody\n")
    seen = ssh_on_terminal(c, FULL)
    c.agent("-D")
    by_step = ssh_on_terminal(c, FULL)
    return [
        (refused[:2] == ("ubuntu@" + FULL, 1) and refused[2].count("goes on with your own settings") == 1,
         f"refused: ssh goes on with the person's own user, and says it once (not again when it reads the file under the full name): {refused}"),
        (soon[:2] == ("ubuntu@" + FULL, 0) and "To try again now: telimatic-login" in soon[2], f"59 seconds later: no browser: {soon}"),
        (later[:2] == ("ubuntu@" + FULL, 1) and "nobody answered" in later[2], f"60 seconds later: one new try, and nobody answers: {later}"),
        (night[:2] == ("ubuntu@" + FULL, 0) and "telimatic-login" in night[2], f"nobody answered the browser: no new one, 90 days later too: {night}"),
        (p.returncode == 0 and after[:2] == ("jsmith@" + FULL, 1), f"telimatic-login by hand ends the pause: {after}\n" + out_of(p)),
        (again.returncode == 0 and by_setup[:2] == ("jsmith@" + FULL, 1), f"so does the setup script: {by_setup}\n" + out_of(again)),
        (seen[:2] == ("jsmith@" + FULL, 0) and by_step[:2] == ("jsmith@" + FULL, 1), f"and a certificate that came another way: {seen} {by_step}"),
    ]


def case_two_ssh_share_one_sign_in(root):
    c = signed_in_case(root)
    fifo = os.path.join(root, "browser")
    os.mkfifo(fifo)
    a = Terminal(*real_ssh(c, SHORT, FAKE_BROWSER_FIFO=fifo))
    shown = a.read_until("https://google.example/auth")
    b = Terminal(*real_ssh(c, FULL, FAKE_BROWSER_FIFO=fifo))
    waits = b.read_until("another ssh is signing in")
    if shown:
        answer_browser(fifo)
    a.end()
    b.end()
    went, visits = c.log("went"), c.visits() - c.begin
    # A lock that a killed ssh left: its process is gone.
    c.agent("-D")
    dead = subprocess.Popen(["true"])
    dead.wait()
    write_home(c, ".cache/telimatic-login/lock/pid", f"{dead.pid}\n")
    left = ssh_on_terminal(c, FULL)
    gone = not os.path.exists(os.path.join(c.home, ".cache/telimatic-login/lock"))
    # A lock whose process lives on (an ssh that Ctrl-Z stopped). The 150 waits of one second take no time here.
    c.agent("-D")
    write_home(c, ".cache/telimatic-login/lock/pid", f"{os.getpid()}\n")
    c.write_exec(os.path.join(c.bin, "sleep"), "#!/bin/sh\n")
    held = ssh_on_terminal(c, FULL)
    shutil.rmtree(os.path.join(c.home, ".cache/telimatic-login/lock"))
    return [
        (shown and waits and went == ["jsmith@" + FULL] * 2 and visits == 1, f"two at once: one browser, both log in: {went} {visits}\n{a.seen}\n{b.seen}"),
        (left[:2] == ("jsmith@" + FULL, 1), f"a lock with a dead process does not hold ssh back: {left}"),
        (gone, "the lock is gone at the end"),
        (held[1] == 0 and "@" + FULL in held[0] and not held[0].startswith("jsmith@") and "still holds the sign-in" in held[2],
         f"a lock that is never given back: ssh says so and goes on: {held}"),
    ]


def case_own_short_names_stay(root):
    """Names under .oci and .aws that the person has already, in the config or in known_hosts, go where
    they went before, and the run names them. All others are ours."""
    own = ("Host db1.example.oci\n    HostName 192.0.2.7\n    User ubuntu\nHost *.lab.aws\n    HostName lab.example.org\n"
           "Host db.corp.aws\n    User dba\nHost *.prod.aws\n    ProxyJump jump.example.org\nHost * !not.corp.aws\n    Compression yes\n"
           "Host *.oci\n    ServerAliveInterval 30\n")
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn\n"
    want = {"db1.example.oci": "192.0.2.7", "x.lab.aws": "lab.example.org", "db.corp.aws": "db.corp.aws", "x.prod.aws": "x.prod.aws",
            "not.corp.aws": "not.corp.aws", "bastion.client.aws": "bastion.client.aws",
            "ours.example.oci": "ours.example.oci.telimatic.internal", "repost.aws": "repost.aws", SHORT: FULL}

    def view(c):
        return {n: ssh_config_of(c, n)["hostname"] for n in want}
    c = Case(root)
    write_home(c, ".ssh/config", own)
    write_home(c, ".ssh/known_hosts", f"bastion.client.aws,192.0.2.8 {key}ours.example.oci {key}[ours.example.oci.telimatic.internal]:2222 {key}")
    c.first = c.run("--step", "--host", "db.corp.aws", FAKE_CA_USER="jsmith")
    names, text = view(c), ssh_files(c)
    again = c.run("--step", "--no-login")
    return [
        (names == want, f"a name that the person has keeps its place: {names}\n{text}"),
        (all(n in c.first.stdout.partition("Not changed")[2].partition("Until")[0] for n in ("*.lab.aws", "*.prod.aws", "bastion.client.aws", "db.corp.aws", "and 1 more")),
         "the run names them, five at most\n" + c.first.stdout),
        ("ssh db.corp.aws.telimatic.internal\n" in c.first.stdout, "the command to log in has the full name for a name that was left out\n" + c.first.stdout),
        (again.returncode == 0 and ssh_files(c) == text and "nothing to do" in again.stdout, "a later run without a sign-in keeps the lines\n" + out_of(again)),
    ]


def case_own_full_name_lines(root):
    """ssh matches "Host" with the name that was typed. Our lines make ssh read the file again under the
    full name, so a person's own lines for our full names hold for a short name too, with a certificate
    and without one."""
    own = "host *.oci.telimatic.internal db.example.org\n    User blue\n    Port 2222\n"
    c = signed_in_case(root, own)
    without = [(ssh_config_of(c, n)["user"], ssh_config_of(c, n)["port"]) for n in (FULL, SHORT)]
    went = ssh_on_terminal(c, SHORT)
    return [
        (without == [("blue", "2222")] * 2, f"no certificate: the person's own user and port for the full and the short name: {without}"),
        (went[:2] == ("jsmith@" + FULL, 1) and ssh_config_of(c, SHORT)["port"] == "2222", f"with one: our username, and the own port still: {went}"),
    ]


def case_blake_canonicalize_lines(root):
    """A person who has CanonicalizeHostname at the top of the file already: the block goes above it and
    takes over only our short names; for every other name the person's lines work as before."""
    own = ("CanonicalizeHostname yes\nCanonicalDomains telimatic.internal\nCanonicalizeMaxDots 5\nCanonicalizeFallbackLocal yes\n"
           "Host *.oci.telimatic.internal\n    User blue\n    Port 2222\n"
           "Host db.corp.aws\n    User dba\nHost *.prod.aws\n    ProxyJump jump.example.org\nHost gw.oci\n    HostName 192.0.2.9\n"
           "Host c1\n    HostName " + FULL + "\n")
    c = Case(root)
    write_home(c, ".ssh/config", own)
    write_home(c, ".ssh/known_hosts", "bastion.client.aws ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn\n")
    names = ("db.corp.aws", "x.prod.aws", "bastion.client.aws", "gw.oci", "repost.aws", "github.com")
    before = {n: ssh_config_of(c, n)["hostname"] for n in names}
    r = c.run("--step", FAKE_CA_USER="jsmith")
    after = {n: ssh_config_of(c, n)["hostname"] for n in names}
    short = ssh_config_of(c, SHORT)
    text = ssh_files(c)
    again = c.run("--step", FAKE_CA_USER="jsmith")
    # The real ssh on a terminal, with no certificate: the short name, the full name and the person's own alias
    # each open one browser and log in as our user (ssh runs the line in its second reading for the alias).
    c.write_exec(os.path.join(c.bin, "went"), '#!/bin/sh\necho "$1@$2" >> "$FAKE_LOG_DIR/went"\nexit 1\n')
    signed = {}
    for n in ("c1", SHORT, FULL):
        c.agent("-D")
        signed[n] = ssh_on_terminal(c, n)
    held = ssh_on_terminal(c, "c1")
    return [
        (all(s[:2] == ("jsmith@" + FULL, 1) and s[2].count("a browser opens") == 1 for s in signed.values()),
         f"no certificate: one browser each, said once, then our user: {signed}"),
        (held[:2] == ("jsmith@" + FULL, 0), f"the alias with a certificate: our user, no browser: {held}"),
        (r.returncode == 0 and text[0] == ssh_block(c) + own and after == before, f"own names go where they went before: {before} {after}\n" + out_of(r)),
        ((short["hostname"], short["user"], short["port"], short["stricthostkeychecking"]) == (FULL, "jsmith", "2222", "true"),
         f"a short name: the full name, our username, the person's own port, strict host keys: {short}"),
        (again.returncode == 0 and ssh_files(c) == text, "a second run writes the same files\n" + out_of(again)),
    ]


def case_older_block(root):
    """An older run wrote our strict lines into ~/.ssh/config itself, with a closing "Host *". A run now moves
    them to our file and takes that "Host *" out; the person's lines stay."""
    c = Case(root)
    own = "ServerAliveInterval 30\nHost a\n    User al\n"
    write_home(c, ".ssh/config", OLD_SSH_BLOCK + own)
    before = [ssh_g_text(c, n) for n in OTHER_HOSTS]
    r = c.run("--step", "--no-login")
    return [
        (r.returncode == 0 and ssh_files(c) == (ssh_block(c) + own, SSH_OURS), f"the strict lines, in our file\n{ssh_files(c)}\n" + out_of(r)),
        ([ssh_g_text(c, n) for n in OTHER_HOSTS] == before, "ssh -G for other hosts prints what it printed with the older block"),
    ]


def case_older_lines_stay_until_a_sign_in_works(root):
    """Lines of an older run that hold a username: a run whose sign-in does not work changes no byte of them, and
    ssh does what it did. The same command then works, with the username that was there, and writes today's."""
    checks = []
    own = "ServerAliveInterval 30\nHost a\n    User al\n"
    plain = "    User jsmith\n    IdentityAgent SSH_AUTH_SOCK\n"
    match = 'Match host *.telimatic.internal exec "true"\n    User jsmith\n'
    short = "Host *.*.oci *.*.aws\n    HostName %h.telimatic.internal\n    User jsmith\n"
    for name, in_config, in_ours in [("a username in ~/.ssh/config", OLD_SSH_BLOCK.replace("Host *\n", plain + "Host *\n"), None),
                                     ("an older Match line there", OLD_SSH_BLOCK.replace("Host *\n", match + "Host *\n"), None),
                                     ("older lines in our file, with the short names", "", SSH_OURS + short + match)]:
        for args, env in [(("--no-login",), {}), ((), {"FAKE_LOGIN_SAYS": "refused"}), ((), {"FAKE_CA_HEALTH_RC": "1"}),
                          ((), {"FAKE_AGENT_REFUSES": "1"}), ((), {"SSH_AUTH_SOCK": ""})]:
            c = Case(os.path.join(root, str(len(checks))))
            write_home(c, ".ssh/config", (in_config or ssh_block(c)) + own)
            if in_ours:
                write_home(c, ".ssh/telimatic_config", in_ours)
            files = [".ssh/config"] + ([".ssh/telimatic_config"] if in_ours else [])
            before = [c.read(f) for f in files], [ssh_g_text(c, n) for n in [FULL, "web1.east.oci", *OTHER_HOSTS]]
            r = c.run("--step", *args, FAKE_CA_USER="jsmith", **env)
            after = [c.read(f) for f in files], [ssh_g_text(c, n) for n in [FULL, "web1.east.oci", *OTHER_HOSTS]]
            checks.append((r.returncode == (0 if args else 1) and after == before,
                           f"{name}, no sign-in ({args or env}): no byte of the ssh files changes, and ssh does what it did\n" + out_of(r)))
            tried = len(c.logins())
            r = c.run("--step", FAKE_CA_USER="jsmith")
            fresh = Case(os.path.join(root, f"{len(checks)}-fresh"))
            fresh.run("--step", FAKE_CA_USER="jsmith")
            checks.append((r.returncode == 0 and c.logins()[tried:] == [FIRST_LOGIN + " --principal jsmith"]
                           and ssh_files(c) == (ssh_block(c) + own, ssh_files(fresh)[1]),
                           f"{name}: then the same command signs in once, and writes today's lines: {c.logins()}\n{ssh_files(c)}\n" + out_of(r)))
    return checks


def case_shell_that_cannot_run_the_line(root):
    """ssh runs the `exec` line with the person's shell. One that cannot: the command to log in names the user."""
    c = Case(root)
    c.write_exec(os.path.join(c.bin, "oddshell"), "#!/bin/sh\nexit 1\n")
    r = c.run("--step", FAKE_CA_USER="jsmith", FAKE_SSH_SHELL=os.path.join(c.bin, "oddshell"))
    return [(r.returncode == 0 and "ssh jsmith@<server>.telimatic.internal\n" in r.stdout and "does not follow the new lines" in r.stdout
             and "The short name works" not in r.stdout, "the username goes before the @\n" + out_of(r))]


def case_login_command_with_no_path(root):
    """A program with a window can start ssh with an empty PATH: nothing from the current folder may run."""
    c = signed_in_case(root)
    here = os.path.join(root, "here")
    c.write_exec(os.path.join(here, "ssh-add"), f"#!/bin/sh\n: > '{here}/ran'\nexit 1\n")
    p = subprocess.run(["/bin/bash", os.path.join(c.home, ".local/bin/telimatic-login"), "--auto"], env=dict(c.env, PATH=""), cwd=here,
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
    return [(p.returncode == 1 and os.listdir(here) == ["ssh-add"], f"a program in the current folder does not run: {os.listdir(here)}\n" + out_of(p))]


def case_step_too_old(root):
    """A step with no `ssh login --comment` (before 0.26.2) is left alone; the pinned one goes beside it."""
    c = Case(root)
    r = c.run("--show", FAKE_LOGIN_HELP="--principal=name")
    return [(r.returncode == 0 and "too old" in r.stdout and "download step_" in r.stdout, "the plan says so and names the download\n" + out_of(r))]


def case_host_proves_a_login(root):
    c = Case(root)
    ok = c.run("--step", "--host", "host1.example", FAKE_CA_USER="jsmith")
    argv = c.log("ssh-argv")
    denied = c.run("--step", "--host", "host1.example", FAKE_CA_USER="jsmith", FAKE_SSH_MODE="denied")
    return [
        (ok.returncode == 0 and "6. login         : ok" in ok.stdout and "ssh host1.example.telimatic.internal" in ok.stdout,
         "--host with a sign-in: one login at the end, exit 0\n" + out_of(ok)),
        ("jsmith@host1.example.telimatic.internal" in argv and "BatchMode=yes" in argv and "StrictHostKeyChecking=yes" in argv, f"as the username of the certificate: {argv}"),
        (denied.returncode == 1 and "refused the login" in denied.stdout, "a server that refuses: exit 1\n" + out_of(denied)),
    ]


def case_many_keys_warned(root):
    checks = []
    for n in (4, 5):
        c = Case(os.path.join(root, str(n)))
        for i in range(n):
            k = os.path.join(root, f"k{n}{i}")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", k], check=True, stdin=subprocess.DEVNULL)
            c.agent("-q", k)
        r = c.run("--step", "--user", "sam")
        checks.append((r.returncode == 0 and ("Too many authentication failures" in r.stdout) == (n > 4),
                       f"{n} keys before the certificate: {'a' if n > 4 else 'no'} warning\n" + out_of(r)))
    return checks


def case_login_command(root):
    """telimatic-login, the command for the next day: the same sign-in, once, with no question."""
    c = Case(root)
    c.run("--step", FAKE_CA_USER="jsmith")
    path = os.path.join(c.home, ".local/bin/telimatic-login")
    if not os.path.exists(path):
        return [(False, "the sign-in did not write ~/.local/bin/telimatic-login")]

    def call(*args, **env):
        n = c.visits()
        p = subprocess.run([path, *args], env=dict(c.env, FAKE_CA_USER="jsmith", **env), capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=120)
        return p, c.visits() - n
    have, v_have = call()
    force, v_force = call("--force")
    c.agent("-D")
    down, v_down = call(FAKE_CA_HEALTH_RC="1")
    new, v_new = call()
    r = c.run("--uninstall")
    return [
        (have.returncode == 0 and v_have == 0 and "already present" in have.stdout, "with a certificate it opens no browser\n" + out_of(have)),
        (force.returncode == 0 and v_force == 1, f"--force signs in again ({v_force})\n" + out_of(force)),
        (down.returncode == 1 and "WARP" in down.stdout and v_down == 0, "the CA not answering: exit 1, WARP named, no browser\n" + out_of(down)),
        (new.returncode == 0 and v_new == 1, f"with no certificate it signs in once ({v_new})\n" + out_of(new)),
        (c.logins()[-1] == FIRST_LOGIN.replace(" --comment", " --principal jsmith --comment"), f"as the same username: {c.logins()[-1]}"),
        (not os.path.exists(path), "--uninstall removes it\n" + out_of(r)),
    ]


def case_login_command_not_ours(root):
    c = Case(root)
    path = write_home(c, ".local/bin/telimatic-login", "#!/bin/sh\necho mine\n", 0o755)
    r1 = c.run("--step", "--user", "sam")
    before = ssh_files(c)
    r2 = c.run("--uninstall")
    return [(r1.returncode == 0 and "is not ours" in r1.stdout and os.path.exists(path) and c.read(".local/bin/telimatic-login") == b"#!/bin/sh\necho mine\n",
             "a telimatic-login that is not ours is never changed or removed\n" + out_of(r1) + out_of(r2)),
            ("ssh sam@<server>.telimatic.internal" in r1.stdout and "Match" not in r1.stdout and before == (ssh_block(c), SSH_OURS),
             f"and ssh gets no line that would run it; the command to log in names the user\n{r1.stdout}{before}")]


def case_second_run_changes_nothing(root):
    c = Case(root)
    r1 = c.run("--step", "--no-login")
    paths = [os.path.join(c.home, p) for p in (".step/config/defaults.json", ".step/certs/telimatic-internal-root-ca.crt")]
    if r1.returncode != 0 or not all(os.path.exists(p) for p in paths):
        return [(False, "first run did not write step's settings\n" + out_of(r1))]
    # Backdate both files, so a rewrite on the second run shows as a new mtime.
    for p in paths:
        os.utime(p, ns=(1_000_000_000, 1_000_000_000))
    before = [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in paths]
    r2 = c.run("--step", "--no-login")
    after = [(open(p, "rb").read(), os.stat(p).st_mtime_ns) for p in paths]
    return [
        (r2.returncode == 0, "second run exits 0\n" + out_of(r2)),
        (before == after, "second run rewrites neither file (same bytes, same mtime)"),
        ("already point at" in r2.stdout, "second run says the settings are already there\n" + r2.stdout),
        (c.login_argv() is None, "--no-login does not sign in"),
    ]


def case_other_ca_left_alone(root):
    c = Case(root)
    other = b'{\n  "ca-url": "https://ca.example.org",\n  "root": "/somewhere/root.crt"\n}\n'
    os.makedirs(os.path.join(c.home, ".step/config"))
    with open(os.path.join(c.home, ".step/config/defaults.json"), "wb") as f:
        f.write(other)
    r = c.run("--step", "--user", "sam")
    return [
        (r.returncode == 0, "exits 0\n" + out_of(r)),
        (c.read(".step/config/defaults.json") == other, "another CA's defaults.json is left byte for byte"),
        (c.login_argv() is None, "no sign-in against another CA's settings"),
        (f"--ca-url {CA_URL} --root" in r.stdout, "it prints the sign-in with --ca-url and --root instead\n" + r.stdout),
    ]


def case_ca_unreachable_fails(root):
    c = Case(root)
    r = c.run("--step", FAKE_CA_HEALTH_RC="1")
    return [
        (r.returncode == 1, "the CA not answering ends with exit 1\n" + out_of(r)),
        (c.login_argv() is None, "no sign-in is tried when the CA does not answer"),
        ("WARP" in r.stdout, "it tells the person to turn on WARP"),
    ]


def case_login_failure_fails(root):
    """Each refusal gets the words that help: the texts are step's and the login server's own."""
    checks = []
    for says, env, want in [
            ("The request could not be completed: this Google account is not on the people list (inventory users).", {}, "--user ext-<your name>"),
            ("The request lacked necessary authorization to be completed. Please see the certificate authority logs for more info.", {}, "has no login on our servers"),
            ("something else", {}, "Did the browser open?"),
            ("", {"FAKE_AGENT_REFUSES": "1"}, "The key agent of this terminal did not take the certificate"),
            ("", {"SSH_AUTH_SOCK": ""}, "no key agent in this terminal")]:
        c = Case(os.path.join(root, str(len(checks))))
        r = c.run("--step", "--user", "sam", FAKE_LOGIN_SAYS=says, **env)
        checks.append((r.returncode == 1 and want in r.stdout and "DONE. You are signed in" not in r.stdout
                       and "User sam" not in "".join(ssh_files(c)) and not any("telimatic-login" in f for f in c.files()),
                       f"a sign-in that fails ({says or env}): exit 1, says {want!r}, writes no username\n" + out_of(r)))
        checks.append((len(c.logins()) <= 1, f"and no second browser: {c.logins()}"))
    return checks


def case_checksum_mismatch_installs_nothing(root):
    c = Case(root, step=False, uname=("Darwin", "arm64"))
    r = c.run("--step", "--no-login")
    name = PINS[("Darwin", "arm64")][0]
    return [
        (r.returncode != 0, "a download that is not the pinned archive fails the run\n" + out_of(r)),
        ("SHA-256 MISMATCH" in r.stderr, "it names the SHA-256 mismatch"),
        (c.curl_urls() == [f"https://github.com/smallstep/cli/releases/download/v0.31.0/{name}"],
         f"it fetched the pinned release's macOS arm64 archive: {c.curl_urls()}"),
        (c.files() == [], f"nothing is installed, no login file is changed: {c.files()}"),
    ]


def case_path_line_goes_in_once(root):
    checks = []
    # Ours, from an earlier run, but not on this PATH: the line goes into the login file once.
    c = Case(os.path.join(root, "zsh"), step=False)
    Case.write_exec(os.path.join(c.home, ".local/bin/step"), FAKE_STEP)
    r1 = c.run("--step", "--no-login")
    r2 = c.run("--step", "--no-login")
    zprofile = c.read(".zprofile").decode() if os.path.exists(os.path.join(c.home, ".zprofile")) else ""
    checks += [
        (r1.returncode == 0 and r2.returncode == 0, "two runs exit 0\n" + out_of(r1) + out_of(r2)),
        (zprofile.count('export PATH="$HOME/.local/bin:$PATH"') == 1, f"zsh: ~/.zprofile carries the PATH line once:\n{zprofile}"),
    ]
    # bash with an existing ~/.profile: the line goes there, and no ~/.bash_profile appears
    # (bash would then stop reading ~/.profile).
    c = Case(os.path.join(root, "bash"), step=False)
    Case.write_exec(os.path.join(c.home, ".local/bin/step"), FAKE_STEP)
    with open(os.path.join(c.home, ".profile"), "w") as f:
        f.write("# the person's own\n")
    r = c.run("--step", "--no-login", SHELL="/bin/bash")
    profile = c.read(".profile").decode()
    checks += [
        (r.returncode == 0, "bash run exits 0\n" + out_of(r)),
        (profile.startswith("# the person's own\n") and 'export PATH="$HOME/.local/bin:$PATH"' in profile,
         f"bash: the line is appended to the existing ~/.profile:\n{profile}"),
        (not os.path.exists(os.path.join(c.home, ".bash_profile")), "bash: no ~/.bash_profile is created"),
    ]
    return checks


def case_bad_input_refused(root):
    checks = []
    for args, why in [(["--user", "Sam;rm"], "a username with other characters"),
                      (["--user", "sam@example.org"], "an email as the username"),
                      (["--user", "-oProxyCommand"], "a username that starts with -")]:
        c = Case(os.path.join(root, str(len(checks))))
        r = c.run("--step", *args)
        checks.append((r.returncode != 0 and c.files() == [] and c.login_argv() is None,
                       f"{why} is refused before anything is written\n" + out_of(r)))
    return checks


def case_old_email_option_still_runs(root):
    """--email was needed before 2026-12-21: an old command line still works, and says it is not needed."""
    c = Case(root)
    r = c.run("--step", "--email", "Sam@Example.org", "--user", " sam ")
    return [(r.returncode == 0 and c.logins() == [FIRST_LOGIN + " --principal sam"] and "--email is not needed" in r.stdout,
             f"--email is accepted and not used, spaces around the username are trimmed: {c.logins()}\n" + out_of(r))]


def case_macos_trust_refused(root):
    """M1: the trust step fails (a cancelled dialog). The run fails, the certificate this run
    added is taken out, and the next run does not call it done."""
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    r1 = c.run("--ca-only", "--yes", FAKE_TRUST_RC="1")
    present_after_1 = c.kc("present")
    r2 = c.run("--ca-only", "--yes", FAKE_TRUST_RC="1")
    adds = [l for l in c.log("security") if l.startswith("add-trusted-cert")]
    return [
        (r1.returncode != 0 and "NOT trusted" in r1.stderr, "a refused trust step fails the run and says NOT trusted\n" + out_of(r1)),
        (not present_after_1 and not c.kc("trusted"), "the certificate the run added is taken out again (no untrusted copy stays)"),
        ("already trusted" not in r2.stdout and r2.returncode != 0 and len(adds) == 2,
         f"the next run does not call it done and tries again ({len(adds)} add-trusted-cert calls)\n" + out_of(r2)),
    ]


def case_macos_trust_ok(root):
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    r1 = c.run("--ca-only", "--yes")
    r2 = c.run("--ca-only", "--yes")
    adds = [l for l in c.log("security") if l.startswith("add-trusted-cert")]
    return [
        (r1.returncode == 0 and c.kc("present") and c.kc("trusted"), "the certificate is added and trusted\n" + out_of(r1)),
        ("-k" in c.log("sudo"), f"sudo's cached password is dropped after the CA part: {c.log('sudo')}"),
        (r2.returncode == 0 and "already trusted" in r2.stdout and len(adds) == 1,
         f"a second run says already trusted and adds nothing ({len(adds)} add calls)\n" + out_of(r2)),
    ]


def case_macos_present_untrusted(root):
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    os.makedirs(os.path.join(c.logs, "kc"))
    open(os.path.join(c.logs, "kc", "present"), "w").close()
    r = c.run("--ca-only", "--yes")
    return [
        ("NOT trusted" in r.stdout and "already trusted, no change" not in r.stdout,
         "the plan names a present but untrusted certificate as NOT trusted\n" + out_of(r)),
        (r.returncode == 0 and c.kc("present") and c.kc("trusted"), "the run sets its trust"),
        (not any(l.startswith("delete-certificate") for l in c.log("security")), "a certificate that was there before is not deleted"),
    ]


def case_macos_uninstall_removes_trust(root):
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    r1 = c.run("--ca-only", "--yes")
    r2 = c.run("--uninstall")
    deletes = [l for l in c.log("security") if l.startswith("delete-certificate")]
    return [
        (r1.returncode == 0 and r2.returncode == 0, "install then --uninstall exit 0\n" + out_of(r1) + out_of(r2)),
        (len(deletes) == 1 and " -t " in f" {deletes[0]} ", f"--uninstall deletes with -t (the trust settings too): {deletes}"),
        (not c.kc("present") and not c.kc("trusted"), "after --uninstall the certificate and its trust are gone"),
    ]


def case_under_sudo_skips_step(root):
    c = Case(root, uname=("Darwin", "arm64"))
    r = c.run("--yes", "--user", "sam", FAKE_UID="0", SUDO_USER="sam")
    return [
        (r.returncode == 0 and "skipped under sudo" in r.stdout, "under sudo the plan says the step parts are skipped\n" + out_of(r)),
        (c.kc("trusted"), "the CA part still runs (as root, with no sudo)"),
        (not any(f.startswith((".step", ".local", ".ssh")) for f in c.files()) and c.login_argv() is None,
         f"no step file is written and no sign-in is tried: {c.files()}"),
    ]


def case_uninstall_step_settings(root):
    checks = []
    c = Case(os.path.join(root, "ours"), uname=("Darwin", "arm64"))
    c.run("--step", "--no-login")
    r = c.run("--uninstall")
    checks.append((r.returncode == 0 and not os.path.exists(os.path.join(c.home, ".step/config/defaults.json"))
                   and not os.path.exists(os.path.join(c.home, ".step/certs/telimatic-internal-root-ca.crt")),
                   "--uninstall removes our step settings and root\n" + out_of(r)))
    c = Case(os.path.join(root, "other"), uname=("Darwin", "arm64"))
    other = b'{"ca-url": "https://ca.example.org"}\n'
    os.makedirs(os.path.join(c.home, ".step/config"))
    with open(os.path.join(c.home, ".step/config/defaults.json"), "wb") as f:
        f.write(other)
    r = c.run("--uninstall")
    checks.append((r.returncode == 0 and c.read(".step/config/defaults.json") == other,
                   "--uninstall leaves another CA's defaults.json byte for byte\n" + out_of(r)))
    return checks


def case_own_step_at_other_version_is_replaced(root):
    c = Case(root, step=False, uname=("Linux", "x86_64"))
    Case.write_exec(os.path.join(c.home, ".local/bin/step"), FAKE_STEP.replace("0.31.0", "0.30.0"))
    r = c.run("--show")
    return [("download step_linux_0.31.0" in r.stdout and "use " + os.path.join(c.home, ".local/bin/step") not in r.stdout,
             "our own step at 0.30.0 is replaced by the pinned 0.31.0, not used\n" + out_of(r))]


def case_cut_download_runs_nothing(root):
    """L1: a prefix of the script on standard input (the `curl | bash` shape) runs nothing: cut
    just after the last `main` (which would otherwise run main with NO options: an install in
    place of the --show asked for), and cut in the middle."""
    checks = []
    with open(SH) as f:
        full = f.read()
    at = full.rindex('main "$@"') + len("main")
    for i, cut in enumerate((full[:at], full[:at + 1], full[:len(full) // 2])):
        c = Case(os.path.join(root, str(i)))
        r = c.run_stdin(cut, "--show")
        checks.append(("Telimatic internal root CA" not in r.stdout and c.files() == [] and c.log("sudo") == [],
                       f"a download cut at byte {len(cut)} of {len(full)} runs nothing\n" + out_of(r)))
    c = Case(os.path.join(root, "full"))
    r = c.run_stdin(full, "--show")
    checks.append((r.returncode == 0 and "nothing was changed" in r.stdout, "the whole script on standard input runs --show\n" + out_of(r)))
    return checks


def host_ca_line():
    # The published line (ssh/known_hosts), read independently of the scripts.
    with open(KNOWN_HOSTS_FILE) as f:
        lines = [l for l in f.read().splitlines() if l.startswith("@cert-authority ")]
    assert len(lines) == 1, f"ssh/known_hosts holds {len(lines)} @cert-authority lines"
    return lines[0]


HOST_CA_MARK = "# added by telimatic-setup: the Telimatic SSH host CA (get.telimatic.com/setup)"


def case_host_ca_written_once(root):
    """Part 4: the @cert-authority line goes into ~/.ssh/known_hosts once, under its comment line,
    after the person's own lines (one with no final newline is not joined onto), and a second run
    leaves the file as it is."""
    c = Case(root)
    os.makedirs(os.path.join(c.home, ".ssh"))
    with open(os.path.join(c.home, ".ssh/known_hosts"), "w") as f:
        f.write("old.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn")   # no final newline
    r1 = c.run("--step", "--no-login")
    after1 = c.read(".ssh/known_hosts")
    r2 = c.run("--step", "--no-login")
    expected = ("old.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn\n" + HOST_CA_MARK + "\n" + host_ca_line() + "\n").encode()
    return [
        (r1.returncode == 0 and r2.returncode == 0, "two --step runs exit 0\n" + out_of(r1) + out_of(r2)),
        (after1 == expected, f"known_hosts is the person's line, then our comment and the CA line:\n{after1!r}"),
        (c.read(".ssh/known_hosts") == expected, "a second run adds nothing"),
        ("SSH host CA: already in" in r2.stdout, "the second run says the line is already there\n" + r2.stdout),
    ]


def case_host_ca_new_ssh_dir(root):
    c = Case(root)
    r = c.run("--step", "--no-login")
    mode = os.stat(os.path.join(c.home, ".ssh")).st_mode & 0o777 if os.path.isdir(os.path.join(c.home, ".ssh")) else None
    return [
        (r.returncode == 0 and c.read(".ssh/known_hosts") == (HOST_CA_MARK + "\n" + host_ca_line() + "\n").encode(),
         "with no ~/.ssh, it is made and known_hosts holds our two lines\n" + out_of(r)),
        (mode == 0o700, f"a new ~/.ssh is mode 0700 ({oct(mode) if mode is not None else None})"),
    ]


def case_uninstall_host_ca(root):
    """--uninstall takes out exactly our two lines; the person's lines and the file's mode stay."""
    c = Case(root, uname=("Darwin", "arm64"))
    own = "a.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA1\n@cert-authority *.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2\n"
    os.makedirs(os.path.join(c.home, ".ssh"))
    path = os.path.join(c.home, ".ssh/known_hosts")
    with open(path, "w") as f:
        f.write(own)
    os.chmod(path, 0o600)
    r1 = c.run("--step", "--no-login")
    had = host_ca_line().encode() in c.read(".ssh/known_hosts")
    r2 = c.run("--uninstall")
    r3 = c.run("--uninstall")
    return [
        (r1.returncode == 0 and had, "--step added the line first\n" + out_of(r1)),
        (r2.returncode == 0 and c.read(".ssh/known_hosts") == own.encode(),
         f"--uninstall leaves the person's lines byte for byte:\n{c.read('.ssh/known_hosts')!r}\n" + out_of(r2)),
        (os.stat(path).st_mode & 0o777 == 0o600, "the file keeps its mode 0600"),
        (r3.returncode == 0 and "nothing to remove" in r3.stdout, "a second --uninstall says there is nothing to remove\n" + out_of(r3)),
    ]


# ---- Part 4, our ssh settings (StrictHostKeyChecking yes for *.telimatic.internal) ----
SSH_BEGIN = "# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>\n"
SSH_END = "# <<< telimatic-setup <<<\n"
STRICT = "Host *.telimatic.internal\n    StrictHostKeyChecking yes\n"
SSH_OURS = "# written by telimatic-setup (get.telimatic.com/setup): ssh settings for our servers only\n" + STRICT
OLD_SSH_BLOCK = SSH_BEGIN + STRICT + "Host *\n" + SSH_END     # what a run before 2026-12-22 wrote into ~/.ssh/config


def ssh_block(c):
    """The block at the top of ~/.ssh/config: it reads our file, and holds no "Host" line."""
    return SSH_BEGIN + f'Include "{c.home}/.ssh/telimatic_config"\n' + SSH_END


def ssh_files(c):
    """The text of ~/.ssh/config and of our file."""
    return c.read(".ssh/config").decode(), c.read(".ssh/telimatic_config").decode()


def ssh_config_of(c, name):
    """All that the REAL ssh would use for NAME with the case's ~/.ssh/config and key agent.
    ssh runs the block's `exec` line with $SHELL, so that is a shell that is here."""
    cfg = os.path.join(c.home, ".ssh/config")
    out = subprocess.run([REAL_SSH, "-G", "-F", cfg if os.path.exists(cfg) else "/dev/null", name],
                         env=dict(c.env, SHELL="/bin/sh"), capture_output=True, text=True,
                         stdin=subprocess.DEVNULL, timeout=60).stdout
    return dict(l.split(" ", 1) for l in out.splitlines() if " " in l)


def ssh_g_text(c, name):
    """Every line of the REAL `ssh -G NAME` with the case's ~/.ssh/config."""
    cfg = os.path.join(c.home, ".ssh/config")
    r = subprocess.run([REAL_SSH, "-G", "-F", cfg if os.path.exists(cfg) else "/dev/null", name], env=dict(c.env, SHELL="/bin/sh"),
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    return r.stdout if r.returncode == 0 else f"exit {r.returncode}: {r.stderr}"


def ssh_g(c, name, key="stricthostkeychecking"):
    return ssh_config_of(c, name).get(key)


def write_home(c, rel, text, mode=0o600):
    path = os.path.join(c.home, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


OTHER_HOSTS = ("other.example.org", "a", "gh", "x.lab.aws", "deploy@build.example.net")


def case_other_hosts_do_not_change(root):
    """A person's other ssh hosts must not change at all: all that the real `ssh -G` prints for them is
    the same before the run, after it, after a sign-in, and after --uninstall. The person's file starts
    with lines that have no "Host" above them: a "Host" line of ours in that file would take those lines
    away from the other hosts."""
    c = Case(root)
    more = write_home(c, ".ssh/more", "Host x.lab.aws\n    HostName lab.example.org\n")
    own = ("User bob\nServerAliveInterval 30\nIdentityFile ~/.ssh/id_work\nIdentityFile ~/.ssh/id_old\n" f"Include {more}\n"
           "Host a\n    User al\n    Port 2222\nHost gh\n    HostName github.com\n    IdentitiesOnly yes\n"
           "Match host build.example.net user deploy\n    ProxyJump jump.example.org\nHost *\n    Compression yes\n    ForwardAgent yes\n")
    write_home(c, ".ssh/config", own)
    before = {n: ssh_g_text(c, n) for n in OTHER_HOSTS}
    ours = ssh_g_text(c, FULL)
    runs = {}
    for step, args in (("the strict lines", ("--step", "--no-login")), ("a sign-in", ("--step",))):
        runs[step] = (c.run(*args, FAKE_CA_USER="jsmith").returncode, {n: ssh_g_text(c, n) for n in OTHER_HOSTS}, ssh_g(c, FULL), ssh_g(c, FULL, "user"), ssh_files(c)[0])
    out = c.run("--uninstall")
    return [
        ("user bob\n" in before["other.example.org"] and "serveraliveinterval 30\n" in before["gh"] and "proxyjump jump.example.org\n" in before["deploy@build.example.net"],
         f"control: the person's own lines count for other hosts\n{before}"),
        *[(rc == 0 and after == before, f"after {step}, ssh -G for {len(before)} other hosts prints the same, line for line: {[n for n in before if after[n] != before[n]]}")
          for step, (rc, after, _, _, _) in runs.items()],
        ([r[2:4] for r in runs.values()] == [("true", "bob"), ("true", "jsmith")] and "stricthostkeychecking ask\n" in ours,
         f"control: for our server it changed: {[r[2:4] for r in runs.values()]}"),
        (all(r[4] == ssh_block(c) + own for r in runs.values()), "the person's file gets the Include block and no Host line"),
        (out.returncode == 0 and {n: ssh_g_text(c, n) for n in OTHER_HOSTS} == before and ssh_g_text(c, FULL) == ours
         and c.read(".ssh/config").decode() == own and ".ssh/telimatic_config" not in c.files(),
         "after --uninstall, all is as it was, and our file is gone\n" + out_of(out)),
    ]


def case_ssh_config_block_on_top(root):
    """The block goes at the TOP of ~/.ssh/config, above a person's own GLOBAL lines (no Host line
    first) that turn host-key checking off; the real ssh then refuses an unknown key for
    *.telimatic.internal only, and the person's global lines still hold for every other host (ssh
    keeps the "Host" lines of an included file inside it). A second run leaves the files as they are."""
    c = Case(root)
    own = "User bob\nProxyJump jump.example.org\nStrictHostKeyChecking no\nServerAliveInterval 30"   # no final newline
    path = write_home(c, ".ssh/config", own, 0o640)
    before = ssh_g(c, "host1.telimatic.internal")
    r1 = c.run("--step", "--no-login")
    after1 = c.read(".ssh/config")
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))
    r2 = c.run("--step", "--no-login")
    return [
        (REAL_SSH != "", "an OpenSSH client is installed (the rig asks the real ssh -G)"),
        (before == "false", f"control: the person's own config turns checking off for every host ({before})"),
        (r1.returncode == 0 and r2.returncode == 0, "two --step runs exit 0\n" + out_of(r1) + out_of(r2)),
        (after1 == (ssh_block(c) + own + "\n").encode(), f"the block, then the person's lines:\n{after1!r}"),
        (ssh_g(c, "host1.telimatic.internal") == "true", "ssh -G: strict for a *.telimatic.internal name"),
        (ssh_g(c, "other.example.org") == "false", "ssh -G: the person's own setting still holds for other names"),
        ((ssh_g(c, "other.example.org", "user"), ssh_g(c, "other.example.org", "proxyjump")) == ("bob", "jump.example.org"),
         "ssh -G: the person's global User and ProxyJump still hold for other names"),
        (os.stat(path).st_mode & 0o777 == 0o640, "the file keeps its mode"),
        (c.read(".ssh/config") == after1 and os.stat(path).st_mtime_ns == 1_000_000_000,
         "a second run rewrites nothing (same bytes, same mtime)"),
        ("already reads our settings" in r2.stdout, "the second run says that all is already there\n" + r2.stdout),
    ]


def case_ssh_config_new_file(root):
    c = Case(root)
    r = c.run("--step", "--no-login")
    paths = [os.path.join(c.home, ".ssh", n) for n in ("config", "telimatic_config")]
    modes = [oct(os.stat(p).st_mode & 0o777) if os.path.exists(p) else None for p in paths]
    return [
        (r.returncode == 0 and ssh_files(c) == (ssh_block(c), SSH_OURS),
         f"with no ~/.ssh/config, it is made and holds the block only: {ssh_files(c)}\n" + out_of(r)),
        (modes == ["0o600"] * 2, f"both new files are mode 0600 ({modes})"),
        ([f for f in c.files() if f.startswith(".ssh/telimatic_config")] == [".ssh/telimatic_config"], "no half-written copy of our file stays"),
    ]


def case_ssh_own_file_of_that_name(root):
    """A ~/.ssh/telimatic_config that this script did not write is the person's: the run stops, says
    what to do, and changes neither file; --uninstall leaves it."""
    c = Case(root)
    write_home(c, ".ssh/config", "Host a\n    User al\n")
    write_home(c, ".ssh/telimatic_config", "Host b\n    User bo\n")
    before = ssh_files(c)
    r = c.run("--step", "--no-login")
    after = ssh_files(c)
    out = c.run("--uninstall")
    return [
        (r.returncode != 0 and "is not a file of this script" in r.stderr and after == before, f"stops, both files as they were: {after}\n" + out_of(r)),
        (out.returncode == 0 and ssh_files(c) == before, "--uninstall leaves the person's file\n" + out_of(out)),
    ]


def case_ssh_config_block_moved_to_top(root):
    """A block that is no longer first (a line was put above it by hand) loses to that line, so the
    run moves it back to the top, once."""
    c = Case(root)
    above = "Host *.telimatic.internal\n    StrictHostKeyChecking ask\n"
    write_home(c, ".ssh/config", above + ssh_block(c) + "Host b\n    User bo\n")
    write_home(c, ".ssh/telimatic_config", SSH_OURS)
    before = ssh_g(c, "host1.telimatic.internal")
    r = c.run("--step", "--no-login")
    return [
        (before == "ask", f"control: the line above the block wins while the block is not first ({before})"),
        (r.returncode == 0 and c.read(".ssh/config") == (ssh_block(c) + above + "Host b\n    User bo\n").encode(),
         f"the block is moved to the top, and the other lines keep their order:\n{c.read('.ssh/config')!r}\n" + out_of(r)),
        (ssh_g(c, "host1.telimatic.internal") == "true", "ssh -G: strict again"),
    ]


def case_ssh_config_broken_block_refused(root):
    """A start line with no end line (or the end first) would make a rewrite drop the person's lines:
    the run stops, names the fix, and leaves the file byte for byte."""
    checks = []
    for name, text in [("start only", SSH_BEGIN + "Host a\n    User al\n"),
                       ("end first", SSH_END + "Host a\n" + SSH_BEGIN + "Host b\n")]:
        c = Case(os.path.join(root, name.replace(" ", "-")))
        write_home(c, ".ssh/config", text)
        r = c.run("--step", "--no-login")
        checks.append((r.returncode != 0 and "broken telimatic-setup block" in r.stderr + r.stdout
                       and c.read(".ssh/config") == text.encode() and ".ssh/telimatic_config" not in c.files(),
                       f"{name}: refused, file unchanged\n" + out_of(r)))
    return checks


def case_uninstall_ssh_config(root):
    """--uninstall takes out exactly the block; the person's lines and the file's mode stay."""
    c = Case(root, uname=("Darwin", "arm64"))
    own = "Host a\n    User al\n"
    path = write_home(c, ".ssh/config", own, 0o600)
    r1 = c.run("--step", "--no-login")
    had = ssh_files(c) == (ssh_block(c) + own, SSH_OURS)
    r2 = c.run("--uninstall")
    r3 = c.run("--uninstall")
    return [
        (r1.returncode == 0 and had, "--step added the block first\n" + out_of(r1)),
        (r2.returncode == 0 and c.read(".ssh/config") == own.encode() and ".ssh/telimatic_config" not in c.files(),
         f"--uninstall takes our file away and leaves the person's lines byte for byte:\n{c.read('.ssh/config')!r}\n" + out_of(r2)),
        (os.stat(path).st_mode & 0o777 == 0o600, "the file keeps its mode 0600"),
        (r3.returncode == 0 and "no telimatic-setup block" in r3.stdout, "a second --uninstall says there is nothing to remove\n" + out_of(r3)),
    ]


def case_verify_strict_host_keys(root):
    """--verify reads what ssh itself will do (ssh -G): strict is ok; a line above the block that
    wins over it, or an ssh that cannot tell, exits 1 and says why."""
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    full_install(c)
    ok = c.run("--verify")
    cfg = c.read(".ssh/config").decode()
    write_home(c, ".ssh/config", "Host *\n    StrictHostKeyChecking accept-new\n" + cfg)
    lost = c.run("--verify")
    no_g = c.run("--verify", FAKE_SSH_NO_G="1")
    return [
        (ok.returncode == 0 and "ok, ssh refuses an unknown host key" in ok.stdout, "strict: --verify is ok\n" + out_of(ok)),
        (lost.returncode == 1 and "NOT strict: ssh -G says StrictHostKeyChecking accept-new" in lost.stdout
         and "Run the script with --step" in lost.stdout, "a line above the block wins: exit 1, named\n" + out_of(lost)),
        (no_g.returncode == 1 and "CANNOT CHECK" in no_g.stdout, "no answer from ssh -G: exit 1\n" + out_of(no_g)),
        (c.log("ssh-argv") == [], "--verify with no --host logs in nowhere"),
    ]


def case_stale_copy_stops(root):
    """A .telimatic-setup.bak beside ~/.ssh/config or known_hosts is what a cut write leaves: the
    person's file as it was. The next run (install or uninstall) stops, names it, and changes
    neither file, so the copy is never overwritten."""
    checks = []
    for rel, args in [(".ssh/config", ("--step", "--no-login")), (".ssh/config", ("--uninstall",)),
                      (".ssh/known_hosts", ("--step", "--no-login")), (".ssh/known_hosts", ("--uninstall",))]:
        c = Case(os.path.join(root, str(len(checks))))
        write_home(c, rel, ssh_block(c) if rel.endswith("config") else "")
        write_home(c, rel + ".telimatic-setup.bak", "Host a\n    User al\n")
        before = (c.read(rel), c.read(rel + ".telimatic-setup.bak"))
        r = c.run(*args)
        checks.append((r.returncode != 0 and "an earlier run was cut while it wrote" in r.stdout + r.stderr
                       and (c.read(rel), c.read(rel + ".telimatic-setup.bak")) == before,
                       f"{rel} with a copy beside it, {' '.join(args)}: stops, both files unchanged\n" + out_of(r)))
    return checks


def case_readonly_config_goes_on(root):
    """A ~/.ssh/config this user may not write (a read-only link, as Nix home-manager makes): the
    run writes our file, prints the block to add by hand, leaves the config and no copy, and still signs in.
    With the block there by hand, the next run has nothing to print, and the sign-in lines go into our file."""
    if os.geteuid() == 0:
        print("SKIP  case_readonly_config_goes_on: root may write a mode 0444 file (CI runs it as a normal user)")
        return []
    c = Case(root)
    path = write_home(c, ".ssh/config", "Host a\n    User al\n", 0o444)
    r = c.run("--step", "--user", "sam")
    same = c.read(".ssh/config") == b"Host a\n    User al\n"
    os.chmod(path, 0o644)
    write_home(c, ".ssh/config", ssh_block(c) + "Host a\n    User al\n", 0o444)
    again = c.run("--step", "--user", "sam")
    return [(r.returncode == 0 and "is not writable, so it was NOT changed" in r.stdout and f'    Include "{c.home}/.ssh/telimatic_config"\n' in r.stdout
             and same and not os.path.exists(path + ".telimatic-setup.bak") and c.login_argv() is not None,
             "a read-only config: block printed, file unchanged, no copy, sign-in still runs\n" + out_of(r)),
            (again.returncode == 0 and "NOT changed" not in again.stdout and ssh_g(c, FULL) == "true" and ssh_g(c, FULL, "user") == "sam"
             and ssh_files(c)[0] == ssh_block(c) + "Host a\n    User al\n",
             f"with the block added by hand, ssh has the strict line and the username\n{ssh_files(c)}\n" + out_of(again))]


def case_verify_alias(root):
    """ssh matches our lines against the name typed, so an alias of the person's own (Host b1 /
    HostName b1....telimatic.internal) is not covered: --verify names it and exits 1, and is ok
    again once the alias has its own StrictHostKeyChecking yes. An alias to another host is fine."""
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    full_install(c)
    cfg = c.read(".ssh/config").decode()
    write_home(c, ".ssh/config", cfg + "Host b1\n    HostName b1.example.telimatic.internal\nHost gh\n    HostName github.com\n")
    gap = c.run("--verify")
    write_home(c, ".ssh/config", cfg + "Host b1\n    HostName b1.example.telimatic.internal\n    StrictHostKeyChecking yes\nHost gh\n    HostName github.com\n")
    fixed = c.run("--verify")
    return [
        (ssh_g(c, "b1") == "true", "control: with its own line, ssh -G says strict for the alias"),
        (gap.returncode == 1 and "NOT strict for your alias b1" in gap.stdout and "alias gh" not in gap.stdout,
         "an alias to one of our hosts is named, exit 1; an alias to another host is not\n" + out_of(gap)),
        (fixed.returncode == 0 and "NOT strict for your alias" not in fixed.stdout, "with its own line the alias is ok\n" + out_of(fixed)),
    ]


def full_install(c):
    """macOS fakes: CA trusted (fake security, sudo allowed), step settings, host CA, and a
    certificate in the fake agent. Returns the run."""
    return c.run("--yes", "--user", "sam")


def case_verify_all_in_place(root):
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    r1 = full_install(c)
    before = (c.files(), c.read(".ssh/known_hosts"))
    r2 = c.run("--verify")
    return [
        (r1.returncode == 0, "the full install exits 0\n" + out_of(r1)),
        (r2.returncode == 0 and "every part is in place" in r2.stdout, "--verify after a full install exits 0\n" + out_of(r2)),
        ((c.files(), c.read(".ssh/known_hosts")) == before, "--verify changes nothing"),
        (c.log("ssh-argv") == [], "--verify with no --host logs in nowhere"),
    ]


def case_verify_names_what_is_missing(root):
    c = Case(root)
    r = c.run("--verify")
    return [
        (r.returncode == 1, "--verify on a machine with nothing set up exits 1\n" + out_of(r)),
        ("3. step settings : MISSING" in r.stdout and "4. SSH host CA   : MISSING" in r.stdout
         and "5. sign-in       : NO certificate" in r.stdout, "it names each missing part\n" + r.stdout),
        (c.files() == [], f"--verify writes nothing in HOME (found {c.files()})"),
    ]


def case_verify_ca_not_answering(root):
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    full_install(c)
    r = c.run("--verify", FAKE_CA_HEALTH_RC="1")
    return [(r.returncode == 1 and "does NOT answer" in r.stdout and "WARP" in r.stdout,
             "--verify with the CA not answering exits 1 and names WARP\n" + out_of(r))]


def case_verify_host(root):
    """--verify --host logs in once, in batch mode with strict host-key checking, as --user, to the
    host's telimatic.internal name; each ssh outcome gets its own exit code and words."""
    c = Case(root, uname=("Darwin", "arm64"), allow_sudo=True)
    full_install(c)
    ok = c.run("--verify", "--user", "sam", "--host", "host1.example")
    argv = c.log("ssh-argv")
    hostkey = c.run("--verify", "--user", "sam", "--host", "host1.example", FAKE_SSH_MODE="hostkey")
    denied = c.run("--verify", "--user", "sam", "--host", "host1.example.telimatic.internal", FAKE_SSH_MODE="denied")
    return [
        (ok.returncode == 0 and "6. login         : ok" in ok.stdout, "a login that works: exit 0\n" + out_of(ok)),
        (argv[-2:] == ["sam@host1.example.telimatic.internal", "true"]
         and "BatchMode=yes" in argv and "StrictHostKeyChecking=yes" in argv,
         f"ssh runs in batch mode, strict host-key checking, as sam at the telimatic.internal name: {argv}"),
        (hostkey.returncode == 1 and "did not accept the host key" in hostkey.stdout,
         "a host key ssh refuses: exit 1, and it names the host key\n" + out_of(hostkey)),
        (denied.returncode == 1 and "the host key is fine" in denied.stdout and "refused the login" in denied.stdout,
         "a refused login: exit 1, host key fine, login refused\n" + out_of(denied)),
        (c.log("ssh-argv")[-2] == "sam@host1.example.telimatic.internal", "a full name is not given the suffix twice"),
        ("-G host1.example.telimatic.internal" in c.log("ssh-G"), f"part 4 asks ssh -G about the --host name: {c.log('ssh-G')}"),
    ]


def case_verify_settings_without_step(root):
    """Step's settings are there but no step program: --verify names part 2 and does not blame WARP."""
    c = Case(root)
    c.run("--step", "--no-login")
    os.remove(os.path.join(c.bin, "step"))
    r = c.run("--verify")
    return [(r.returncode == 1 and "2. step          : MISSING" in r.stdout and "WARP" not in r.stdout
             and "the CA was not asked" in r.stdout,
             "with no step program, --verify names part 2 and does not ask the CA\n" + out_of(r))]


def case_host_needs_verify_and_a_host_name(root):
    checks = []
    for args, why in [(["--step", "--no-login", "--host", "host1.example"], "--host with no sign-in and no --verify"),
                      (["--verify", "--host", "host1;id"], "a --host value that is not a host name"),
                      (["--verify", "--host", "-oProxyCommand=id"], "a --host value that starts with -"),
                      (["--verify", "--user", "Sam", "--host", "host1"], "a --user value with upper case"),
                      (["--verify", "--user", "-oproxycommand", "--host", "host1"], "a --user value that starts with -")]:
        c = Case(os.path.join(root, str(len(checks))))
        r = c.run(*args)
        checks.append((r.returncode != 0 and c.files() == [] and c.log("ssh-argv") == [],
                       f"{why} is refused before anything runs\n" + out_of(r)))
    return checks


def case_static_pins_agree(root):
    sh = open(SH).read()
    ps1_bytes = open(PS1, "rb").read()
    ps1 = ps1_bytes.decode("ascii", errors="replace")
    role = role_cert().decode()
    role_b64 = "".join(l for l in role.splitlines() if l and not l.startswith("-----"))
    sh_pem = re.search(r"<<'PEM' \|\| true\n(.*?)\nPEM\n", sh, re.S)
    ps1_b64 = re.search(r"\$TelimaticCertBase64 = @'\n(.*?)\n'@", ps1, re.S)
    sh_ver = re.search(r'^STEP_VERSION="([^"]+)"', sh, re.M)
    sh_ca = re.search(r"^HOST_CA_KEY='([^']+)'$", sh, re.M)
    ps1_ca = re.search(r"^\$TelimaticHostCaKey = '([^']+)'$", ps1, re.M)
    ps1_ver = re.search(r"^\$TelimaticStepVersion = '([^']+)'", ps1, re.M)
    sh_fp = re.search(r'^EXPECTED_FP="([^"]+)"', sh, re.M)
    ps1_fp = re.search(r"^\$TelimaticExpectedFingerprint = '([^']+)'", ps1, re.M)
    fp = subprocess.run(["openssl", "x509", "-in", ROLE_CERT, "-noout", "-fingerprint", "-sha256"],
                        capture_output=True, text=True).stdout.strip().split("=")[-1].replace(":", "")
    return [
        (sh_pem is not None and sh_pem.group(1) + "\n" == role, "the .sh embeds ca/telimatic-internal-root-ca.crt"),
        (ps1_b64 is not None and ps1_b64.group(1).replace("\n", "") == role_b64, "the .ps1 embeds ca/telimatic-internal-root-ca.crt"),
        (sh_fp is not None and sh_fp.group(1).replace(" ", "") == fp and ps1_fp is not None and ps1_fp.group(1) == fp,
         f"both scripts pin the certificate's SHA-256 {fp}"),
        (sh_ver is not None and ps1_ver is not None and sh_ver.group(1) == ps1_ver.group(1) == "0.31.0",
         "both scripts pin step 0.31.0"),
        (all(b < 0x80 for b in ps1_bytes), "the .ps1 is ASCII only (Windows PowerShell 5.1 reads a BOM-less file as ANSI)"),
        (not [l for l in ps1.splitlines() if not l.lstrip().startswith("#") and re.search(r"(^|[;{}(]|\belse)\s*exit\b", l.strip(), re.I)],
         "the .ps1 never calls exit (inside irm | iex it closes the window)"),
        (subprocess.run(["bash", "-n", SH]).returncode == 0, "bash -n parses the .sh"),
        (sh_ca is not None and f"@cert-authority *.telimatic.internal {sh_ca.group(1)}" == host_ca_line(),
         "the .sh's SSH host CA line is the one in ssh/known_hosts"),
        (ps1_ca is not None and f"@cert-authority *.telimatic.internal {ps1_ca.group(1)}" == host_ca_line(),
         "the .ps1's SSH host CA line is the one in ssh/known_hosts"),
        (f'HOST_CA_MARK="{HOST_CA_MARK}"' in sh and f"$TelimaticHostCaMark = '{HOST_CA_MARK}'" in ps1,
         "both scripts write the same comment line above it"),
        (ssh_lines_sh(sh) == (SSH_BEGIN, SSH_END, SSH_OURS), f"the .sh writes the ssh lines this rig expects: {ssh_lines_sh(sh)}"),
        (ssh_lines_ps1(ps1) == (SSH_BEGIN, SSH_END, SSH_OURS), f"the .ps1 writes the same lines: {ssh_lines_ps1(ps1)}"),
        (not re.search(r"^[^#\n]*\bHost \*(?![.\w])", sh, re.M) and not re.search(r"^[^#\n]*\bHost \*(?![.\w])", ps1, re.M),
         "neither script writes a \"Host *\" line"),
    ]


def ssh_lines_sh(sh):
    """The two marker lines of the block, and the strict lines of our file, from the constants of the .sh."""
    found = [re.search(rf'^{n}="(.*?)"$', sh, re.M | re.S) for n in ("SSH_CONFIG_BEGIN", "SSH_CONFIG_END", "SSH_OURS_MARK", "SSH_CONFIG_STRICT")]
    if not all(found):
        return None
    b, e, mark, strict = (m.group(1) + "\n" for m in found)
    return b, e, mark + strict


def ssh_lines_ps1(ps1):
    marks = [re.search(rf"^\${n} = '(.*)'$", ps1, re.M) for n in ("TelimaticSshConfigBegin", "TelimaticSshConfigEnd")]
    m = re.search(r"^\$TelimaticSshStrictLines = @\(\n(.*?)\n\)$", ps1, re.M | re.S)
    if not (m and all(marks)):
        return None
    return *(k.group(1) + "\n" for k in marks), "".join(re.fullmatch(r"\s*'(.*)'", l).group(1) + "\n" for l in m.group(1).splitlines())


def case_pwsh(root):
    if shutil.which("pwsh") is None:
        print("SKIP  pwsh is not on PATH: run tests/team-setup-rig/pwsh-rig.ps1 by hand (README.md, \"Team setup\")")
        return []
    r = subprocess.run(["pwsh", "-NoProfile", "-File", os.path.join(HERE, "pwsh-rig.ps1")],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
    return [(r.returncode == 0, "pwsh-rig.ps1 passes\n" + out_of(r))]


def case_network(root):
    checks = []
    native = {"x86_64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(os.uname().machine)
    c = Case(os.path.join(root, "linux"), step=False, curl=False)
    r = c.run("--step", "--no-login")
    v = subprocess.run([os.path.join(c.home, ".local/bin/step"), "version"], capture_output=True, text=True) \
        if os.path.exists(os.path.join(c.home, ".local/bin/step")) else None
    checks.append((native is not None and r.returncode == 0 and v is not None and v.stdout.startswith("Smallstep CLI/0.31.0 "),
                   f"the real Linux {native} archive downloads, matches its pin, installs and runs\n" + out_of(r)))
    for m in ("arm64", "x86_64"):
        c = Case(os.path.join(root, f"darwin-{m}"), step=False, uname=("Darwin", m), curl=False)
        r = c.run("--step", "--no-login")
        checks.append(("step: SHA-256 matches the pin" in r.stdout and r.returncode != 0
                       and "not Smallstep CLI/0.31.0. Nothing was installed." in r.stderr and c.files() == [],
                       f"the real macOS {m} archive matches its pin; it cannot run here, so the run stops at the "
                       "version check of the UNPACKED file and installs nothing\n" + out_of(r)))
    return checks


CASES = [case_show_writes_nothing, case_show_names_the_pinned_archive, case_step_writes_settings_and_signs_in,
         case_outside_person_uses_google_outside, case_second_run_changes_nothing, case_other_ca_left_alone,
         case_ca_unreachable_fails, case_login_failure_fails, case_checksum_mismatch_installs_nothing,
         case_path_line_goes_in_once, case_bad_input_refused, case_old_email_option_still_runs,
         case_wrong_username_is_corrected, case_login_server_of_before, case_second_login_uses_the_name, case_own_settings_come_back,
         case_failed_sign_in_changes_no_login, case_certificate_names_are_checked, case_agent_that_takes_no_certificate,
         case_address_is_shown_while_step_waits, case_ssh_signs_in_by_itself, case_ssh_opens_no_browser_without_a_person,
         case_refused_sign_in_pauses, case_two_ssh_share_one_sign_in, case_own_short_names_stay, case_own_full_name_lines, case_blake_canonicalize_lines,
         case_older_block, case_older_lines_stay_until_a_sign_in_works, case_shell_that_cannot_run_the_line, case_login_command_with_no_path, case_step_too_old, case_host_proves_a_login, case_many_keys_warned,
         case_login_command, case_login_command_not_ours, case_macos_trust_refused,
         case_macos_trust_ok, case_macos_present_untrusted, case_macos_uninstall_removes_trust,
         case_under_sudo_skips_step, case_uninstall_step_settings, case_own_step_at_other_version_is_replaced,
         case_cut_download_runs_nothing, case_host_ca_written_once, case_host_ca_new_ssh_dir,
         case_uninstall_host_ca, case_verify_all_in_place, case_verify_names_what_is_missing,
         case_verify_ca_not_answering, case_verify_settings_without_step, case_verify_host, case_host_needs_verify_and_a_host_name,
         case_other_hosts_do_not_change, case_ssh_own_file_of_that_name,
         case_ssh_config_block_on_top, case_ssh_config_new_file, case_ssh_config_block_moved_to_top,
         case_ssh_config_broken_block_refused, case_uninstall_ssh_config, case_verify_strict_host_keys,
         case_stale_copy_stops, case_readonly_config_goes_on, case_verify_alias,
         case_static_pins_agree, case_pwsh]


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))     # so that "finally" runs
    cases = CASES + ([case_network] if "--network" in sys.argv[1:] else [])
    try:
        return run_cases(cases)
    finally:
        for c in CASES_MADE:
            c.stop()


def run_cases(cases):
    failed = total = 0
    with tempfile.TemporaryDirectory(prefix="team-setup-rig-") as tmp:
        for fn in cases:
            first = len(CASES_MADE)
            checks = fn(os.path.join(tmp, fn.__name__))
            # No case but the macOS CA ones may call sudo at all: the fake refuses and records it.
            calls = [l for c in CASES_MADE[first:] if not c.allow_sudo for l in c.log("sudo")]
            if CASES_MADE[first:]:
                checks.append((calls == [], f"{fn.__name__}: no privileged call (sudo) was made: {calls}"))
            for ok, msg in checks:
                total += 1
                if not ok:
                    failed += 1
                print(("PASS  " if ok else "FAIL  ") + (msg if not ok else msg.splitlines()[0]))
    print(f"{total - failed}/{total} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
