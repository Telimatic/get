# get.telimatic.com

Install scripts and public files for Telimatic teammates, served over GitHub Pages at
[get.telimatic.com](https://get.telimatic.com). Everything here is **public** — do not add
anything that is not meant to be world-readable and permanently cacheable.

> **Status, as of 2026-10-15: the Windows install works; macOS is still UNTESTED.** A teammate
> ran `install.ps1` on a real Windows PC on 2026-10-15 and reported that it worked. The macOS
> keychain path has not been run on a real Mac. `--show` / `-Show` is safe to run anywhere first —
> it only downloads and inspects the certificate and changes nothing on the machine. See "What
> was actually tested" below for the detail, also for the `setup/` scripts (below).

## What's here

| Path | What |
|---|---|
| `ca/telimatic-internal-root-ca.crt` | The Telimatic internal root CA's **public** certificate (no private key). |
| `ca/install.sh` | Trusts the CA on macOS and Linux. |
| `ca/install.ps1` | Trusts the CA on Windows. |
| `setup/telimatic-setup.sh` | Team setup for macOS and Linux: the CA trust, the `step` CLI with no Homebrew, `step` settings, and the sign-in with Google. |
| `setup/telimatic-setup.ps1` | The same for Windows. |
| `ssh/known_hosts` | The one `@cert-authority` line for our SSH host CA (a **public** key). The setup scripts add it for you. |
| `.github/CODEOWNERS` | Who must approve a change: one owner for every file, because Pages serves every file. |
| `index.html` | The page at [get.telimatic.com](https://get.telimatic.com). |

## Trust the Telimatic internal root CA

Run once so `*.telimatic.internal` addresses (internal dashboards, monitoring, admin tools) open
in Chrome/Edge/Safari without a warning.

```sh
curl -fsSL https://get.telimatic.com/ca/install.sh | bash                      # install
curl -fsSL https://get.telimatic.com/ca/install.sh | bash -s -- --show         # look, change nothing
curl -fsSL https://get.telimatic.com/ca/install.sh | bash -s -- --uninstall    # remove
```

```powershell
irm https://get.telimatic.com/ca/install.ps1 | iex
& ([scriptblock]::Create((irm https://get.telimatic.com/ca/install.ps1))) -Show
& ([scriptblock]::Create((irm https://get.telimatic.com/ca/install.ps1))) -Uninstall
```

`irm … | iex` cannot pass arguments, which is why `-Show` and `-Uninstall` use the scriptblock
form.

### Firefox is not covered by either script

Firefox ships its own trust store and ignores the operating system's. Either set
`security.enterprise_roots.enabled` to `true` in `about:config`, which makes Firefox read the OS
store, or import the certificate by hand under **Settings → Privacy & Security → Certificates →
View Certificates → Authorities → Import**. Chrome, Edge and Safari read the OS store and need
nothing extra — except **Chrome on Linux**, which reads NSS (`~/.pki/nssdb`); `install.sh` handles
that too when `certutil` is installed.

## Team setup: CA trust, the step CLI, SSH host trust and an SSH certificate

**For a person (this is all you need):**

1. Turn on WARP (Cloudflare One).
2. On your own computer (not in a remote or dev container: it has no browser), in a terminal, run the line for your system. On a Mac or on Linux:
   `curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash`. On Windows, in a normal
   PowerShell: `irm https://get.telimatic.com/setup/telimatic-setup.ps1 | iex`.
3. Press Enter once. Type the password of your computer if it asks. On a Mac, allow the change in
   the window that opens. On Windows the script may print one command for an Administrator PowerShell: run
   it, then run the line again.
4. A browser opens, once. Choose your Google account that ends in **@telimatic.com**. You do not type a username.
5. The last lines say `DONE` and the exact command to log in: `ssh <server>`. That is all from now on: when
   the certificate has ended, ssh opens the browser by itself.

To check it later, or to let the script do the proof (macOS and Linux):
`curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --verify --host <server>`.
The last line says that all is in place, or which part failed.

**Short names.** `ssh <name>.<region>.oci` and `ssh <name>.<region>.aws` work without `.telimatic.internal`
(also in scp, rsync, git, VS Code). Every name of that form now goes to `<name>.telimatic.internal`,
except a name that your own `~/.ssh/config` or `known_hosts` already has: the run names those
("Not changed"), and they go where they went before. `.aws` is also a public top-level domain. To keep
another name of your own, add a `Host` line for it to `~/.ssh/config` and run the script again. With
WARP off, ssh says `Could not resolve hostname <name>.telimatic.internal`. Your own lines for our full
names (`Host *.oci.telimatic.internal`) hold for a short name too: ssh reads the file a second time
under the full name. Only a value that one of your own lines for every host (`Host *`) sets wins
there, because ssh keeps the first value it reads.

**The next day.** The certificate lasts 16 hours. After that, `ssh <server>` in a terminal
opens the browser by itself, once, and then logs in. A session that is open when the certificate ends goes on
until you end it: only a new login needs a valid one. It opens **no** browser when no person
waits at a terminal: with `BatchMode`, in ansible or cron, in a program with windows that gives ssh no
terminal, in a session on another computer, and when you type another username (`ssh ubuntu@<server>`). There,
run `telimatic-login` first (the last lines of step 5 print it with its folder
when a new terminal is needed).
A program that gives ssh a terminal counts as a person: VS Code's own terminal, and VS Code Remote-SSH on
Windows. When you connect there with no certificate, the browser opens once, and VS Code waits for you. On a Mac and
Linux, Remote-SSH does that only with `"remote.SSH.useLocalServer": false`. A Google sign-in window is ours only when
your terminal says `telimatic-login: no valid certificate: a browser opens for the next one`, when you ran
`telimatic-login` or the script, or when you connected in VS Code. Close any other one. On Windows, two more cases open no browser: a
terminal that the Task Scheduler started, and a PC whose keyboard and mouse nobody used in the last minute. Of several ssh at the same time only one opens a browser; when the
other one does not end the sign-in in 150 seconds (Ctrl-Z stopped it), ssh says so and goes on with your
own settings. After a sign-in that did not work, ssh does not ask again for 1 minute. When nobody answered
the browser, it opens none again until you ran `telimatic-login` (a program that runs ssh in a terminal
at night must not open one each hour; on Windows step stops waiting after 2 minutes). `telimatic-login` tries at once. `TELIMATIC_LOGIN_AUTO=no` in the environment turns the automatic
start off. scp, rsync, git over ssh, VS Code Remote-SSH and a jump (`ssh -J <server> <server>`)
use the same certificate. GitHub does not. Each ssh to one of our names starts one more small program
(measured with `ssh -G`: 29 ms without our lines, 110 ms with them and a certificate): a person does
not feel it; an ansible run from a laptop with thousands of ssh starts does.

**What changes in your ssh.** Our settings are in a file of our own, `~/.ssh/telimatic_config`, and one `Include`
line at the top of your `~/.ssh/config` reads it. Your other ssh hosts do not change at all. The settings
change only logins to `*.telimatic.internal` and the short names, and only while
a valid certificate is in your key agent: `ssh <server>` then uses your username on our servers and the key agent
of your terminal, also when your own config says `User ubuntu` or names another agent. With
another name before the `@`, and when you have no certificate, your own settings and keys work as
before. On Windows the agent keeps the certificate after its 16 hours; there `telimatic-login.cmd --check`
reads its end time. Use the ssh of Windows itself there: the ssh of Git Bash is another program, which cannot reach the
key agent of Windows. `--uninstall` takes the file and the line out. (If you delete
`telimatic-login` by hand, ssh says "not found" for it at each login to our servers: run `--uninstall`.)

**If you are stuck:**

| You see | Do |
|---|---|
| "does not answer. Turn on WARP" | Turn on WARP, then run the same line again. |
| "The Google account that you chose has no login on our servers" | Run it again and choose your @telimatic.com account. With two of them, try the other one. An outside person: run it with `--user ext-<name>`. |
| "no key agent in this terminal", or "cannot hold a certificate" | The 1Password agent cannot hold one. On a Mac: `export SSH_AUTH_SOCK="$(launchctl getenv SSH_AUTH_SOCK)"`, then run the line again; take the line that sets `SSH_AUTH_SOCK` out of `~/.zshrc`. On Linux: `eval "$(ssh-agent)"` (this terminal only), then run the line again. On Windows the script prints the steps. |
| "Permission denied (publickey)" the next day | Run `telimatic-login`. |
| "nobody used this PC in the last minute, so no browser opens" (Windows) | Press a key and run ssh again, or run `telimatic-login`. |
| "the last sign-in did not work, so ssh goes on with your own settings" | Run `telimatic-login`: it tries at once and shows the reason. |
| `ssh <server> <command>` printed its answer and does not end (Windows, on a busy PC) | Press Enter. In a script, write `ssh -n <server> <command>`. Windows' own ssh does this at times, also without our settings. |
| "Could not resolve hostname <name>.telimatic.internal" | Turn on WARP. Is it a name of your own, not ours? Add a `Host` line for it to `~/.ssh/config`, then run the script again. |
| "Permission denied (publickey)" right after `DONE` | You have no account on that server: ask. |
| "Too many authentication failures" | Your agent offers too many other keys first. Run `ssh-add -D`, then `telimatic-login`. On Windows `ssh-add -D` removes the keys from the agent for good: keep the key files. |
| "Host key verification failed" | Stop and report it. Do not remove the check. |

**What the script does.**

`setup/` holds the one-command laptop setup for logging in to our servers. A teammate needs
WARP and this site, **not** a clone of the `Telimatic/ansible` repository. It does five things
and prints them before it changes anything:

1. It trusts the CA (as above). This is the only part that needs sudo.
2. It installs one pinned `step` release, checked by SHA-256 (the version is `STEP_VERSION` in
   the `.sh` and `$TelimaticStepVersion` in the `.ps1`).
3. It points `step` at `https://ssh-ca.telimatic.internal`.
4. It adds our SSH host CA line (`ssh/known_hosts`) to `~/.ssh/known_hosts`
   (`%USERPROFILE%\.ssh\known_hosts` on Windows). Then ssh checks each `*.telimatic.internal`
   host by its host certificate: a first login to a host our CA signed asks no "authenticity of
   host" question. It also writes `~/.ssh/telimatic_config` (`%USERPROFILE%\.ssh\telimatic_config`),
   which sets `StrictHostKeyChecking yes` for `*.telimatic.internal` only. Then ssh **refuses** a host
   whose key our CA did not sign ("Host key verification failed"); by default it would ask the question
   instead. A block of three lines at the **top** of `~/.ssh/config` reads that file: two comment lines with
   one `Include` line between them. It is at the top because ssh uses the first value it reads, so a `Host *`
   line further down cannot turn ours off. Our lines are not in `~/.ssh/config` itself, because a `Host` line
   holds for each line below it, up to the next `Host` or `Match`: a person's first lines, when they have
   no `Host` above them, would then hold for our servers only. ssh keeps the `Host` lines of an included file
   inside that file. (A run before 2026-12-22 wrote the lines into `~/.ssh/config` with a closing `Host *`
   against that; the next run replaces them. When they hold a username, in one file or the other, they stay
   until a sign-in has worked, so a run whose sign-in fails takes nothing away: run the same line again.) The plan prints both before the script writes them;
   `--uninstall` removes exactly the block and our file.
   ssh matches our lines against the name you **type**. An alias of your own (`Host b1` with
   `HostName b1.<...>.telimatic.internal`) is not covered: add `StrictHostKeyChecking yes` to that
   alias block (`--verify` names each such alias). Such an alias gets the automatic sign-in and the username only when
   your own file has `CanonicalizeHostname` lines (then ssh reads the file again under the full name). If ssh still asks the "authenticity of host"
   question for one of our hosts, answer no and report it. A `~/.ssh/config` the script may not
   write (a read-only link) is left as it is, and the script prints the lines to add by hand.
5. It runs `step ssh login`. The sign-in needs a row in the ansible `users` list; a person with
   no row runs the CA part only. The script asks for no email and no username. The login server
   has one username per Google account: it signs for that one when the request names nobody, and refuses a
   request with another name. So the script signs in with no name and reads the name in the certificate. (A
   login server from before 2026-12-23 refuses such a request and names the username; then the script signs
   in once more with it. A Google token works once, so that costs a second browser window.) Before the browser opens it puts a throw-away certificate into the key agent and
   takes it out again, because 1Password's agent cannot hold one. **Only after a certificate was read
   back** it puts `telimatic-login` into `~/.local/bin` and adds to the file of part 4: the short names
   (`HostName %h.telimatic.internal`), and one `Match host ... user ... exec "telimatic-login --auto"` part.
   ssh runs that command at each login to one of our names. With a valid certificate in the agent it
   says yes, and ssh uses `User <username>`, `IdentityAgent SSH_AUTH_SOCK` and `IdentitiesOnly no`;
   else it signs in when a person waits (above), or says no, and ssh reads on in the person's own config.
   It asks the login server only for a new certificate, with a limit of 2 seconds, so a stopped login
   server does not stop ssh. On Windows the command is `telimatic-login.cmd --check` (beside `step.exe`), which
   gives `step ssh needs-renewal` the certificate from the agent; when it says no, `telimatic-login-auto.ps1`
   beside it asks whether a person waits, and signs in. (Lines of an older run opened no browser on Windows: run the
   script again and sign in, and it replaces them.) With `--host <server>` (`-Server`) the run
   ends with one real login to it. An outside person gives `--user ext-<name>` (`-User`), which signs
   in through `google-outside`.

```sh
curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash                  # everything
curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --show     # look, change nothing
curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --ca-only  # CA trust only
curl -fsSL https://get.telimatic.com/setup/telimatic-setup.sh | bash -s -- --verify --host <host>  # check
```

`--verify` changes nothing. It checks each of the five parts (part 4 also asks `ssh -G` which
`StrictHostKeyChecking` ssh will really use for a `*.telimatic.internal` name, system files
included), asks the CA whether it answers
(WARP), and with `--host` logs in to `<host>.telimatic.internal` once with `ssh -o BatchMode=yes
-o StrictHostKeyChecking=yes`. It exits 0 only when every part is in place, and says which part
failed (a host key ssh refused, or a login the host refused). The `.ps1` has no `-Verify`.

```powershell
irm https://get.telimatic.com/setup/telimatic-setup.ps1 | iex
& ([scriptblock]::Create((irm https://get.telimatic.com/setup/telimatic-setup.ps1))) -Show
& ([scriptblock]::Create((irm https://get.telimatic.com/setup/telimatic-setup.ps1))) -CaOnly
```

- Unlike `ca/install.*`, these scripts **embed** the certificate (they do not download it) and
  pin its fingerprint. CI checks that both the embedded certificate and the pin equal
  `ca/telimatic-internal-root-ca.crt`.
- **This repository is the only copy.** The scripts started in `Telimatic/ansible`
  (`bin/team-setup`, ansible#1699) and moved here; the ansible copy is removed, and its runbooks
  link here. Change the scripts here only.
- **Tests:** `tests/team-setup-rig/run.py` (moved from ansible; CI runs it) runs the `.sh` on a
  temporary HOME with a fake `step` (it answers as the login server does and makes a real certificate with `ssh-keygen`), a real
  `ssh-agent`, and fake `curl`, `sudo`, `uname` and macOS `security` (and the
  real `ssh -G` on the temporary `~/.ssh/config`, to prove that our lines win over the lines below them, and that
  for other hosts it prints the same as before, line for line), checks
  the static pins (one step version in both scripts, the `.ps1` ASCII only and with no `exit`), and
  runs `tests/team-setup-rig/pwsh-rig.ps1` on the `.ps1` when `pwsh` is on PATH. `--network` also
  downloads the real pinned archives (by hand).
- **CI also runs the rig on a Mac** (`macos-latest`: Apple's bash 3.2 and ssh) **and on Windows** (`windows-latest`:
  Windows PowerShell 5.1, Windows OpenSSH, the real `ssh-agent` service), and there runs the whole script without
  the sign-in and takes it out again. On Windows it also runs `tests/team-setup-rig/windows-auto.ps1`: ssh in a real
  console opens the (fake) browser once and logs in to a real sshd, from PowerShell, cmd and scp; no browser for a
  scheduled task, `BatchMode`, errors that go to a file, another username, or a PC that nobody uses.
- **Not covered by any test:** the macOS keychain, a browser that ssh opens on
  a real desktop, and the real login server with a real Google account. `--show` / `-Show`
  is safe anywhere.

### The SSH host CA key, and why it is public

`ssh/known_hosts` and both setup scripts carry one line:
`@cert-authority *.telimatic.internal <the host CA's public key>`
(fingerprint `SHA256:Vg7bjM2AUVjUzv1JsCfBC3s+nGR3/ZF+o8BdBxaMoUQ`).

- **It is a public key.** ssh uses it only to check the host certificate a server presents. It
  cannot sign a certificate and it opens no server. Its private half stays in step-ca on our CA
  host.
- **What a reader learns:** that our private host names end in `telimatic.internal`. These names
  answer only over WARP. The line names no host, no address and no user.
- **Where it comes from:** `ssh_host_ca_public_key` in `inventory/group_vars/all/vars.yml` of the
  `Telimatic/ansible` repository, copied with a tool. `tests/team-setup-rig` fails when either
  script differs from `ssh/known_hosts`. If the host CA changes (ADR-0038 in the ansible
  repository, "host-certificates"), change this file and both scripts in one commit.

## The certificate, and where it comes from

| | |
|---|---|
| Subject | `O = Telimatic, CN = Telimatic Internal Root CA` |
| Key | ECDSA P-384 |
| Valid | 2026-07-10 → **2126-07-10** |
| SHA-256 | `4A:10:7F:F1:53:74:4D:A6:4C:70:DD:19:F5:1E:E9:F6:22:19:06:98:6F:E3:FB:D1:13:AE:18:01:95:C2:6C:79` |
| Name constraints | **critical**, `Permitted: DNS:telimatic.internal` |

The version-controlled source of truth is
`roles/internal-ca-trust/files/telimatic-internal-root-ca.crt` in the `Telimatic/ansible`
repository — the same file the `internal-ca-trust` role installs on every Telimatic VM. **Edit the
certificate there, not here**; this repository's copy is what the scripts fetch and pin against,
and every pinned fingerprint and embedded copy here changes in the same commit as any cert
rotation: `ca/install.sh`, `ca/install.ps1`, `setup/telimatic-setup.sh` and
`setup/telimatic-setup.ps1`. CI fails if any of them differs from `ca/telimatic-internal-root-ca.crt`.

The two `ca/install.*` scripts do not embed the certificate. Each downloads it fresh, every run, from
`https://get.telimatic.com/ca/telimatic-internal-root-ca.crt` — the same origin that served the
script — and refuses to install anything unless the download's SHA-256 fingerprint equals the
value pinned inside the script. Prove the committed copy matches the pin:

```sh
openssl x509 -in ca/telimatic-internal-root-ca.crt -noout -fingerprint -sha256 -subject -enddate
bash ca/install.sh --show
```

Both print the fingerprint in the table above. The CI workflow in this repository
(`.github/workflows/ci.yml`) checks this on every push and pull request, so a cert swap that
forgets to update the pin in both scripts fails CI.

## What the fingerprint pin does and does not do

Each script carries the expected SHA-256 separately from the download and refuses to install
anything if they disagree. **Anyone who could alter what `get.telimatic.com` serves could alter
the pinned value in the script too**, since both are served from the same origin — this is not
protection against a hostile origin. The HTTPS connection to `get.telimatic.com`, and the review
gate on this repository, is what protects you there: the ruleset `protect-main` on `main` refuses a
direct push, a force-push and a deletion, and requires a pull request and the `verify` check.

What the pin does catch: a truncated download, a mangled copy-and-paste if you saved a script by
hand, and a certificate quietly swapped in a diff nobody read. It also gives you a value to
compare out of band — against the table above, or against a colleague reading it back.

## What this does and does not give away

**This is the safe kind of private CA, and the reason is one X.509 extension.**

The root carries **critical** name constraints permitting `DNS:telimatic.internal` and nothing
else. A TLS client that trusts it will accept certificates this CA signs **only** for names ending
in `telimatic.internal`. It cannot vouch for `google.com`, your bank, your personal email, or your
employer's real domain — a certificate from this CA for any of those fails to verify. Because the
constraint is marked critical, a client that does not understand name constraints must **reject**
the certificate rather than ignore the constraint.

**What you are accepting, stated plainly.** Whoever controls this CA's private key can mint a
certificate for any `*.telimatic.internal` name and, if they can also get your traffic to point at
their server, read or alter your connection to Telimatic internal services. That is the same trust
you already place in those services. It does not extend past `telimatic.internal`.

**Where the key lives.** Only in three regional Oracle Cloud vaults. It is not in these scripts,
not in this repository, and not on any VM. The certificate here is the public half.

**If you leave.** Run the script with `--uninstall` (or `-Uninstall`). Both scripts read the
removal back and say so if something — an MDM profile on a managed Mac, Group Policy on a
domain-joined PC — is putting the certificate back.

## What was actually tested, and what was not

| Path | Verified |
|---|---|
| `--show` / `-Show` downloads, verifies the pin, prints subject/expiry/fingerprint/name constraint | yes — on Linux (shell) and against a local test server standing in for `get.telimatic.com` |
| Fingerprint pin rejects a corrupted / non-certificate download | yes — watched it refuse |
| Fingerprint pin rejects a **valid but different** CA with the same subject | yes — watched it refuse, naming both fingerprints |
| `shellcheck` on `install.sh` | yes — clean |
| **macOS keychain install/uninstall** | **NO — not exercised on a real Mac. Run `--show` first, then install on one Mac and confirm before telling the team.** |
| Windows certificate-store **install** | yes — a teammate ran `irm https://get.telimatic.com/ca/install.ps1 \| iex` on a real Windows PC on 2026-10-15 and reported that it worked (reported in Slack; whether the shell was elevated, and the PowerShell version, were not recorded) |
| **Windows certificate-store uninstall** (`-Uninstall`) | **NO — not exercised on a real Windows machine.** |
| `install.ps1`'s download/decode/pin-check path on real Windows | yes — the 2026-10-15 install above ran it end to end. PowerShell 7 on another OS is not exercised. |
| `setup/telimatic-setup.sh` and `.ps1` on a real Mac or a real Windows PC | In CI, on GitHub's Mac and Windows machines: the rig, and the whole script without the sign-in, and back out (the Mac run leaves out the keychain part). **Not on a person's Windows PC.** |
| `setup/telimatic-setup.sh` end to end on Linux, against a real host | yes, 2026-12-13: a clean `ubuntu:24.04` container with no ansible checkout, a normal user with sudo, WARP. The script on stdin (the `curl \| bash` shape) installed the CA (`curl https://ssh-ca.telimatic.internal` went from a TLS error to 200), the real step 0.31.0 (pin matched), its settings (`step ca health`: ok) and the host CA line. ssh (batch mode, strict host-key checking) to one production host went from "Host key verification failed" to "Permission denied (publickey)" (host key accepted; no certificate offered). Controls: a wrong CA key in the same line, and the line removed by `--uninstall`, both gave "Host key verification failed" again. `--verify --host` named the missing sign-in and the refused login, exit 1. |
| The strict ssh lines (StrictHostKeyChecking yes; then in `~/.ssh/config` itself) on Linux, against a real host | yes, 2026-12-14, same clean-container shape, ssh with a real terminal (no batch mode). Installed: "Permission denied (publickey)" (host key accepted, no question). A wrong CA key with the block: "Host key verification failed", no question. Control, the same wrong key without the block: ssh asked "Are you sure you want to continue connecting". `ssh -G` (the container's system file included) said `true` for a `*.telimatic.internal` name and `ask` for another name; after `--uninstall`, `ask` again. |
| The sign-in, end to end, with a stand-in for Google | yes, 2026-12-21, in containers, before the login server signed a request with no name: the real `step` 0.31.0, a real login server with the same rules, a real sshd, and a local OpenID server as Google. A new user on zsh ran the script on stdin, pressed Enter once and typed no name: two browser visits, a certificate for the username of the template's list, then `ssh`, `scp`, `rsync`, `git push` over ssh and `ssh -J` worked with no username typed. Also: an account outside the domain, an account not on the list, a config with another `User` and another agent, seven keys in the agent (sshd refused with "Too many authentication failures", and the printed fix worked), no agent, the login server not answering, `telimatic-login`, `--uninstall`. |
| The sign-in on Windows, end to end, with a stand-in for Google | yes, 2026-12-23, once, on GitHub's Windows machine (Windows Server 2025, Windows PowerShell 5.1, Windows' ssh 9.5): the real `step.exe`, a real login server with the same rule for names, Edge as the browser, the real `ssh-agent` and a real sshd, in a real console. The one line and Enter: one browser visit, then `ssh <short name>` logged in with no question. After the end of the certificate (made 1 minute long), `ssh` in cmd and in PowerShell opened Edge by itself, once each, and logged in. |
| The automatic sign-in on Windows, on a person's PC | **NO.** Not run: a real Google account, a normal (not Administrator) account, Windows 11, another browser, and Windows Terminal itself (the rig uses the same kind of console that it makes). |
| VS Code Remote-SSH on Windows, with no certificate | yes, 2026-12-23, on GitHub's Windows machine: the real VS Code 1.151.1 with Remote-SSH 0.128.0 and its default settings, and a stand-in for Google. A connect opened one browser. With the sign-in done after 45 seconds, VS Code had waited, logged in and ran its first commands, as in the control with a valid certificate. Its own server did not start on the test server, also not in the control (the test account may not read the process list there). |
| The `.sh` on bash 3.2 (the version macOS ships) | yes, 2026-12-21: the whole rig in a `bash:3.2` container. |
| A sign-in with a real Google account | yes, 2026-12-21: a person on a Mac signed in and logged in to a server (read in the server's log), before the short names and the automatic start were added. **Those two: NO,** only in the rig and against a real sshd (OpenSSH 9.3 and 10.0) with a stand-in for the browser. |

## Hosting

This is a GitHub Pages site (`main` branch, root), custom domain `get.telimatic.com`, DNS-only
CNAME to `telimatic.github.io` (no Cloudflare proxy — GitHub issues the certificate for the custom
domain itself and needs the proxy off to do it).

**No large files.** GitHub Pages is not built for multi-GB artifacts — soft-capped around 1GB per
site and each file should stay well under 100MB. If Telimatic ever needs to publish something
sizable from this domain, that goes to object storage (S3 or an OCI bucket) behind its own
route, not into this repository.

## Who a commit names

This repository is public, and its history stays readable for good. So every commit is by the owner
(John Turric `<john@telimatic.com>`) or by our GitHub App `telimatic-workbench`, which merges. The App is
checked by its bot's numeric user id (368432519), not its name, so a rename of the App does not stop it. CI
(`tools/check-commit-identity.py`, in the required check `verify`) reads the author, the committer
and each `...-by:` trailer of every commit and fails on any other name or address. Before the first
commit in a fresh clone:

```sh
git config user.name "John Turric" && git config user.email john@telimatic.com
```
