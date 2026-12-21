# Checks setup/telimatic-setup.ps1 with pwsh, on any OS (run.py runs it when pwsh is on
# PATH; by hand in a container: README.md, "Team setup").
#
#   pwsh -NoProfile -File tests/team-setup-rig/pwsh-rig.ps1 [-WindowsZip <step_windows_0.31.0_amd64.zip>]
#
# It loads the script's FUNCTIONS and its Telimatic* settings from the parsed file (nothing in the
# script runs), then checks: the archive name and pin per processor; the provisioner rule; the
# PEM it writes is ca/telimatic-internal-root-ca.crt; step's settings (no byte-order mark,
# a second call changes nothing, another CA's file is left alone); the SSH host CA line in
# known_hosts (added once, after the person's lines, and taken out again); the ~/.ssh/config
# block (at the top, once, moved back to the top, a broken one refused, CRLF kept); a download that is not the
# pinned archive installs nothing; with -WindowsZip, the real archive passes its pin and unpacks
# step.exe; the sign-in (a fake step that refuses as the CA's template does, the real ssh-keygen):
# the username comes from the refusal, goes into the ssh config, and telimatic-login.cmd is written.
# Then it runs the whole script: -Show exits 0 and changes nothing; on a non-Windows
# OS any other mode stops with an error and no change; and neither `irm | iex` nor the
# scriptblock form closes the PowerShell session (the script never calls exit).
# The Windows-only parts (the certificate stores, the user PATH in the registry, the ssh-agent
# service, a real step ssh login) are NOT covered: they need Windows.
param([string]$WindowsZip = '')

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script = Join-Path $repo 'setup/telimatic-setup.ps1'
$roleCert = Join-Path $repo 'ca/telimatic-internal-root-ca.crt'
$script:failed = 0
$script:total = 0

function Check([bool]$Ok, [string]$Message) {
    $script:total++
    if ($Ok) { Write-Host "PASS  $(($Message -split "`n")[0])" } else { $script:failed++; Write-Host "FAIL  $Message" }
}

# Load the functions and the Telimatic* assignments from the parsed file, without running it.
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$errs)
Check ($errs.Count -eq 0) "the .ps1 parses ($($errs.Count) errors)"
# The script is one `& { ... } @args` block, so they are found at any depth.
$defs = $ast.FindAll({ param($n)
    ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -or
    (($n -is [System.Management.Automation.Language.AssignmentStatementAst]) -and ($n.Left.Extent.Text -like '$Telimatic*')) }, $true)
foreach ($st in $defs) { . ([scriptblock]::Create($st.Extent.Text)) }
Check (@($defs | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] }).Count -gt 20) "the script's functions are found ($(@($defs).Count) definitions)"
$exits = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true)
Check (@($exits).Count -eq 0) "the script has no exit statement (inside irm | iex it closes the window): $(@($exits).Count)"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('team-setup-pwsh-rig-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    # --- the archive and pin per processor (values from the release's checksums.txt, by hand)
    $a = Get-TelimaticStepAsset 'AMD64'
    Check ($a.Name -eq 'step_windows_0.31.0_amd64.zip' -and $a.Sha256 -eq '3b8dc1245fb1dffe3b57bf10cac9b3da9808ed42f7274f869085e1086214d0f4') 'AMD64: step_windows_0.31.0_amd64.zip and its pin'
    $a = Get-TelimaticStepAsset 'ARM64'
    Check ($a.Name -eq 'step_windows_0.31.0_arm64.zip' -and $a.Sha256 -eq 'f5be7139b78db9d051274c029cc3aefa7d87c16d4867a430eddfebdc8689d922') 'ARM64: step_windows_0.31.0_arm64.zip and its pin'
    Check ($null -eq (Get-TelimaticStepAsset 'x86')) 'x86: no pinned build'

    # --- the provisioner rule (services/ssh-ca/templates)
    Check ((Get-TelimaticProvisioner 'sam') -eq 'google') 'a staff username signs in through google'
    Check ((Get-TelimaticProvisioner 'ext-jdoe') -eq 'google-outside') 'an ext- username signs in through google-outside'
    foreach ($bad in 'Sam', '-oproxycommand', 'sam@example.org') {
        $refused = $false
        try { Test-TelimaticLoginInput $bad } catch { $refused = $true }
        Check $refused "'$bad' is refused as a username"
    }

    # --- the PEM step trusts is the role's certificate
    $rolePem = ([IO.File]::ReadAllText($roleCert)) -replace "`r`n", "`n"
    Check ((Get-TelimaticCertPem) -eq $rolePem) "the PEM written for step is ca/telimatic-internal-root-ca.crt"

    # --- step's settings
    $files = Get-TelimaticStepFiles (Join-Path $tmp 'step-home')
    $r1 = Set-TelimaticStepConfig $files
    $bytes = [IO.File]::ReadAllBytes($files.Defaults)
    $json = [IO.File]::ReadAllText($files.Defaults) | ConvertFrom-Json
    Check ($r1 -eq 'written') "first call writes step's settings ($r1)"
    Check ($bytes[0] -eq [byte][char]'{') 'defaults.json starts with { (no byte-order mark)'
    Check ($json.'ca-url' -eq 'https://ssh-ca.telimatic.internal' -and $json.root -eq $files.Root) 'defaults.json holds the CA URL and the root path'
    Check (([IO.File]::ReadAllText($files.Root)) -eq $rolePem) 'the root file is the certificate'
    $past = [datetime]'2001-01-01'
    (Get-Item $files.Defaults).LastWriteTime = $past
    $r2 = Set-TelimaticStepConfig $files
    Check ($r2 -eq 'done' -and (Get-Item $files.Defaults).LastWriteTime -eq $past) "a second call changes nothing ($r2)"

    $other = Get-TelimaticStepFiles (Join-Path $tmp 'other-home')
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $other.Defaults) | Out-Null
    $otherText = "{`n  `"ca-url`": `"https://ca.example.org`"`n}`n"
    [IO.File]::WriteAllText($other.Defaults, $otherText)
    $r3 = Set-TelimaticStepConfig $other
    Check ($r3 -eq 'other' -and [IO.File]::ReadAllText($other.Defaults) -eq $otherText) "another CA's defaults.json is left as it is ($r3)"

    $refused = $false
    try { [void](Get-TelimaticStepFiles 'relative/dir') } catch { $refused = $true }
    Check $refused "a 'step path' that is not absolute is refused"

    # --- the SSH host CA line in known_hosts (part 4): added once after the person's own line (one
    # with no final newline is not joined onto), a second call changes nothing, and the uninstall
    # leaves the person's line. The expected line is read from ssh/known_hosts, not from the script.
    $khLine = @([IO.File]::ReadAllLines((Join-Path $repo 'ssh/known_hosts')) | Where-Object { $_.StartsWith('@cert-authority ') })
    Check ($khLine.Count -eq 1 -and $TelimaticHostCaLine -ceq $khLine[0]) 'the .ps1 host CA line is the one in ssh/known_hosts'
    $kh = Join-Path (Join-Path $tmp 'kh-home') 'known_hosts'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $kh) | Out-Null
    [IO.File]::WriteAllText($kh, 'old.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn')
    $k1 = Install-TelimaticHostCa $kh
    $want = "old.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn`n$TelimaticHostCaMark`n$($khLine[0])`n"
    Check ($k1 -eq 'written' -and [IO.File]::ReadAllText($kh) -ceq $want) "known_hosts is the person's line, then our comment and the CA line ($k1)"
    $k2 = Install-TelimaticHostCa $kh
    Check ($k2 -eq 'done' -and [IO.File]::ReadAllText($kh) -ceq $want) "a second call changes nothing ($k2)"
    Check ([IO.File]::ReadAllBytes($kh)[0] -eq [byte][char]'o') 'known_hosts has no byte-order mark'
    Uninstall-TelimaticHostCa $kh
    Check ([IO.File]::ReadAllText($kh) -ceq "old.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn`n") 'the uninstall leaves only the person''s line'
    $kh2 = Join-Path (Join-Path $tmp 'kh-new') 'known_hosts'
    [void](Install-TelimaticHostCa $kh2)
    Uninstall-TelimaticHostCa $kh2
    Check ((Test-Path -LiteralPath $kh2) -and [IO.File]::ReadAllText($kh2) -eq '') 'a known_hosts that held only our lines is left empty'

    # --- the %USERPROFILE%\.ssh\config block (part 4): at the TOP of the file, above the person's
    # lines; a second call changes nothing; a block further down is moved to the top; a broken block
    # stops with the file unchanged; a CRLF file stays CRLF; the uninstall leaves the person's lines.
    # The expected block is written out here, not read from the script.
    $block = "# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>`nHost *.telimatic.internal`n    StrictHostKeyChecking yes`n    IdentitiesOnly no`nHost *`n# <<< telimatic-setup <<<`n"
    $sc = Join-Path (Join-Path $tmp 'sc-home') 'config'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $sc) | Out-Null
    [IO.File]::WriteAllText($sc, "Host *`n    StrictHostKeyChecking no")
    $s1 = Install-TelimaticSshConfig $sc
    $want = $block + "Host *`n    StrictHostKeyChecking no`n"
    Check ($s1 -eq 'written' -and [IO.File]::ReadAllText($sc) -ceq $want) "ssh config is the block, then the person's lines ($s1)"
    (Get-Item $sc).LastWriteTime = $past
    $s2 = Install-TelimaticSshConfig $sc
    Check ($s2 -eq 'done' -and [IO.File]::ReadAllText($sc) -ceq $want -and (Get-Item $sc).LastWriteTime -eq $past) "a second call changes nothing ($s2)"
    Check ([IO.File]::ReadAllBytes($sc)[0] -eq [byte][char]'#') 'ssh config has no byte-order mark'
    Uninstall-TelimaticSshConfig $sc
    Check ([IO.File]::ReadAllText($sc) -ceq "Host *`n    StrictHostKeyChecking no`n") 'the uninstall leaves only the person''s lines'
    $above = "Host *.telimatic.internal`n    StrictHostKeyChecking ask`n"
    [IO.File]::WriteAllText($sc, $above + $block)
    [void](Install-TelimaticSshConfig $sc)
    Check ([IO.File]::ReadAllText($sc) -ceq ($block + $above)) 'a block further down is moved to the top, once'
    [IO.File]::WriteAllText($sc, "Host a`r`n    User al`r`n")
    [void](Install-TelimaticSshConfig $sc)
    Check ([IO.File]::ReadAllText($sc) -ceq ($block.Replace("`n", "`r`n") + "Host a`r`n    User al`r`n")) 'a CRLF file stays CRLF'
    foreach ($broken in @("# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>`nHost a`n",
                          "# <<< telimatic-setup <<<`nHost a`n# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>`n")) {
        [IO.File]::WriteAllText($sc, $broken)
        $msg = ''
        try { [void](Install-TelimaticSshConfig $sc) } catch { $msg = $_.Exception.Message }
        Check ($msg -match 'broken telimatic-setup block' -and [IO.File]::ReadAllText($sc) -ceq $broken) "a broken block stops the run and leaves the file as it is ($msg)"
    }
    # A copy beside the file is what a cut write leaves (the person's file as it was): the next
    # call stops, names it, and changes neither file. Same for known_hosts.
    foreach ($f in @($sc, $kh)) {
        [IO.File]::WriteAllText($f, "Host z`n")
        [IO.File]::WriteAllText($f + '.telimatic-setup.bak', "Host a`n    User al`n")
        $msgs = @()
        foreach ($call in @({ [void](Install-TelimaticSshConfig $f) }, { Uninstall-TelimaticSshConfig $f }, { [void](Install-TelimaticHostCa $f) }, { Uninstall-TelimaticHostCa $f })) {
            $m = ''
            try { & $call } catch { $m = $_.Exception.Message }
            $msgs += $m
        }
        Check ((@($msgs | Where-Object { $_ -match 'an earlier run was cut while it wrote' }).Count -eq 4) -and [IO.File]::ReadAllText($f) -ceq "Host z`n" -and [IO.File]::ReadAllText($f + '.telimatic-setup.bak') -ceq "Host a`n    User al`n") "with a copy beside $(Split-Path -Leaf $f), every install and uninstall stops and changes neither file"
        Remove-Item -LiteralPath ($f + '.telimatic-setup.bak') -Force
    }
    # A config that is not UTF-8 (an ANSI 0xE9 byte) would be written back with that byte replaced:
    # the call stops and the bytes stay.
    $ansi = [byte[]](0x48,0x6F,0x73,0x74,0x20,0x63,0x61,0x66,0xE9,0x0A)
    [IO.File]::WriteAllBytes($sc, $ansi)
    $msg = ''
    try { [void](Install-TelimaticSshConfig $sc) } catch { $msg = $_.Exception.Message }
    Check ($msg -match 'is not UTF-8 text' -and ([Convert]::ToBase64String([IO.File]::ReadAllBytes($sc)) -ceq [Convert]::ToBase64String($ansi))) "a config that is not UTF-8 stops the call, bytes unchanged ($msg)"
    $sc2 = Join-Path (Join-Path $tmp 'sc-new') 'config'
    [void](Install-TelimaticSshConfig $sc2)
    Check ([IO.File]::ReadAllText($sc2) -ceq $block) 'a new ssh config holds the block only'
    Check ((Split-Path -Leaf (Get-TelimaticSshConfigPath)) -eq 'config' -and (Split-Path -Parent (Get-TelimaticSshConfigPath)) -eq (Split-Path -Parent (Get-TelimaticKnownHostsPath))) 'the ssh config is beside known_hosts'

    # --- the username line in the block: written, kept by a later run with no name, taken out again
    [IO.File]::WriteAllText($sc, "Host a`n    User al`n")
    [void](Install-TelimaticSshConfig $sc 'jsmith')
    $withUser = $block.Replace("    IdentitiesOnly no`n", "    IdentitiesOnly no`n    User jsmith`n")
    Check ([IO.File]::ReadAllText($sc) -ceq ($withUser + "Host a`n    User al`n")) "the username goes into the block`n$([IO.File]::ReadAllText($sc))"
    Check ((Install-TelimaticSshConfig $sc) -eq 'done' -and (Get-TelimaticSshConfigUser $sc) -ceq 'jsmith') 'a later run with no name keeps it'
    [void](Install-TelimaticSshConfig $sc 'kim')
    Check ([IO.File]::ReadAllText($sc) -ceq ($withUser.Replace('jsmith', 'kim') + "Host a`n    User al`n")) 'another name replaces it, once'
    Uninstall-TelimaticSshConfig $sc
    Check ([IO.File]::ReadAllText($sc) -ceq "Host a`n    User al`n") 'the uninstall takes the username out with the block'

    # --- the sign-in: the username comes from the login server's refusal
    Check ((Get-TelimaticToldUser 'google signs only the one principal jsmith for this account (step ssh login --principal jsmith).') -ceq 'jsmith') 'the username is read from the refusal'
    Check ((Get-TelimaticToldUser 'this Google account is not on the people list (inventory users).') -ceq '') 'another refusal names no username'
    $cmdText = Get-TelimaticLoginCmdText 'C:\Users\a b\step.exe' 'jsmith'
    Check ($cmdText -cmatch '"C:\\Users\\a b\\step\.exe" ssh login --provisioner google --comment telimatic-ssh --principal jsmith %\*\r\n$' -and $cmdText.StartsWith("@echo off`r`n")) "telimatic-login.cmd runs the same sign-in`n$cmdText"
    if (-not (Test-TelimaticOnWindows) -and (Get-Command ssh-keygen -ErrorAction SilentlyContinue)) {
        # A fake step that refuses as the CA's template does, a fake ssh-add over a file, and the
        # REAL ssh-keygen, which makes the certificate and reads it back.
        $fb = Join-Path $tmp 'fakebin'
        New-Item -ItemType Directory -Path $fb | Out-Null
        [IO.File]::WriteAllText((Join-Path $fb 'step'), @'
#!/bin/sh
[ "$1" = ca ] && exit "${FAKE_CA_HEALTH_RC:-0}"
echo "$*" >> "$FAKE_LOG_DIR/logins"
[ -z "$FAKE_LOGIN_SAYS" ] || { echo "$FAKE_LOGIN_SAYS" >&2; exit 1; }
case " $* " in
  *" --principal jsmith "*)
    k="$FAKE_LOG_DIR/key"; rm -f "$k"*
    ssh-keygen -q -t ecdsa -N '' -C telimatic-ssh -f "$k" &&
      ssh-keygen -q -s "$k" -I jsmith@example.org -n jsmith -V 20300101080000:20300102000000 "$k.pub" || exit 98
    cat "$k-cert.pub" >> "$FAKE_LOG_DIR/agent" ;;
  *) echo "The request could not be completed: google signs only the one principal jsmith for this account (step ssh login --principal jsmith)." >&2; exit 1 ;;
esac
'@)
        [IO.File]::WriteAllText((Join-Path $fb 'ssh-add'), "#!/bin/sh`ncat `"`$FAKE_LOG_DIR/agent`" 2>/dev/null || exit 1`n")
        & chmod 755 (Join-Path $fb 'step') (Join-Path $fb 'ssh-add')
        $keep = @{}
        foreach ($n in 'PATH', 'HOME', 'SSH_AUTH_SOCK', 'LOCALAPPDATA', 'TZ', 'FAKE_LOG_DIR', 'FAKE_LOGIN_SAYS', 'FAKE_CA_HEALTH_RC') { $keep[$n] = [Environment]::GetEnvironmentVariable($n) }
        function Start-LoginCase([string]$Name) {
            $d = Join-Path $tmp $Name
            New-Item -ItemType Directory -Force -Path (Join-Path $d '.ssh') | Out-Null
            $env:HOME = $d; $env:FAKE_LOG_DIR = $d; $env:LOCALAPPDATA = $d; $env:FAKE_LOGIN_SAYS = ''; $env:FAKE_CA_HEALTH_RC = '0'
            # The functions ask these two for their paths; here they answer inside the case's folder.
            $script:caseDir = $d
        }
        function Get-TelimaticKnownHostsPath { return (Join-Path $script:caseDir '.ssh/known_hosts') }
        function Get-TelimaticStepHome { return (Join-Path $script:caseDir 'stephome') }
        try {
            $env:PATH = $fb + ':' + $env:PATH; $env:SSH_AUTH_SOCK = '/rig/agent'; $env:TZ = 'UTC'
            $exe = Join-Path $fb 'step'
            $first = 'ssh login --provisioner google --comment telimatic-ssh'
            Start-LoginCase 'login-new'
            $out = @(Invoke-TelimaticLogin $exe '' 6>&1)
            $text = ($out | ForEach-Object { "$_" }) -join "`n"
            $logins = @([IO.File]::ReadAllLines((Join-Path $caseDir 'logins')))
            Check ($out[-1] -eq $true -and $logins.Count -eq 2 -and $logins[0] -ceq $first -and $logins[1] -ceq "$first --principal jsmith") "with no username: one sign-in with no name, one with the name the CA told: $($logins -join ' | ')`n$text"
            Check ($text -match "Your username on our servers is 'jsmith'" -and $text -match 'Until       : 2030-01-02 00:00:00' -and $text -notmatch 'could not be completed') "it says the username and the end time from the certificate, and shows no error`n$text"
            Check ((Get-TelimaticSshConfigUser (Get-TelimaticSshConfigPath)) -ceq 'jsmith' -and (Test-TelimaticLoginCmdOurs (Get-TelimaticLoginCmdPath))) 'the username is in the ssh config, telimatic-login.cmd is there'
            [void](Invoke-TelimaticLogin $exe '' 6>$null)
            Check (@([IO.File]::ReadAllLines((Join-Path $caseDir 'logins'))).Count -eq 3) 'the second run signs in once'
            Uninstall-TelimaticLoginCmd
            Check (-not (Test-Path (Get-TelimaticLoginCmdPath))) 'the uninstall removes telimatic-login.cmd'

            Start-LoginCase 'login-own-user'
            $own = "Host *.use1.telimatic.internal`n    User ubuntu`n"
            [IO.File]::WriteAllText((Get-TelimaticSshConfigPath), $own)
            $text = (@(Invoke-TelimaticLogin $exe '' 6>&1) | ForEach-Object { "$_" }) -join "`n"
            Check ([IO.File]::ReadAllText((Get-TelimaticSshConfigPath)) -ceq $own -and $text -match "says User ubuntu for our servers") "a User of the person's own for our names stays, and the script says to write jsmith@`n$text"

            Start-LoginCase 'login-refused'
            $env:FAKE_LOGIN_SAYS = 'The request could not be completed: this Google account is not on the people list (inventory users).'
            $out = @(Invoke-TelimaticLogin $exe '' 6>&1)
            $text = ($out | ForEach-Object { "$_" }) -join "`n"
            Check ($out[-1] -eq $false -and $text -match 'has no login on our servers' -and @([IO.File]::ReadAllLines((Join-Path $caseDir 'logins'))).Count -eq 1 -and -not (Test-Path (Get-TelimaticSshConfigPath))) "an account with no login: it says so, no second browser, no username written`n$text"

            Start-LoginCase 'login-no-warp'
            $env:FAKE_CA_HEALTH_RC = '1'
            $out = @(Invoke-TelimaticLogin $exe '' 6>&1)
            Check ($out[-1] -eq $false -and "$($out[0])" -match 'WARP' -and -not (Test-Path (Join-Path $caseDir 'logins'))) 'the CA not answering: it names WARP and opens no browser'
        } finally { foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n]) } }
    } else { Write-Host 'SKIP  the sign-in with a fake step (no ssh-keygen here, or this is Windows)' }

    # --- a download that is not the pinned archive installs nothing
    $bad = Join-Path $tmp 'step_windows_0.31.0_amd64.zip'
    [IO.File]::WriteAllText($bad, 'not the step archive')
    $dest = Join-Path $tmp 'dest-bad'
    $msg = ''
    try { [void](Expand-TelimaticStepArchive $bad (Get-TelimaticStepAsset 'AMD64').Sha256 $dest) } catch { $msg = $_.Exception.Message }
    Check ($msg -match 'SHA-256 MISMATCH' -and -not (Test-Path $dest)) 'a download that is not the pinned archive is refused, and nothing is unpacked'

    if ($WindowsZip) {
        $dest = Join-Path $tmp 'dest-real'
        $work = Join-Path $tmp 'work-real'
        New-Item -ItemType Directory -Path $work | Out-Null
        $exe = Expand-TelimaticStepArchive $WindowsZip (Get-TelimaticStepAsset 'AMD64').Sha256 $work
        $head = [IO.File]::ReadAllBytes($exe)[0..1]
        Check ((Split-Path -Leaf $exe) -eq 'step.exe' -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A) 'the real Windows amd64 archive passes its pin and unpacks step.exe (an MZ executable)'
    } else {
        Write-Host 'SKIP  the real Windows archive (no -WindowsZip given)'
    }

    # --- our own step copy is used only at the pinned version (a moved pin installs the new one)
    $fake = Join-Path $tmp 'fake-step'
    [IO.File]::WriteAllText($fake, "#!/bin/sh`necho 'Smallstep CLI/0.30.0 (fake)'`n")
    & chmod 755 $fake
    Check (-not (Test-TelimaticPinnedStep $fake)) 'a step that answers 0.30.0 is not the pinned version'
    [IO.File]::WriteAllText($fake, "#!/bin/sh`necho 'Smallstep CLI/0.31.0 (fake)'`n")
    Check (Test-TelimaticPinnedStep $fake) 'a step that answers 0.31.0 is the pinned version'

    # --- a root file that differs only in letter case is not "done" (base64 is case-sensitive)
    $files2 = Get-TelimaticStepFiles (Join-Path $tmp 'case-home')
    [void](Set-TelimaticStepConfig $files2)
    [IO.File]::WriteAllText($files2.Root, (Get-TelimaticCertPem).ToLowerInvariant())
    Check (-not (Test-TelimaticStepConfigDone $files2)) 'a root file that differs only in letter case is rewritten'

    # --- the PATH check (the registry write itself is Windows only)
    Check (Test-TelimaticPathHas 'C:\Windows;C:\Users\a\AppData\Local\Programs\step\' 'C:\Users\a\AppData\Local\Programs\step') 'a PATH entry with a trailing backslash counts'
    Check (-not (Test-TelimaticPathHas 'C:\Windows;C:\stepx' 'C:\step')) 'a PATH entry that only starts the same does not count'

    # --- the whole script, in a child pwsh with HOME in the temp directory
    $childHome = Join-Path $tmp 'child-home'
    New-Item -ItemType Directory -Path $childHome | Out-Null
    $env:HOME = $childHome
    # pwsh itself writes its own files under HOME: what a bare pwsh leaves is the baseline.
    & pwsh -NoProfile -Command '$null' | Out-Null
    $baseline = (@(Get-ChildItem -Force -Recurse $childHome | ForEach-Object FullName) | Sort-Object) -join "`n"
    $out = & pwsh -NoProfile -File $script -Show 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0 -and $out -match 'a browser opens: choose your @telimatic.com Google account' -and $out -match 'nothing was changed') "-Show exits 0, names the sign-in, changes nothing`n$out"
    $now = (@(Get-ChildItem -Force -Recurse $childHome | ForEach-Object FullName) | Sort-Object) -join "`n"
    Check ($now -eq $baseline) "-Show writes nothing in HOME`n$now"
    Check ($out -match '\| Host \*\.telimatic\.internal' -and $out -match '\|     StrictHostKeyChecking yes') "-Show prints the ssh config block it would write`n$out"
    if (-not (Test-TelimaticOnWindows)) {
        $out = & pwsh -NoProfile -File $script -Step -NoLogin 2>&1 | Out-String
        Check ($LASTEXITCODE -ne 0 -and $out -match 'WINDOWS settings' -and ((@(Get-ChildItem -Force -Recurse $childHome | ForEach-Object FullName) | Sort-Object) -join "`n") -eq $baseline) "off Windows, -Step stops with an error and changes nothing`n$out"
    }
    $probe = "`$User = 'mine'; `$s = [IO.File]::ReadAllText('$script'); try { `$s | Invoke-Expression } catch { }; & ([scriptblock]::Create(`$s)) -Show | Out-Null; Write-Output ('SESSION-ALIVE user=' + `$User + ' functions=' + @(Get-Command *Telimatic* -ErrorAction SilentlyContinue).Count)"
    $out = & pwsh -NoProfile -Command $probe 2>&1 | Out-String
    Check ($out -match 'SESSION-ALIVE') "the session survives both the iex form and the scriptblock form`n$out"
    Check ($out -match 'SESSION-ALIVE user=mine functions=0') "irm | iex leaves the person's session as it was (their `$User, no Telimatic functions)`n$out"

    # --- a download cut short runs nothing: cut just after the name of the last call, and just
    # before the final brace (both prefixes of the real file)
    $full = [IO.File]::ReadAllText($script)
    $at = $full.LastIndexOf('Invoke-TelimaticSetup')
    foreach ($cut in @($full.Substring(0, $at + 'Invoke-TelimaticSetup'.Length), $full.Substring(0, $full.LastIndexOf('}')))) {
        $cutFile = Join-Path $tmp 'cut.ps1'
        [IO.File]::WriteAllText($cutFile, $cut)
        $out = & pwsh -NoProfile -Command "try { [IO.File]::ReadAllText('$cutFile') | Invoke-Expression } catch { }; 'DONE'" 2>&1 | Out-String
        Check ($out -notmatch 'Telimatic internal root CA') "a download cut at byte $($cut.Length) of $($full.Length) runs nothing`n$out"
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "$($script:total - $script:failed)/$($script:total) checks passed"
if ($script:failed -gt 0) { exit 1 }
