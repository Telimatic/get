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
    foreach ($bad in 'Sam', '-oproxycommand', 'sam@example.org', "sam`n", 'a"b', 'a&calc') {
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
    $block = "# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>`nHost *.telimatic.internal`n    StrictHostKeyChecking yes`nHost *`n# <<< telimatic-setup <<<`n"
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
    $held = 'exec "cd /d %%LOCALAPPDATA%%\Programs\step 2>nul && .\telimatic-login.cmd --check >nul 2>nul"'
    $short = "Host *.*.oci *.*.aws`n    HostName %h.telimatic.internal`n    StrictHostKeyChecking yes`n    CanonicalizeHostname yes`n    CanonicalizeMaxDots 1`n"
    $withUser = $block.Replace("`nHost *`n", "`n${short}Match !canonical host *.telimatic.internal $held`n    User jsmith`nMatch !canonical host *.telimatic.internal user jsmith $held`n    IdentitiesOnly no`nHost *`n")
    $plain = $block.Replace("`nHost *`n", "`n    User jsmith`n    IdentitiesOnly no`n$short    User jsmith`n    IdentitiesOnly no`nHost *`n")
    Check ([IO.File]::ReadAllText($sc) -ceq ($withUser + "Host a`n    User al`n")) "the username goes into the block`n$([IO.File]::ReadAllText($sc))"
    Check ((Install-TelimaticSshConfig $sc) -eq 'done' -and (Get-TelimaticSshConfigUser $sc) -ceq 'jsmith') 'a later run with no name keeps it'
    [void](Install-TelimaticSshConfig $sc 'kim')
    Check ([IO.File]::ReadAllText($sc) -ceq ($withUser.Replace('jsmith', 'kim') + "Host a`n    User al`n")) 'another name replaces it, once'
    [void](Install-TelimaticSshConfig $sc 'jsmith' $false ' !db1.x.oci')
    Check ([IO.File]::ReadAllText($sc).Contains("Host *.*.oci *.*.aws !db1.x.oci`n") -and (Install-TelimaticSshConfig $sc) -eq 'done') 'a short name of the person is left out, and a later run keeps that'
    [void](Install-TelimaticSshConfig $sc 'jsmith' $true)
    Check ([IO.File]::ReadAllText($sc) -ceq ($plain + "Host a`n    User al`n") -and (Install-TelimaticSshConfig $sc) -eq 'done') 'the plain form has no Match line, and a later run keeps it'
    Uninstall-TelimaticSshConfig $sc
    Check ([IO.File]::ReadAllText($sc) -ceq "Host a`n    User al`n") 'the uninstall takes the username out with the block'

    # --- the sign-in: the username comes from the login server's refusal
    Check ((Get-TelimaticToldUser 'google signs only the one principal jsmith for this account (step ssh login --principal jsmith).') -ceq 'jsmith') 'the username is read from the refusal'
    Check ((Get-TelimaticToldUser 'this Google account is not on the people list (inventory users).') -ceq '') 'another refusal names no username'
    $cmdText = Get-TelimaticLoginCmdText 'C:\Users\a b\step.exe' 'jsmith'
    Check ($cmdText -cmatch '\r\ncall "C:\\Users\\a b\\step\.exe" ssh login --provisioner google --comment telimatic-ssh --principal jsmith %\*\r\nif errorlevel 1 exit /b 1\r\n' -and $cmdText.StartsWith("@echo off`r`n")) "telimatic-login.cmd runs the same sign-in`n$cmdText"
    # The sign-in with a fake step that refuses as the CA's template does, and the REAL ssh, ssh-keygen,
    # ssh-add and ssh-agent. On Windows the agent is the machine's one service, so only CI runs this there.
    $agentPid = ''
    $canRun = [bool](Get-Command ssh-keygen -ErrorAction SilentlyContinue)
    if (Test-TelimaticOnWindows) { $canRun = $canRun -and $env:CI -and (Get-Service ssh-agent).Status -eq 'Running' }
    if ($canRun) {
        $fb = Join-Path $tmp 'fakebin'
        New-Item -ItemType Directory -Path $fb | Out-Null
        [IO.File]::WriteAllText((Join-Path $fb 'fake-step.ps1'), @'
$all = $args -join ' '
if ($args[0] -eq 'ca') { exit [int]$env:FAKE_CA_HEALTH_RC }
if ($all -match '--help') { '--comment=value'; exit 0 }
[IO.File]::AppendAllText((Join-Path $env:FAKE_LOG_DIR 'logins'), "$all`n")
if ($env:FAKE_LOGIN_SAYS) { [Console]::Error.WriteLine($env:FAKE_LOGIN_SAYS); exit 1 }
if ($all -notmatch '--principal jsmith( |$)') {
    [Console]::Error.WriteLine('The request could not be completed: google signs only the one principal jsmith for this account (step ssh login --principal jsmith).'); exit 1
}
if ($env:FAKE_AGENT_REFUSES) { [Console]::Error.WriteLine('x SSH Agent: agent refused operation'); exit 0 }
$name = 'jsmith'; if ($env:FAKE_CERT_NAME) { $name = $env:FAKE_CERT_NAME }
$time = '20300101080000:20300102000000'; if ($env:FAKE_CERT_TIME) { $time = $env:FAKE_CERT_TIME }
$k = Join-Path $env:FAKE_LOG_DIR 'key'; Remove-Item "$k*" -Force -ErrorAction SilentlyContinue
$empty = '""'; if ($PSVersionTable.PSVersion.Major -ge 7) { $empty = '' }
& ssh-keygen -q -t ecdsa -N $empty -C telimatic-ssh -f $k; if ($LASTEXITCODE) { exit 98 }
& ssh-keygen -q -s $k -I jsmith@example.org -n $name -V $time "$k.pub"; if ($LASTEXITCODE) { exit 98 }
& ssh-add -q $k; exit $LASTEXITCODE
'@)
        if (Test-TelimaticOnWindows) {
            $exe = Join-Path $fb 'step.cmd'
            # The end time of a certificate is the real step's answer (CI installs it first: RIG_REAL_STEP).
            [IO.File]::WriteAllText($exe, "@if `"%~2`"==`"needs-renewal`" goto real`r`n@powershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0fake-step.ps1`" %*`r`n@exit /b`r`n:real`r`n@`"%RIG_REAL_STEP%`" %*`r`n")
        } else {
            $exe = Join-Path $fb 'step'
            [IO.File]::WriteAllText($exe, "#!/bin/sh`nexec pwsh -NoProfile -File '$fb/fake-step.ps1' `"`$@`"`n")
            & chmod 755 $exe
        }
        $keep = @{}
        foreach ($n in 'HOME', 'SSH_AUTH_SOCK', 'TZ', 'LOCALAPPDATA', 'FAKE_LOG_DIR', 'FAKE_LOGIN_SAYS', 'FAKE_CA_HEALTH_RC', 'FAKE_AGENT_REFUSES', 'FAKE_CERT_NAME', 'FAKE_CERT_TIME') { $keep[$n] = [Environment]::GetEnvironmentVariable($n) }
        function Start-LoginCase([string]$Name) {
            $d = Join-Path $tmp $Name
            New-Item -ItemType Directory -Force -Path (Join-Path $d '.ssh') | Out-Null
            $env:FAKE_LOG_DIR = $d; $env:FAKE_LOGIN_SAYS = ''; $env:FAKE_CA_HEALTH_RC = '0'; $env:FAKE_AGENT_REFUSES = ''; $env:FAKE_CERT_NAME = ''; $env:FAKE_CERT_TIME = ''
            # The functions ask these two for their paths; here they answer inside the case's folder. The
            # exec line of the ssh config finds telimatic-login.cmd under LOCALAPPDATA.
            $script:caseDir = $d
            $env:LOCALAPPDATA = $d
            Clear-RigAgent
        }
        function Clear-RigAgent { $ErrorActionPreference = 'Continue'; & ssh-add -D *> $null }
        function Get-TelimaticKnownHostsPath { return (Join-Path $script:caseDir '.ssh/known_hosts') }
        function Get-TelimaticStepHome { return (Join-Path $script:caseDir 'Programs\step') }
        function Get-RigLogins { $f = Join-Path $script:caseDir 'logins'; if (Test-Path $f) { return @([IO.File]::ReadAllLines($f)) }; return @() }
        # 'Continue' in this function only: under 'Stop', 5.1 makes a program's stderr line an error.
        function Invoke-RigCmd([string]$Path, [string[]]$Rest = @()) { $ErrorActionPreference = 'Continue'; return ((& cmd /c $Path @Rest 2>&1 | ForEach-Object { "$_" }) -join "`n") }
        # The whole standard output of ssh for one of our names.
        function Get-RigSshOutput([string]$Config) { $ErrorActionPreference = 'Continue'; return (@(& ssh -G -F $Config host1.telimatic.internal 2>$null) -join "`n") }
        # Runs the sign-in: @{ Ok; Text }.
        function Invoke-RigLogin([string]$Server = '') {
            $out = @(Invoke-TelimaticLogin $exe '' $Server 6>&1)
            return @{ Ok = $out[-1]; Text = (($out | ForEach-Object { "$_" }) -join "`n") }
        }
        try {
            $env:TZ = 'UTC'
            if (-not (Test-TelimaticOnWindows)) {
                $env:SSH_AUTH_SOCK = Join-Path $tmp 'a'
                if (((& ssh-agent -s -a $env:SSH_AUTH_SOCK) -join ' ') -match 'SSH_AGENT_PID=(\d+)') { $agentPid = $Matches[1] }
            }
            $first = 'ssh login --provisioner google --comment telimatic-ssh'
            Start-LoginCase 'login new'     # a space, as in "C:\Users\John Doe"
            $r = Invoke-RigLogin
            $logins = @(Get-RigLogins)
            if ($logins.Count -ne 2) { Write-Host "DEBUG step said: $((Invoke-TelimaticLoginOnce $exe '').Text)"; Write-Host "DEBUG env: LOCALAPPDATA=$env:LOCALAPPDATA FAKE_LOG_DIR=$env:FAKE_LOG_DIR" }
            Check ($r.Ok -eq $true -and $logins.Count -eq 2 -and $logins[0] -ceq $first -and $logins[1] -ceq "$first --principal jsmith") "with no username: one sign-in with no name, one with the name the CA told: $($logins -join ' | ')`n$($r.Text)"
            Check ($r.Text -match "Your username on our servers is 'jsmith'" -and $r.Text -match 'Until       : 2030-01-02 00:00:00' -and $r.Text -notmatch 'could not be completed') "it says the username and the end time from the certificate, and shows no error`n$($r.Text)"
            $config = Get-TelimaticSshConfigPath
            $cfgText = [IO.File]::ReadAllText($config)
            Check ((Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -ceq 'jsmith' -and (Test-TelimaticLoginCmdOurs (Get-TelimaticLoginCmdPath))) "ssh -G: the username for our servers; telimatic-login.cmd is there`n$cfgText"
            Check ((Get-TelimaticSshSetting $config 'web1.example.oci' 'hostname') -ceq 'web1.example.oci.telimatic.internal' -and (Get-TelimaticSshSetting $config 'web1.example.oci' 'stricthostkeychecking') -ceq 'true') 'ssh -G for a short name: the full name, strict host keys'
            Check (((& ssh-add -l 2>$null) -join ' ') -notmatch 'telimatic-setup-test') 'the throw-away key of the agent test is out again'
            if (Test-TelimaticOnWindows) {
                Check ((Get-TelimaticSshSetting $config 'web1.example.oci' 'user') -ceq 'jsmith') 'ssh -G for a short name: the username'
                Check ($cfgText.Contains($TelimaticSshHeld)) "Windows ssh runs the Match exec line, so the block has it`n$cfgText"
                # Windows ssh gives the `exec` command its own standard output, which is the data of scp, sftp,
                # git and rsync: so all that ssh prints must be the same as with a block that has no `exec`.
                $noExec = Join-Path $script:caseDir 'no-exec'
                [IO.File]::WriteAllLines($noExec, [string[]](Get-TelimaticSshConfigBlock 'jsmith' $true))
                $want = Get-RigSshOutput $noExec
                $got = Get-RigSshOutput $config
                Check ($want -match '(?m)^user jsmith$' -and $got -ceq $want) "with the certificate in the agent, the exec line writes nothing on ssh's standard output`n$(@($got -split "`n" | Where-Object { ($want -split "`n") -cnotcontains $_ }) -join "`n")"
                $o = Invoke-RigCmd (Get-TelimaticLoginCmdPath) @('--check')
                Check ($LASTEXITCODE -eq 0 -and $o -eq '') "telimatic-login.cmd --check: exit 0 and not a word with a valid certificate`n$o"
                Clear-RigAgent
                Check ((Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -cne 'jsmith') 'ssh -G with no certificate: the username is gone again'
                $strict = Join-Path $script:caseDir 'strict'
                [IO.File]::WriteAllLines($strict, [string[]](Get-TelimaticSshConfigBlock ''))
                Check ((Get-RigSshOutput $config) -ceq (Get-RigSshOutput $strict)) 'with no certificate, ssh prints what the strict block alone gives: nothing more on its standard output'
                $env:FAKE_CERT_TIME = '20200101080000:20200102000000'
                [void](Invoke-RigCmd $exe @('ssh', 'login', '--principal', 'jsmith', '--comment', 'telimatic-ssh'))
                $env:FAKE_CERT_TIME = ''
                $o = Invoke-RigCmd (Get-TelimaticLoginCmdPath) @('--check')
                Check ($LASTEXITCODE -eq 1 -and (Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -cne 'jsmith' -and ((& ssh-add -l 2>$null) -join ' ') -match 'telimatic-ssh') "a certificate that has ended but is still in the agent counts as none: --check exit 1, not the username`n$o"
                Clear-RigAgent
                $cmd = Get-TelimaticLoginCmdPath
                $o = Invoke-RigCmd $cmd
                Check ($LASTEXITCODE -eq 0 -and (Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -ceq 'jsmith') "telimatic-login.cmd signs in again`n$o"
                Clear-RigAgent; $env:FAKE_AGENT_REFUSES = '1'
                $o = Invoke-RigCmd $cmd
                Check ($LASTEXITCODE -eq 1 -and $o -match 'Sign-in FAILED') "telimatic-login.cmd with no certificate at the end: exit 1`n$o"
                $env:FAKE_AGENT_REFUSES = ''; $env:FAKE_CA_HEALTH_RC = '1'
                $o = Invoke-RigCmd $cmd
                Check ($LASTEXITCODE -eq 1 -and $o -match 'WARP') "telimatic-login.cmd with the CA not answering: exit 1, WARP named`n$o"
                $env:FAKE_CA_HEALTH_RC = '0'
            } else {
                # No findstr here: ssh cannot follow the Match line, which is the case the plain form is for.
                Check (-not $cfgText.Contains($TelimaticSshHeld)) "an ssh that does not follow the Match line gets the plain form`n$cfgText"
            }
            $n = @(Get-RigLogins).Count
            [void](Invoke-TelimaticLogin $exe '' 6>$null)
            Check (@(Get-RigLogins).Count -eq $n + 1) 'the second run signs in once'
            Uninstall-TelimaticLoginCmd
            Check (-not (Test-Path (Get-TelimaticLoginCmdPath))) 'the uninstall removes telimatic-login.cmd'

            Start-LoginCase 'login-own-user'
            $more = Join-Path $caseDir '.ssh/more'
            [IO.File]::WriteAllText($more, "Host web*.example.telimatic.internal`n    User admin`n")
            $own = "Include `"$($more.Replace('\', '/'))`"`nMatch host *.east.telimatic.internal`n    User ubuntu`nHost db1.example.oci`n    HostName 192.0.2.7`n"
            [IO.File]::WriteAllText((Get-TelimaticSshConfigPath), $own)
            $r = Invoke-RigLogin
            Check ($r.Ok -eq $true -and [IO.File]::ReadAllText((Get-TelimaticSshConfigPath)).EndsWith($own) -and $r.Text -match 'logs in to our servers as (ubuntu admin|admin ubuntu)' -and $r.Text -match 'For the old one, write (ubuntu|admin)@') "own usernames in a Match block and in an included file are named in words`n$($r.Text)"
            Check ((Get-TelimaticSshSetting (Get-TelimaticSshConfigPath) 'db1.example.oci' 'hostname') -ceq '192.0.2.7') 'a short name of the person''s own keeps its HostName'

            foreach ($c in @{ Says = 'The request could not be completed: this Google account is not on the people list (inventory users).'; Want = 'has no login on our servers' },
                           @{ Says = 'something else'; Want = 'Did the browser open' }, @{ Refuses = '1'; Want = 'did not take the certificate' }) {
                Start-LoginCase ('login-refused-' + $c.Want.Replace(' ', '-'))
                [void](Install-TelimaticSshConfig (Get-TelimaticSshConfigPath))
                $before = [IO.File]::ReadAllText((Get-TelimaticSshConfigPath))
                $env:FAKE_LOGIN_SAYS = $c.Says; $env:FAKE_AGENT_REFUSES = $c.Refuses
                $r = Invoke-RigLogin
                Check ($r.Ok -eq $false -and $r.Text -match $c.Want -and [IO.File]::ReadAllText((Get-TelimaticSshConfigPath)) -ceq $before -and -not (Test-Path (Get-TelimaticLoginCmdPath))) "a sign-in that fails says '$($c.Want)', and the ssh config stays as it was`n$($r.Text)"
            }

            Start-LoginCase 'login-bad-name'
            $env:FAKE_CERT_NAME = 'a&calc'
            $m = ''
            try { [void](Invoke-RigLogin) } catch { $m = $_.Exception.Message }
            Check ($m -match 'unexpected username' -and -not (Test-Path (Get-TelimaticSshConfigPath)) -and -not (Test-Path (Get-TelimaticLoginCmdPath))) "a certificate with another kind of name stops, and nothing is written ($m)"

            Start-LoginCase 'login-no-warp'
            $env:FAKE_CA_HEALTH_RC = '1'
            $r = Invoke-RigLogin
            Check ($r.Ok -eq $false -and $r.Text -match 'WARP' -and @(Get-RigLogins).Count -eq 0) "the CA not answering: it names WARP and opens no browser`n$($r.Text)"
        } finally {
            Clear-RigAgent
            if ($agentPid) { Stop-Process -Id $agentPid -Force -ErrorAction SilentlyContinue }
            foreach ($n in $keep.Keys) { [Environment]::SetEnvironmentVariable($n, $keep[$n]) }
        }
    } else { Write-Host 'SKIP  the sign-in with a fake step (no ssh-keygen here, or Windows outside CI)' }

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
    $fake = Join-Path $tmp 'fake-step.cmd'
    function Write-RigStep([string]$Version) {
        if (Test-TelimaticOnWindows) { [IO.File]::WriteAllText($fake, "@echo Smallstep CLI/$Version (fake)`r`n") }
        else { [IO.File]::WriteAllText($fake, "#!/bin/sh`necho 'Smallstep CLI/$Version (fake)'`n"); & chmod 755 $fake }
    }
    Write-RigStep '0.30.0'
    Check (-not (Test-TelimaticPinnedStep $fake)) 'a step that answers 0.30.0 is not the pinned version'
    Write-RigStep '0.31.0'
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
