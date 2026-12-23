# Checks setup/telimatic-setup.ps1 with pwsh, on any OS (run.py runs it when pwsh is on
# PATH; by hand in a container: README.md, "Team setup").
#
#   pwsh -NoProfile -File tests/team-setup-rig/pwsh-rig.ps1 [-WindowsZip <step_windows_0.31.0_amd64.zip>]
#
# It loads the script's FUNCTIONS and its Telimatic* settings from the parsed file (nothing in the
# script runs), then checks: the archive name and pin per processor; the provisioner rule; the
# PEM it writes is ca/telimatic-internal-root-ca.crt; step's settings (no byte-order mark,
# a second call changes nothing, another CA's file is left alone); the SSH host CA line in
# known_hosts (added once, after the person's lines, and taken out again); our ssh settings in
# telimatic_config and the ~/.ssh/config block that reads them (at the top, once, moved back to the top, an older
# one replaced, a broken one refused, CRLF kept; ssh -G for other hosts does not change); a download that is not the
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

    # --- our ssh settings (part 4): they are in telimatic_config, and an Include block at the TOP of
    # %USERPROFILE%\.ssh\config reads them; a second call changes nothing; a block further down is moved to
    # the top; an older block that held the lines itself is replaced; a broken block stops with the file
    # unchanged; a CRLF file stays CRLF; the uninstall leaves the person's lines.
    # The expected text is written out here, not read from the script.
    $begin = "# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>`n"
    $end = "# <<< telimatic-setup <<<`n"
    $strictLines = "Host *.telimatic.internal`n    StrictHostKeyChecking yes`n"
    $oursText = "# written by telimatic-setup (get.telimatic.com/setup): ssh settings for our servers only`n" + $strictLines
    $oldBlock = $begin + $strictLines + "Host *`n" + $end
    function Get-RigBlock([string]$Config) { return $begin + 'Include "' + (Join-Path (Split-Path -Parent $Config) 'telimatic_config').Replace('\', '/') + "`"`n" + $end }
    $sc = Join-Path (Join-Path $tmp 'sc home') 'config'     # a space, as in "C:\Users\John Doe"
    $so = Join-Path (Split-Path -Parent $sc) 'telimatic_config'
    $block = Get-RigBlock $sc
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $sc) | Out-Null
    [IO.File]::WriteAllText($sc, "Host *`n    StrictHostKeyChecking no")
    $s1 = Install-TelimaticSshConfig $sc
    $want = $block + "Host *`n    StrictHostKeyChecking no`n"
    Check ($s1 -eq 'written' -and [IO.File]::ReadAllText($sc) -ceq $want -and [IO.File]::ReadAllText($so) -ceq $oursText) "ssh config is the block, then the person's lines, and our file has the strict lines ($s1)"
    foreach ($f in $sc, $so) { (Get-Item $f).LastWriteTime = $past }
    $s2 = Install-TelimaticSshConfig $sc
    Check ($s2 -eq 'done' -and [IO.File]::ReadAllText($sc) -ceq $want -and (Get-Item $sc).LastWriteTime -eq $past -and (Get-Item $so).LastWriteTime -eq $past) "a second call changes nothing ($s2)"
    Check ([IO.File]::ReadAllBytes($sc)[0] -eq [byte][char]'#' -and [IO.File]::ReadAllBytes($so)[0] -eq [byte][char]'#') 'the two files have no byte-order mark'
    Uninstall-TelimaticSshConfig $sc
    Check ([IO.File]::ReadAllText($sc) -ceq "Host *`n    StrictHostKeyChecking no`n" -and -not (Test-Path -LiteralPath $so)) 'the uninstall leaves only the person''s lines, and takes our file away'
    $above = "Host *.telimatic.internal`n    StrictHostKeyChecking ask`n"
    [IO.File]::WriteAllText($sc, $above + $block)
    [void](Install-TelimaticSshConfig $sc)
    Check ([IO.File]::ReadAllText($sc) -ceq ($block + $above)) 'a block further down is moved to the top, once'
    [IO.File]::WriteAllText($sc, $oldBlock + $above)
    [void](Install-TelimaticSshConfig $sc)
    Check ([IO.File]::ReadAllText($sc) -ceq ($block + $above) -and [IO.File]::ReadAllText($so) -ceq $oursText) 'an older block that held the lines itself is replaced: no "Host *" of ours is left'
    [IO.File]::WriteAllText($sc, "Host a`r`n    User al`r`n")
    [void](Install-TelimaticSshConfig $sc)
    Check ([IO.File]::ReadAllText($sc) -ceq ($block.Replace("`n", "`r`n") + "Host a`r`n    User al`r`n")) 'a CRLF file stays CRLF'
    [IO.File]::WriteAllText($so, "Host b`n")
    [IO.File]::WriteAllText($sc, "Host a`n")
    $msg = ''
    try { [void](Install-TelimaticSshConfig $sc) } catch { $msg = $_.Exception.Message }
    Uninstall-TelimaticSshConfig $sc
    Check ($msg -match 'is not a file of this script' -and [IO.File]::ReadAllText($so) -ceq "Host b`n" -and [IO.File]::ReadAllText($sc) -ceq "Host a`n") "a telimatic_config of the person's own stops the run, and both files stay ($msg)"
    Remove-Item -LiteralPath $so -Force

    # --- the person's other hosts: ALL that the real ssh -G prints for them is the same before and after,
    # with a config that starts with lines that have no "Host" above them.
    if (Get-Command ssh -ErrorAction SilentlyContinue) {
        function Get-RigSshAll([string]$Name) { $ErrorActionPreference = 'Continue'; return (@(& ssh -G -F $sc $Name 2>$null) -join "`n") }
        $others = 'other.example.org', 'a', 'gh'
        $own = "User bob`nServerAliveInterval 30`nHost a`n    User al`n    Port 2222`nHost gh`n    HostName github.com`nHost *`n    Compression yes`n"
        [IO.File]::WriteAllText($sc, $own)
        $before = @($others | ForEach-Object { Get-RigSshAll $_ })
        foreach ($name in '', 'jsmith') {
            [void](Install-TelimaticSshConfig $sc $name $true)
            $after = @($others | ForEach-Object { Get-RigSshAll $_ })
            Check ($before[0] -match '(?m)^serveraliveinterval 30$' -and $before[0] -match '(?m)^user bob$' -and ($after -join "`n`n") -ceq ($before -join "`n`n")) "ssh -G for other hosts prints the same, line for line (username: '$name')"
            Check ((Get-TelimaticSshSetting $sc 'host1.telimatic.internal' 'stricthostkeychecking') -ceq 'true') 'and for our server it is strict: ssh reads our file'
        }
        [IO.File]::WriteAllText($sc, $oldBlock + $own)
        [void](Install-TelimaticSshConfig $sc)
        Check ((@($others | ForEach-Object { Get-RigSshAll $_ }) -join "`n`n") -ceq ($before -join "`n`n")) 'the same after an older block is replaced'
        Uninstall-TelimaticSshConfig $sc
        Check ([IO.File]::ReadAllText($sc) -ceq $own) 'the uninstall gives the person''s file back'
    } else { Write-Host 'SKIP  ssh -G for other hosts (no ssh here)' }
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
    Check ([IO.File]::ReadAllText($sc2) -ceq (Get-RigBlock $sc2)) 'a new ssh config holds the block only'
    Check ((Split-Path -Leaf (Get-TelimaticSshConfigPath)) -eq 'config' -and (Split-Path -Parent (Get-TelimaticSshConfigPath)) -eq (Split-Path -Parent (Get-TelimaticKnownHostsPath))) 'the ssh config is beside known_hosts'

    # --- the username line in our file: written, kept by a later run with no name, taken out again
    [IO.File]::WriteAllText($sc, "Host a`n    User al`n")
    [void](Install-TelimaticSshConfig $sc 'jsmith')
    $held = 'exec "cd /d %%LOCALAPPDATA%%\Programs\step && (.\telimatic-login.cmd --check >nul 2>nul || powershell -NoProfile -ExecutionPolicy Bypass -File .\telimatic-login-auto.ps1 <nul >nul)"'
    $pcUser = if (Get-Command ssh -ErrorAction SilentlyContinue) { [Environment]::UserName + ',' } else { '' }
    $short = "Host *.*.oci *.*.aws`n    HostName %h.telimatic.internal`n    StrictHostKeyChecking yes`n    CanonicalizeHostname yes`n    CanonicalizeMaxDots 1`n"
    $withUser = $oursText + "${short}Match !canonical host *.telimatic.internal user ${pcUser}jsmith $held`n    User jsmith`n    IdentitiesOnly no`n"
    $plain = $oursText + "    User jsmith`n    IdentitiesOnly no`n$short    User jsmith`n    IdentitiesOnly no`n"
    Check ([IO.File]::ReadAllText($so) -ceq $withUser -and [IO.File]::ReadAllText($sc) -ceq ($block + "Host a`n    User al`n")) "the username goes into our file`n$([IO.File]::ReadAllText($so))"
    Check ((Install-TelimaticSshConfig $sc) -eq 'done' -and (Get-TelimaticSshConfigUser $sc) -ceq 'jsmith') 'a later run with no name keeps it'
    [void](Install-TelimaticSshConfig $sc 'kim')
    Check ([IO.File]::ReadAllText($so) -ceq $withUser.Replace('jsmith', 'kim')) 'another name replaces it, once'
    [void](Install-TelimaticSshConfig $sc 'jsmith' $false ' !db1.x.oci')
    Check ([IO.File]::ReadAllText($so).Contains("Host *.*.oci *.*.aws !db1.x.oci`n") -and (Install-TelimaticSshConfig $sc) -eq 'done') 'a short name of the person is left out, and a later run keeps that'
    [void](Install-TelimaticSshConfig $sc 'jsmith' $true)
    Check ([IO.File]::ReadAllText($so) -ceq $plain -and (Install-TelimaticSshConfig $sc) -eq 'done') 'the plain form has no Match line, and a later run keeps it'
    # Lines of an older script that hold a username stay as they are until a sign-in has worked. First the lines
    # in the config itself, then the form of 2026-12-21 in our file (its exec line opens no browser).
    Remove-Item -LiteralPath $so -Force
    [IO.File]::WriteAllText($sc, $begin + $plain.Replace($oursText, $strictLines) + "Host *`n" + $end + "Host a`n    User al`n")
    $before = [IO.File]::ReadAllText($sc)
    $said = Install-TelimaticSshConfig $sc
    Check ($said -eq 'kept' -and [IO.File]::ReadAllText($sc) -ceq $before -and -not (Test-Path -LiteralPath $so) -and (Get-TelimaticSshConfigUser $sc) -ceq 'jsmith') "an older block with a username stays as it is ($said)"
    [void](Install-TelimaticSshConfig $sc 'jsmith')
    Check ([IO.File]::ReadAllText($sc) -ceq ($block + "Host a`n    User al`n") -and [IO.File]::ReadAllText($so) -ceq $withUser) "after a sign-in, today's lines are in our file"
    $oldHeld = 'exec "cd /d %%LOCALAPPDATA%%\Programs\step 2>nul && .\telimatic-login.cmd --check >nul 2>nul"'
    $oldOurs = $oursText + "${short}Match !canonical host *.telimatic.internal $oldHeld`n    User jsmith`nMatch !canonical host *.telimatic.internal user jsmith $oldHeld`n    IdentitiesOnly no`n"
    [IO.File]::WriteAllText($so, $oldOurs)
    $said = Install-TelimaticSshConfig $sc
    Check ($said -eq 'kept' -and [IO.File]::ReadAllText($so) -ceq $oldOurs -and (Get-TelimaticSshConfigUser $sc) -ceq 'jsmith') "so do the lines of 2026-12-21 ($said)"
    [void](Install-TelimaticSshConfig $sc 'jsmith')
    Check ([IO.File]::ReadAllText($so) -ceq $withUser) "and today's after a sign-in"
    Uninstall-TelimaticSshConfig $sc
    Check ([IO.File]::ReadAllText($sc) -ceq "Host a`n    User al`n" -and -not (Test-Path -LiteralPath $so)) 'the uninstall takes the username out with our file'

    # --- the sign-in: a refusal names the username
    Check ((Get-TelimaticToldUser 'google signs only the one principal jsmith for this account (step ssh login --principal jsmith).') -ceq 'jsmith') 'the username is read from the refusal'
    Check ((Get-TelimaticToldUser 'this Google account is not on the people list (inventory users).') -ceq '') 'another refusal names no username'
    $cmdText = Get-TelimaticLoginCmdText 'C:\Users\a b\step.exe' 'jsmith'
    Check ($cmdText -cmatch '\r\ncall "C:\\Users\\a b\\step\.exe" ssh login --provisioner google --comment telimatic-ssh --principal jsmith %\*\r\nif errorlevel 1 exit /b 1\r\n' -and $cmdText.StartsWith("@echo off`r`n")) "telimatic-login.cmd runs the same sign-in`n$cmdText"
    foreach ($p in 'C:\Users\a b\step.exe', "C:\Users\o'neil\step.exe") {
        $autoErrs = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput((Get-TelimaticLoginAutoText $p 'jsmith'), [ref]$null, [ref]$autoErrs)
        Check (@($autoErrs).Count -eq 0) "telimatic-login-auto.ps1 parses, for $p ($(@($autoErrs).Count) errors)`n$($autoErrs -join "`n")"
    }
    # The options of an ssh command line, as the .ps1 reads them: not the command for the server.
    $optionsText = [regex]::Match($TelimaticLoginAuto, '(?s)function Get-SshOptions.*?\n\}\r?\n').Value
    . ([scriptblock]::Create($optionsText))
    foreach ($c in @('ssh web1 ls -G -o BatchMode=yes', ''), @('ssh -G web1', '-G'), @('"C:\a b\ssh.exe" -vG -l al web1 -4 ls -O x', '-vG -l al -4'),
                   @('ssh -o "BatchMode yes" -F "C:\a b\c" web1 id', '-o "BatchMode yes" -F "C:\a b\c"'), @('ssh -oBatchMode=yes -p22 al@web1', '-oBatchMode=yes -p22'), @('ssh web1 -O check', '-O check'),
                   @('ssh -o "ProxyCommand=a b" -o BatchMode=yes web1 x', '-o "ProxyCommand=a b" -o BatchMode=yes')) {
        $got = Get-SshOptions $c[0]
        Check ($got -ceq $c[1]) "the options of <$($c[0])>: <$got>"
    }
    # The sign-in with a fake step that answers as the CA's template does, and the REAL ssh, ssh-keygen,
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
if ($args[0] -eq 'path') { Join-Path $env:FAKE_LOG_DIR 'step-home'; exit 0 }
if ($args[0] -eq 'version') { 'Smallstep CLI/0.31.0 (fake/rig)'; exit 0 }
if ($all -match '--help') { '--comment=value'; exit 0 }
[IO.File]::WriteAllText((Join-Path $env:FAKE_LOG_DIR 'step-pid'), "$PID")     # before the line that the rig waits for
[IO.File]::AppendAllText((Join-Path $env:FAKE_LOG_DIR 'logins'), "$all`n")
# As the real step: a check mark in green (UTF-8), and an empty line.
$mark = [Text.Encoding]::UTF8.GetBytes("$([char]27)[32m$([char]0x2714)$([char]27)[0m Provisioner: google (OIDC)`n")
$err = [Console]::OpenStandardError(); $err.Write($mark, 0, $mark.Length); $err.Flush()
# The browser: the address first, then step waits for the person (the rig sets the event of this name).
[Console]::Error.WriteLine('Your default web browser has been opened to visit: https://google.example/auth'); [Console]::Error.WriteLine('')
if ($env:FAKE_BROWSER_WAITS) { [void](New-Object Threading.EventWaitHandle($false, 'ManualReset', $env:FAKE_BROWSER_WAITS)).WaitOne(120000) }
if ($env:FAKE_LOGIN_SAYS) { [Console]::Error.WriteLine($env:FAKE_LOGIN_SAYS); exit 1 }
$want = ''; if ($all -match '--principal (\S+)') { $want = $Matches[1] }
if ($want -cne 'jsmith' -and ($want -or $env:FAKE_CA_OLD)) {
    [Console]::Error.WriteLine('The request could not be completed: google signs only the one principal jsmith for this account (step ssh login --principal jsmith).'); exit 1
}
if ($env:FAKE_AGENT_REFUSES) { [Console]::Error.WriteLine('x SSH Agent: agent refused operation'); exit 0 }
$name = 'jsmith'; if ($env:FAKE_CERT_NAME) { $name = $env:FAKE_CERT_NAME }
$time = '20200101080000:20300102000000'; if ($env:FAKE_CERT_TIME) { $time = $env:FAKE_CERT_TIME }
$k = Join-Path $env:FAKE_LOG_DIR 'key'
# As the real step does at a sign-in: the certificate of before leaves the agent (Windows' agent keeps an ended one).
if (Test-Path -LiteralPath $k) { & ssh-add -q -d $k *> $null; Remove-Item "$k*" -Force }
$empty = '""'; if ($PSVersionTable.PSVersion.Major -ge 7) { $empty = '' }
& ssh-keygen -q -t ecdsa -N $empty -C telimatic-ssh -f $k; if ($LASTEXITCODE) { exit 98 }
$ca = $k; if ($env:FAKE_CA_KEY) { $ca = $env:FAKE_CA_KEY }
& ssh-keygen -q -s $ca -I jsmith@example.org -n $name -V $time "$k.pub"; if ($LASTEXITCODE) { exit 98 }
& ssh-add -q $k; exit $LASTEXITCODE
'@)
        if (Test-TelimaticOnWindows) {
            $exe = Join-Path $fb 'step.cmd'
            # The end time of a certificate is the real step's answer (CI installs it first: RIG_REAL_STEP).
            [IO.File]::WriteAllText($exe, "@if `"%~2`"==`"needs-renewal`" goto real`r`n@powershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0fake-step.ps1`" %*`r`n@exit /b %ERRORLEVEL%`r`n:real`r`n@`"%RIG_REAL_STEP%`" %*`r`n")
        } else {
            $exe = Join-Path $fb 'step'
            [IO.File]::WriteAllText($exe, "#!/bin/sh`nexec pwsh -NoProfile -File '$fb/fake-step.ps1' `"`$@`"`n")
            & chmod 755 $exe
        }
        $keep = @{}
        foreach ($n in 'HOME', 'SSH_AUTH_SOCK', 'TZ', 'LOCALAPPDATA', 'FAKE_LOG_DIR', 'FAKE_LOGIN_SAYS', 'FAKE_CA_HEALTH_RC', 'FAKE_AGENT_REFUSES', 'FAKE_CERT_NAME', 'FAKE_CERT_TIME', 'FAKE_CA_OLD', 'FAKE_CA_KEY', 'FAKE_BROWSER_WAITS') { $keep[$n] = [Environment]::GetEnvironmentVariable($n) }
        function Start-LoginCase([string]$Name) {
            $d = Join-Path $tmp $Name
            New-Item -ItemType Directory -Force -Path (Join-Path $d '.ssh') | Out-Null
            $env:FAKE_LOG_DIR = $d; $env:FAKE_LOGIN_SAYS = ''; $env:FAKE_CA_HEALTH_RC = '0'; $env:FAKE_AGENT_REFUSES = ''; $env:FAKE_CERT_NAME = ''; $env:FAKE_CERT_TIME = ''; $env:FAKE_CA_OLD = ''; $env:FAKE_CA_KEY = ''; $env:FAKE_BROWSER_WAITS = ''
            # The functions ask these two for their paths; here they answer inside the case's folder. The
            # exec line of the ssh config finds telimatic-login.cmd under LOCALAPPDATA.
            $script:caseDir = $d
            $env:LOCALAPPDATA = $d
            Clear-RigAgent
        }
        function Clear-RigAgent { $ErrorActionPreference = 'Continue'; & ssh-add -D *> $null }
        function Get-TelimaticKnownHostsPath { return (Join-Path $script:caseDir '.ssh/known_hosts') }
        function Get-TelimaticStepHome { return (Join-Path $script:caseDir 'Programs\step') }
        # The sharing mode: a fake step can add its line at this moment, and neither may refuse the other.
        function Get-RigLogins {
            $f = Join-Path $script:caseDir 'logins'
            if (-not (Test-Path $f)) { return @() }
            $s = New-Object IO.StreamReader([IO.File]::Open($f, 'Open', 'Read', 'ReadWrite'))
            try { return @($s.ReadToEnd() -split "`n" | Where-Object { $_ }) } finally { $s.Dispose() }
        }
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
            Check ($r.Ok -eq $true -and $logins.Count -eq 1 -and $logins[0] -ceq $first -and $r.Text -match '(?m)^Provisioner: google' -and $r.Text -notmatch 'ONE more time|RemoteException') "with no username: one sign-in, with no name in it: $($logins -join ' | ')`n$($r.Text)"
            Check ($r.Text -match "Your username on our servers is 'jsmith'" -and $r.Text -match 'Until       : 2030-01-02 00:00:00') "it says the username and the end time from the certificate`n$($r.Text)"
            $config = Get-TelimaticSshConfigPath
            $cfgText = [IO.File]::ReadAllText((Get-TelimaticSshOursPath $config))
            Check ((Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -ceq 'jsmith' -and (Test-TelimaticLoginCmdOurs (Get-TelimaticLoginCmdPath))) "ssh -G: the username for our servers; telimatic-login.cmd is there`n$cfgText"
            Check ((Get-TelimaticSshSetting $config 'web1.example.oci' 'hostname') -ceq 'web1.example.oci.telimatic.internal' -and (Get-TelimaticSshSetting $config 'web1.example.oci' 'stricthostkeychecking') -ceq 'true') 'ssh -G for a short name: the full name, strict host keys'
            Check (((& ssh-add -l 2>$null) -join ' ') -notmatch 'telimatic-setup-test') 'the throw-away key of the agent test is out again'
            if (Test-TelimaticOnWindows) {
                Check ((Get-TelimaticSshSetting $config 'web1.example.oci' 'user') -ceq 'jsmith') 'ssh -G for a short name: the username'
                Check ($cfgText.Contains($TelimaticSshHeld)) "Windows ssh runs the Match exec line, so our file has it`n$cfgText"
                # Windows ssh gives the `exec` command its own standard output, which is the data of scp, sftp,
                # git and rsync: so all that ssh prints must be the same as with lines that have no `exec`.
                $noExec = Join-Path $script:caseDir 'no-exec'
                [IO.File]::WriteAllLines($noExec, [string[]](Get-TelimaticSshLines 'jsmith' $true))
                $want = Get-RigSshOutput $noExec
                $got = Get-RigSshOutput $config
                Check ($want -match '(?m)^user jsmith$' -and $got -ceq $want) "with the certificate in the agent, the exec line writes nothing on ssh's standard output`n$(@($got -split "`n" | Where-Object { ($want -split "`n") -cnotcontains $_ }) -join "`n")"
                $o = Invoke-RigCmd (Get-TelimaticLoginCmdPath) @('--check')
                Check ($LASTEXITCODE -eq 0 -and $o -eq '') "telimatic-login.cmd --check: exit 0 and not a word with a valid certificate`n$o"
                Clear-RigAgent
                Check ((Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -cne 'jsmith') 'ssh -G with no certificate: the username is gone again'
                $strict = Join-Path $script:caseDir 'strict'
                [IO.File]::WriteAllLines($strict, [string[]](Get-TelimaticSshLines ''))
                Check ((Get-RigSshOutput $config) -ceq (Get-RigSshOutput $strict)) 'with no certificate, ssh prints what the strict lines alone give: nothing more on its standard output'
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
            Check (-not (Test-Path (Get-TelimaticLoginCmdPath)) -and -not (Test-Path (Get-TelimaticLoginAutoPath))) 'the uninstall removes telimatic-login.cmd and its .ps1'

            Start-LoginCase 'login-auto-not-ours'
            New-Item -ItemType Directory -Force -Path (Get-TelimaticStepHome) | Out-Null
            [IO.File]::WriteAllText((Get-TelimaticLoginAutoPath), 'Write-Host mine')
            $r = Invoke-RigLogin
            Check ($r.Ok -eq $true -and $r.Text -match 'telimatic-login-auto\.ps1 exists and is not ours' -and [IO.File]::ReadAllText((Get-TelimaticLoginAutoPath)) -ceq 'Write-Host mine' -and -not (Test-Path (Get-TelimaticLoginCmdPath)) -and $r.Text -match 'ssh jsmith@') "a telimatic-login-auto.ps1 of somebody else stays, and the username goes before the @`n$($r.Text)"

            Start-LoginCase 'login-server-of-before'
            $env:FAKE_CA_OLD = '1'
            $r = Invoke-RigLogin
            $logins = @(Get-RigLogins)
            Check ($r.Ok -eq $true -and $logins.Count -eq 2 -and $logins[0] -ceq $first -and $logins[1] -ceq "$first --principal jsmith" -and $r.Text -notmatch 'could not be completed') "a login server that refuses a request with no name: one more sign-in, with the name it told, and no error shown: $($logins -join ' | ')`n$($r.Text)"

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
                $before = [IO.File]::ReadAllText((Get-TelimaticSshConfigPath)) + [IO.File]::ReadAllText((Get-TelimaticSshOursPath (Get-TelimaticSshConfigPath)))
                $env:FAKE_LOGIN_SAYS = $c.Says; $env:FAKE_AGENT_REFUSES = $c.Refuses
                $r = Invoke-RigLogin
                Check ($r.Ok -eq $false -and $r.Text -match $c.Want -and ([IO.File]::ReadAllText((Get-TelimaticSshConfigPath)) + [IO.File]::ReadAllText((Get-TelimaticSshOursPath (Get-TelimaticSshConfigPath)))) -ceq $before -and -not (Test-Path (Get-TelimaticLoginCmdPath))) "a sign-in that fails says '$($c.Want)', and the ssh config stays as it was`n$($r.Text)"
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

            if (Test-TelimaticOnWindows) { . (Join-Path $PSScriptRoot 'windows-auto.ps1') }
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
    Check ($out -match '\| Host \*\.telimatic\.internal' -and $out -match '\|     StrictHostKeyChecking yes' -and $out -match '\| Include ".*/\.ssh/telimatic_config"' -and $out -notmatch '\| Host \*\s') "-Show prints our file and the ssh config block it would write`n$out"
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
