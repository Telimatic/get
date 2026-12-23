# The part of pwsh-rig.ps1 that needs Windows (its CI runs it): ssh in a terminal opens the browser by itself.
# pwsh-rig.ps1 reads this file inside its sign-in part and gives it Check, Start-LoginCase, the fake step's log
# and the paths of a case. Real here: Windows ssh, its agent service, Windows PowerShell, the console of a
# terminal (terminal.cs), the Task Scheduler, and Windows' own sshd, which takes only a certificate of the
# rig's CA. Fake: step, and the browser that it opens (an event that the rig sets).
Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'terminal.cs')))

# A step.exe: as with the real one, no cmd stands between it and a Ctrl-C.
$exe = Join-Path $fb 'step.exe'
Add-Type -OutputType ConsoleApplication -OutputAssembly $exe -TypeDefinition (@'
using System; using System.Diagnostics; using System.IO;
class Step { static int Main(string[] a) {
  string all = string.Join(" ", a);
  bool real = a.Length > 1 && a[1] == "needs-renewal";
  ProcessStartInfo i = new ProcessStartInfo(real ? Environment.GetEnvironmentVariable("RIG_REAL_STEP") : "powershell",
    real ? all : "-NoProfile -ExecutionPolicy Bypass -File \"@SCRIPT@\" " + all);
  i.UseShellExecute = false;
  if (a.Length > 1 && a[1] == "login") File.WriteAllText(Path.Combine(Environment.GetEnvironmentVariable("FAKE_LOG_DIR"), "step-pid"), Process.GetCurrentProcess().Id.ToString());
  using (Process p = Process.Start(i)) { p.WaitForExit(); return p.ExitCode; }
} }
'@.Replace('@SCRIPT@', (Join-Path $fb 'fake-step.ps1').Replace('\', '\\')))

# Waits until the condition holds. The limit is a hang, not a measure.
function Wait-Rig([scriptblock]$Until, [int]$Most = 120) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $Until)) {
        if ($clock.Elapsed.TotalSeconds -gt $Most) { return $false }
        [Threading.Thread]::Sleep(50)
    }
    return $true
}

# What a terminal shows, without the codes for colour and position.
function Get-RigText($Terminal) { return ($Terminal.Text -replace '\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07', '') }

# Runs a command in a terminal of its own, to its end. The rig's "ssh ... whoami" has -n: on a loaded PC Windows' ssh
# hangs at times after a remote command when its input is a console, also with none of our lines (measured
# 2026-12-23: 18 of 24 without -n, 0 of 24 with it; Enter ends it). The case "typed" is the one with a console as input.
# $Meanwhile gets the terminal while the command runs.
function Invoke-RigTerminal([string]$Command, [scriptblock]$Meanwhile = $null, [switch]$NobodyThere) {
    if (-not $NobodyThere) { [RigInput]::Key() }
    $t = New-Object RigTerminal($Command, $script:caseDir)
    try {
        if ($Meanwhile) { . $Meanwhile $t }
        $r = @{ Ended = $t.WaitExit(120000); Exit = $t.ExitCode }
    } finally { $t.Dispose() }
    $r.Text = Get-RigText $t
    return $r
}

# A case after a sign-in: our lines for jsmith, telimatic-login.cmd and its .ps1, and no certificate.
function Start-AutoCase([string]$Name) {
    Start-LoginCase $Name
    $script:config = Get-TelimaticSshConfigPath
    [IO.File]::WriteAllText($script:config, "Host *.telimatic.internal`n    UserKnownHostsFile `"$($rigKnown.Replace('\', '/'))`"`n")
    [void](Install-TelimaticLoginCmd $exe 'jsmith')
    [void](Install-TelimaticSshConfig $script:config 'jsmith')
    $env:FAKE_CA_KEY = $rigCa
    $script:pause = Join-Path $script:caseDir 'telimatic-login\pause'
}

# Our server: a real sshd that knows the account jsmith and the rig's CA, and no key of anybody.
$rigCa = Join-Path $tmp 'rig-ca'
$rigKnown = Join-Path $tmp 'rig-known'
$sshData = Join-Path $env:ProgramData 'ssh'
# What the server said, for the message of a login that failed.
function Get-RigServerLog { return ((@(Get-Content -ErrorAction SilentlyContinue (Join-Path $sshData 'logs\sshd.log')) | Select-Object -Last 12) -join "`n") }
function Start-RigServer {
    $ErrorActionPreference = 'Continue'
    & ssh-keygen -q -t ed25519 -N '""' -f $rigCa
    New-LocalUser -Name jsmith -Password (ConvertTo-SecureString "Rig-$([guid]::NewGuid())" -AsPlainText -Force) | Out-Null
    Add-LocalGroupMember -Group Users -Member jsmith
    New-Item -ItemType Directory -Force -Path (Join-Path $sshData 'rig_principals') | Out-Null
    Copy-Item "$rigCa.pub" (Join-Path $sshData 'rig_ca.pub')
    [IO.File]::WriteAllText((Join-Path $sshData 'rig_principals\jsmith'), "jsmith`n")
    [IO.File]::WriteAllText((Join-Path $sshData 'sshd_config'), "PasswordAuthentication no`nSyslogFacility LOCAL0`nLogLevel VERBOSE`nTrustedUserCAKeys __PROGRAMDATA__/ssh/rig_ca.pub`nAuthorizedPrincipalsFile __PROGRAMDATA__/ssh/rig_principals/%u`nSubsystem sftp sftp-server.exe`n")
    # sshd reads these files only when no other account can change them.
    foreach ($f in 'rig_ca.pub', 'rig_principals\jsmith', 'rig_principals', 'sshd_config') {
        & icacls (Join-Path $sshData $f) /setowner '*S-1-5-32-544' /q | Out-Null
        & icacls (Join-Path $sshData $f) /inheritance:r /grant '*S-1-5-18:F' '*S-1-5-32-544:F' /q | Out-Null
    }
    Restart-Service sshd
    [IO.File]::AppendAllText("$env:windir\System32\drivers\etc\hosts", "`r`n127.0.0.1 web1.rig.oci.telimatic.internal`r`n")
    [IO.File]::WriteAllText($rigKnown, 'web1.rig.oci.telimatic.internal ' + [IO.File]::ReadAllText((Join-Path $sshData 'ssh_host_ed25519_key.pub')))
}
Start-RigServer
$ended = '20200101080000:20200102000000'
$browser = "Local\rig-browser-$PID"
$answer = New-Object Threading.EventWaitHandle($false, 'ManualReset', $browser)

# --- nobody at the PC: no key and no mouse move for a minute. First, before the rig presses its key. An input from
# somewhere else on this machine starts that minute again, so the limit is ten of them.
Start-AutoCase 'auto-nobody'
$quiet = Wait-Rig { [RigInput]::SecondsSince() -gt 61 } 600
$r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci whoami" -NobodyThere
Check ($quiet -and $r.Exit -ne 0 -and @(Get-RigLogins).Count -eq 0 -and $r.Text -match 'nobody used this PC') "nobody at the PC for a minute: no browser, and ssh says so`n$($r.Text)"

# --- a person: ssh opens the browser, waits, and logs in. In PowerShell, in cmd, by itself, and with a shell.
foreach ($c in @{ Name = 'power shell'; Run = "powershell -NoProfile -Command ssh -n -F 'CONFIG' web1.rig.oci whoami" },
               @{ Name = 'cmd'; Run = 'cmd /c ssh -n -F "CONFIG" web1.rig.oci whoami' },
               @{ Name = 'ssh'; Run = 'ssh -n -F "CONFIG" web1.rig.oci.telimatic.internal whoami' },
               @{ Name = 'typed'; Run = 'ssh -F "CONFIG" web1.rig.oci'; Type = "whoami`rexit`r" }) {
    Start-AutoCase "auto $($c.Name)"
    $env:FAKE_CERT_TIME = $ended
    [void](Invoke-RigCmd $exe @('ssh', 'login', '--principal', 'jsmith'))     # an ended certificate is in the agent
    $env:FAKE_CERT_TIME = ''; $env:FAKE_BROWSER_WAITS = $browser; [void]$answer.Reset()
    $r = Invoke-RigTerminal $c.Run.Replace('CONFIG', $config) {
        param($t)
        $script:opened = Wait-Rig { @(Get-RigLogins).Count -eq 2 -and (Get-RigText $t) -match 'google\.example/auth' }
        $script:waits = -not $t.WaitExit(0)
        [void]$answer.Set()
        if ($c.Type) { [void](Wait-Rig { (Get-RigText $t) -match 'jsmith>' }); $t.Type($c.Type) }
    }
    Check ($opened -and $waits -and $r.Ended -and $r.Exit -eq 0 -and $r.Text -match '\\jsmith' -and $r.Text -match 'Provisioner: google' -and $r.Text -notmatch 'RemoteException|32m' -and @(Get-RigLogins).Count -eq 2) "$($c.Name): ssh opens the browser once, waits for the person, and logs in as jsmith (opened $opened, waits $waits, exit $($r.Exit), sign-ins $(@(Get-RigLogins).Count))`n$($r.Text)`nThe server: $(Get-RigServerLog)"
}
$env:FAKE_BROWSER_WAITS = ''
$n = @(Get-RigLogins).Count
$r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci whoami"
Check ($r.Exit -eq 0 -and @(Get-RigLogins).Count -eq $n -and $r.Text -notmatch 'telimatic-login:') "with a valid certificate: no browser and not a word`n$($r.Text)"

# --- -G and BatchMode in the command for the server are not options of ssh
Start-AutoCase 'auto-command'
$r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci echo ran -G -o BatchMode=yes"
Check ($r.Exit -eq 0 -and @(Get-RigLogins).Count -eq 1 -and $r.Text -match 'ran -G -o BatchMode=yes') "a command for the server that says -G: the browser opens, and the command runs`n$($r.Text)"

# --- scp: its data goes through the standard input and output of ssh, which the sign-in must not touch
Start-AutoCase 'auto-scp'
$file = Join-Path $script:caseDir 'data.bin'; $back = Join-Path $script:caseDir 'back.bin'
$data = New-Object byte[] 300000; (New-Object Random 169).NextBytes($data); [IO.File]::WriteAllBytes($file, $data)
$r = Invoke-RigTerminal "scp -F `"$config`" `"$file`" web1.rig.oci:data.bin"
Clear-RigAgent
$r2 = Invoke-RigTerminal "scp -F `"$config`" web1.rig.oci:data.bin `"$back`""
Check ($r.Exit -eq 0 -and $r2.Exit -eq 0 -and @(Get-RigLogins).Count -eq 2 -and (Test-Path $back) -and (Get-FileHash $back).Hash -eq (Get-FileHash $file).Hash) "scp there and back, each with a sign-in: the file is the same`n$($r.Text)`n$($r2.Text)"

# --- no person, or not our name: no browser. (The same command without the change opens it: the case above.)
foreach ($c in @{ Name = 'errors to a file'; Run = "cmd /c ssh -n -F `"CONFIG`" web1.rig.oci whoami 2> err.txt" },
               @{ Name = 'BatchMode'; Run = 'ssh -n -o BatchMode=yes -F "CONFIG" web1.rig.oci whoami' },
               @{ Name = 'ssh -G'; Run = 'ssh -G -F "CONFIG" web1.rig.oci' },
               @{ Name = 'another name'; Run = 'ssh -n -o BatchMode=no -F "CONFIG" ubuntu@web1.rig.oci whoami' },
               @{ Name = 'TELIMATIC_LOGIN_AUTO=no'; Run = 'ssh -n -F "CONFIG" web1.rig.oci whoami'; Env = 'TELIMATIC_LOGIN_AUTO'; Value = 'no' },
               @{ Name = 'GIT_TERMINAL_PROMPT=0'; Run = 'ssh -n -F "CONFIG" web1.rig.oci whoami'; Env = 'GIT_TERMINAL_PROMPT'; Value = '0' },
               @{ Name = 'a session on another computer'; Run = 'ssh -n -F "CONFIG" web1.rig.oci whoami'; Env = 'SSH_CONNECTION'; Value = '192.0.2.1 5 192.0.2.2 22' }) {
    Start-AutoCase "auto-no-person $($c.Name -replace '\W', '-')"
    if ($c.Env) { [Environment]::SetEnvironmentVariable($c.Env, $c.Value) }
    $r = Invoke-RigTerminal $c.Run.Replace('CONFIG', $config)
    if ($c.Env) { [Environment]::SetEnvironmentVariable($c.Env, $null) }
    Check ($r.Ended -and @(Get-RigLogins).Count -eq 0 -and $r.Text -notmatch 'telimatic-login:') "$($c.Name): no browser and not a word`n$($r.Text)"
}

# --- the Task Scheduler starts the terminal, while a person uses the PC. The control is the same file in a
# terminal of a person.
Start-AutoCase 'auto-task'
$task = Join-Path $script:caseDir 'task.cmd'
[IO.File]::WriteAllText($task, (@('@echo off') + @('LOCALAPPDATA', 'FAKE_LOG_DIR', 'FAKE_CA_KEY', 'FAKE_CA_HEALTH_RC', 'RIG_REAL_STEP' | ForEach-Object { "set $_=$([Environment]::GetEnvironmentVariable($_))" }) +
    "ssh -n -F `"$config`" web1.rig.oci whoami > `"$($script:caseDir)\task-out`"" + "echo x> `"$($script:caseDir)\task-done`"" -join "`r`n") + "`r`n")
$hidden = Join-Path $script:caseDir 'hidden.vbs'
[IO.File]::WriteAllText($hidden, "CreateObject(`"WScript.Shell`").Run `"cmd /c `"`"$task`"`"`", 0, True`r`n")
$r = Invoke-RigTerminal "cmd /c `"$task`""
Check (@(Get-RigLogins).Count -eq 1 -and [IO.File]::ReadAllText("$($script:caseDir)\task-out") -match '\\jsmith') "control: the task's file, started by a person, opens the browser`n$($r.Text)"
foreach ($c in @{ Name = 'a task'; Run = 'cmd.exe'; With = "/c `"$task`"" }, @{ Name = 'a task with a hidden window'; Run = 'wscript.exe'; With = "`"$hidden`"" }) {
    Clear-RigAgent
    Remove-Item "$($script:caseDir)\task-done"
    Register-ScheduledTask -TaskName telimatic-rig -Action (New-ScheduledTaskAction -Execute $c.Run -Argument $c.With) -Force | Out-Null
    [RigInput]::Key()
    Start-ScheduledTask -TaskName telimatic-rig
    $done = Wait-Rig { Test-Path "$($script:caseDir)\task-done" }
    Unregister-ScheduledTask -TaskName telimatic-rig -Confirm:$false
    Check ($done -and @(Get-RigLogins).Count -eq 1) "$($c.Name) opens no browser (done $done, sign-ins $(@(Get-RigLogins).Count))"
}

# --- a sign-in that does not work: ssh goes on, and asks again only after a minute
Start-AutoCase 'auto-refused'
$env:FAKE_LOGIN_SAYS = 'something else'
$run = "ssh -n -F `"$config`" web1.rig.oci whoami"
$r = Invoke-RigTerminal $run
$until = [long][IO.File]::ReadAllText($pause)
$r2 = Invoke-RigTerminal $run
$n = @(Get-RigLogins).Count
Check ($r.Text -match 'the sign-in did not work' -and $r.Text -match 'Permission denied' -and $n -eq 1 -and $r2.Text -match 'the last sign-in did not work') "a refused sign-in: ssh goes on, and the next ssh opens no browser`n$($r.Text)`n$($r2.Text)"
[IO.File]::WriteAllText($pause, "$($until - 3600)")
$r = Invoke-RigTerminal $run
Check (@(Get-RigLogins).Count -eq 2) "after the minute it asks again`n$($r.Text)"

# --- nobody answers the browser: none again, until a certificate is there
Start-AutoCase 'auto-no-answer'
$env:FAKE_LOGIN_SAYS = 'oauth command timed out, please try again'
$r = Invoke-RigTerminal $run.Replace('auto-refused', 'auto-no-answer')
$r2 = Invoke-RigTerminal $run.Replace('auto-refused', 'auto-no-answer')
$n = @(Get-RigLogins).Count
$env:FAKE_LOGIN_SAYS = ''
$o = Invoke-RigCmd (Get-TelimaticLoginCmdPath)
Check ($r.Text -match 'nobody answered' -and $n -eq 1 -and $r2.Text -match 'the last sign-in did not work' -and -not (Test-Path $pause)) "nobody answered: no browser again, until telimatic-login ran`n$($r.Text)`n$($r2.Text)`n$o"

# --- the login server does not answer (WARP is off), and the agent is off: words, no browser
Start-AutoCase 'auto-no-warp'
$env:FAKE_CA_HEALTH_RC = '1'
$r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci whoami"
Check ($r.Text -match 'is WARP on' -and @(Get-RigLogins).Count -eq 0) "WARP off: ssh says so and opens no browser`n$($r.Text)"
Start-AutoCase 'auto-no-agent'
Stop-Service ssh-agent
$r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci whoami"
Start-Service ssh-agent
Check ($r.Text -match 'ssh-agent of Windows is off' -and @(Get-RigLogins).Count -eq 0) "the agent is off: ssh says so and opens no browser`n$($r.Text)"

# --- two ssh at once: one browser, and both log in. Then the first terminal is closed at the browser: the
# second one takes over.
foreach ($closed in $false, $true) {
    Start-AutoCase "auto-two-$closed"
    $env:FAKE_BROWSER_WAITS = $browser; [void]$answer.Reset()
    [RigInput]::Key()
    $t1 = New-Object RigTerminal("ssh -n -F `"$config`" web1.rig.oci whoami", $script:caseDir)
    $one = Wait-Rig { @(Get-RigLogins).Count -eq 1 }
    $r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci whoami" {
        param($t)
        $script:waits = Wait-Rig { (Get-RigText $t) -match 'another ssh is signing in' }
        if ($closed) { $t1.Dispose(); [void](Wait-Rig { @(Get-RigLogins).Count -eq 2 }) }
        [void]$answer.Set()
    }
    if (-not $closed) { [void]$t1.WaitExit(120000); $t1.Dispose() }
    $n = @(Get-RigLogins).Count
    if ($closed) { Check ($one -and $waits -and $n -eq 2 -and $r.Text -match '\\jsmith') "the terminal with the browser is closed: the ssh that waits opens its own, and logs in (sign-ins $n)`n$($r.Text)" }
    else { Check ($one -and $waits -and $n -eq 1 -and $r.Text -match '\\jsmith' -and (Get-RigText $t1) -match '\\jsmith') "two ssh at once: one browser, and both log in (sign-ins $n)`n$(Get-RigText $t1)`n$($r.Text)" }
}

# --- Ctrl-C while the browser is open: ssh and step end (before the terminal is closed, which would end step too)
Start-AutoCase 'auto-ctrl-c'
$env:FAKE_BROWSER_WAITS = $browser; [void]$answer.Reset()
$r = Invoke-RigTerminal "ssh -n -F `"$config`" web1.rig.oci whoami" {
    param($t)
    [void](Wait-Rig { @(Get-RigLogins).Count -eq 1 })
    $step = [int][IO.File]::ReadAllText("$($script:caseDir)\step-pid")
    $t.Type([string][char]3)
    $script:stepEnded = Wait-Rig { -not (Get-Process -Id $step -ErrorAction SilentlyContinue) }
}
Check ($r.Ended -and $stepEnded -and $r.Text -notmatch 'Terminate batch|Permission denied|did not work|\\jsmith') "Ctrl-C at the browser ends ssh and the sign-in: no question, and no login after it (exit $($r.Exit))`n$($r.Text)"

# --- a folder on another computer as the current one, and the ssh of Git (it runs the exec line in a Unix shell)
Start-AutoCase 'auto-folder'
[void](Invoke-RigCmd $exe @('ssh', 'login', '--principal', 'jsmith'))
$here = Get-RigSshOutput $config
Push-Location ('\\localhost\' + $script:caseDir.Replace(':', '$'))
$there = Get-RigSshOutput $config
Pop-Location
Check ($here -match '(?m)^user jsmith$' -and $there -ceq $here) "from a folder on another computer, ssh prints the same on its standard output`n$(($there -split "`n" | Select-Object -First 4) -join "`n")"
$gitSsh = Join-Path $env:ProgramFiles 'Git\usr\bin\ssh.exe'
$empty = Join-Path $script:caseDir 'empty'; New-Item -ItemType Directory -Path $empty | Out-Null
Push-Location $empty
$out = Invoke-RigCmd $gitSsh @('-G', '-F', $config, 'host1.telimatic.internal')
Pop-Location
Check ($out -match '(?m)^hostname host1' -and [IO.Directory]::GetFileSystemEntries($empty).Count -eq 0 -and @(Get-RigLogins).Count -eq 1) "the ssh of Git: no stray file, and no browser`n$(($out -split "`n" | Select-Object -First 6) -join "`n")"

# --- the whole script (without the CA part, which needs a click): a first set-up opens one browser, and a set-up
# that the script of 2026-12-21 made is repaired
function Find-TelimaticStep { return $exe }
Start-LoginCase 'setup-first'
$out = (Invoke-TelimaticSetup -Step -Yes 6>&1 | ForEach-Object { "$_" }) -join "`n"
Check (@(Get-RigLogins).Count -eq 1 -and @(Get-RigLogins)[0] -ceq $first -and $out -match 'opens the browser for the next certificate by itself') "a first set-up: one browser`n$out"
function Start-OldCase([string]$Name) {
    Start-LoginCase $Name
    $script:config = Get-TelimaticSshConfigPath
    [IO.File]::WriteAllText($script:config, (Get-RigBlock $script:config) + "Host a`n    User al`n")
    [IO.File]::WriteAllText((Get-TelimaticSshOursPath $script:config), $oldOurs)
    New-Item -ItemType Directory -Force -Path (Get-TelimaticStepHome) | Out-Null
    # (That one had no line for the file "pause"; the rest is the same.)
    [IO.File]::WriteAllText((Get-TelimaticLoginCmdPath), (Get-TelimaticLoginCmdText $exe 'jsmith'))
}
# What an old set-up is: its files, and what ssh does with them for a full name and a short one.
function Get-OldState {
    return ((@($config, (Get-TelimaticSshOursPath $config), (Get-TelimaticLoginCmdPath)) | ForEach-Object { (Get-FileHash -LiteralPath $_).Hash }) -join ' ') + "`n" +
        (('host1.telimatic.internal', 'web1.rig.oci' | ForEach-Object { "$(Get-TelimaticSshSetting $config $_ 'user') $(Get-TelimaticSshSetting $config $_ 'hostname')" }) -join "`n")
}
foreach ($c in @{ Name = 'a refused sign-in'; Env = 'FAKE_LOGIN_SAYS'; Value = 'something else' }, @{ Name = 'WARP off'; Env = 'FAKE_CA_HEALTH_RC'; Value = '1' }, @{ Name = '-NoLogin' }) {
    Start-OldCase "setup-old $($c.Name -replace '\W', '-')"
    [void](Invoke-RigCmd $exe @('ssh', 'login', '--principal', 'jsmith'))     # its certificate still holds
    $before = Get-OldState
    if ($c.Env) { [Environment]::SetEnvironmentVariable($c.Env, $c.Value) }
    $said = New-Object Collections.Generic.List[string]
    try { Invoke-TelimaticSetup -Step -Yes -NoLogin:(-not $c.Env) 6>&1 | ForEach-Object { $said.Add("$_") } } catch { $said.Add($_.Exception.Message) }
    $after = Get-OldState
    $env:FAKE_LOGIN_SAYS = ''; $env:FAKE_CA_HEALTH_RC = '0'
    $n = @(Get-RigLogins).Count
    $out = (Invoke-TelimaticSetup -Step -Yes 6>&1 | ForEach-Object { "$_" }) -join "`n"
    Check ($before -match '(?m)^jsmith host1' -and $before -match '(?m)^jsmith web1\.rig\.oci\.telimatic' -and $after -ceq $before) "an old set-up, $($c.Name): the username, the short names and the files are as they were`n$before`n$after`n$($said -join "`n")"
    Check (@(Get-RigLogins).Count -eq $n + 1 -and [IO.File]::ReadAllText((Get-TelimaticSshOursPath $config)) -ceq $withUser) "then the same run again works, and writes today's lines`n$out"
}
Start-OldCase 'setup-old'
$out = (Invoke-TelimaticSetup -Step -Yes 6>&1 | ForEach-Object { "$_" }) -join "`n"
Check (@(Get-RigLogins).Count -eq 1 -and @(Get-RigLogins)[0] -ceq "$first --principal jsmith" -and [IO.File]::ReadAllText((Get-TelimaticSshOursPath $config)) -ceq $withUser -and (Get-TelimaticSshSetting $config 'host1.telimatic.internal' 'user') -ceq 'jsmith') "an old set-up: one browser, with the name it had, and today's lines`n$out"
Clear-RigAgent
$r = Invoke-RigTerminal "ssh -F `"$config`" host1.telimatic.internal"
Check (@(Get-RigLogins).Count -eq 2) "then ssh opens the browser by itself`n$($r.Text)"
