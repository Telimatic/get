<#
.SYNOPSIS
    Set up a teammate's Windows machine for Telimatic in one command: trust the Telimatic
    internal root CA, install and set up the step CLI, trust our SSH host CA, and sign in for an
    SSH certificate.

.DESCRIPTION
    Everything:   irm https://get.telimatic.com/setup/telimatic-setup.ps1 | iex
    Just look:    & ([scriptblock]::Create((irm https://get.telimatic.com/setup/telimatic-setup.ps1))) -Show
    Remove:       & ([scriptblock]::Create((irm https://get.telimatic.com/setup/telimatic-setup.ps1))) -Uninstall

    (`irm ... | iex` cannot pass arguments. The scriptblock form is how you give it a switch
    without saving the file first. If you have saved it:
    `powershell -ExecutionPolicy Bypass -File .\telimatic-setup.ps1 -Show`.)

    It does five things, in this order, and prints them all before it changes anything:
      1. CA TRUST. The Telimatic internal root CA goes into CurrentUser\Root (LocalMachine\Root
         when run as Administrator), so *.telimatic.internal sites open in Chrome and Edge.
      2. STEP. The smallstep CLI. A `step` already on PATH (winget, scoop) is used as it is.
         Otherwise ONE pinned release is downloaded from github.com/smallstep/cli, checked
         against the SHA-256 written below, and installed to
         %LOCALAPPDATA%\Programs\step\step.exe, which goes on your user PATH.
      3. STEP SETTINGS. step's defaults ($(step path)\config\defaults.json): the CA URL
         https://ssh-ca.telimatic.internal and this certificate as its root.
      4. SSH HOST TRUST. One `@cert-authority` line in %USERPROFILE%\.ssh\known_hosts: ssh then
         checks every *.telimatic.internal host by its host certificate, so a first login to a
         host our CA signed asks no "authenticity of host" question. And a file of our own,
         %USERPROFILE%\.ssh\telimatic_config, sets StrictHostKeyChecking yes for
         *.telimatic.internal, so ssh REFUSES a host whose key our CA did not sign ("Host key
         verification failed") instead of asking. One Include line at the top of
         %USERPROFILE%\.ssh\config reads it; your settings for other hosts do not change. ssh
         matches it against the name you TYPE: an alias of your own (Host b1 / HostName b1.<...>.telimatic.internal) is not
         covered. If ssh still asks the "authenticity of host" question for one of our hosts,
         answer no and report it, and put StrictHostKeyChecking yes in your alias block.
      5. SIGN-IN. It runs `step ssh login`. A browser opens: you choose your telimatic.com Google
         account. It asks you NOTHING else: the login server puts your username on our servers into
         the certificate, and the script reads it there. The name goes into the file of part 4, in
         lines that hold only while the certificate is valid. One lasts 16 hours. After that, ssh in a
         terminal opens the browser for the next one by itself, and then logs in: telimatic-login.cmd
         and telimatic-login-auto.ps1 go beside step.exe for that. With -Server <name> the
         run ends with one real login to that server. An outside person (a username that starts with
         `ext-`) gives -User, and signs in through `google-outside`.
         step puts the certificate into the Windows OpenSSH agent (the `ssh-agent` service).
         Windows ships that service DISABLED and only an Administrator can turn it on: the
         script prints the one command for that. Run the script itself WITHOUT elevation (an
         elevated window may run as another account, and then step, its settings and the
         certificate would go to that account); run only the printed command as Administrator.

    Options: -Show (print the plan, change nothing), -CaOnly (part 1 only), -Step (parts 2-5),
    -Uninstall, -NoLogin, -User <username>, -Server <name>, -Yes (no pause). -Email is still accepted and not needed.
    Run it again at any time: a part that is already done says so and changes nothing.

    WHAT YOU ARE TRUSTING. This is a PUBLIC certificate, the CA's public half. The private key
    that signs with it lives only in Oracle Cloud vaults and is not in this script, not in any
    repository, and not on any server. The certificate carries a CRITICAL X.509 name
    constraint permitting DNS:telimatic.internal and nothing else, which means a correct TLS
    client REJECTS anything this CA signs for any other name: it cannot vouch for google.com,
    your bank, or your employer's real domain.

    FIREFOX IS NOT COVERED. Set security.enterprise_roots.enabled to true in about:config so
    it reads the Windows store, or import the certificate by hand.

    THIS FILE IS ASCII ONLY, AND NEVER CALLS `exit`. Windows PowerShell 5.1 reads a saved .ps1
    with no byte-order mark as ANSI, where the UTF-8 bytes of a dash include a byte it reads as
    a closing double quote, which breaks the string around it. And `exit` inside
    `irm | iex` or a scriptblock closes the person's whole PowerShell window (measured in
    pwsh 7.4); every stop here is a `return` or a `throw`.

    THE WHOLE SCRIPT IS ONE SCRIPTBLOCK, `& { ... } @args`. Its functions and variables stay in
    the block's own scope, so `irm | iex` leaves nothing behind in the person's session, and a
    download cut short is a parse error (an unclosed brace), so it runs nothing.
#>

& {
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$Show,
    [switch]$CaOnly,
    [switch]$Step,
    [switch]$NoLogin,
    [string]$Email = '',
    [string]$User = '',
    [string]$Server = '',
    [switch]$Yes
)

# ---------------------------------------------------------------------------
# THE PIN: the SHA-256 fingerprint of the certificate embedded below, written
# out separately so that the two disagreeing stops the script.
#
# BE HONEST ABOUT WHAT THAT BUYS. Anyone who could swap the certificate below
# could swap this line too, so the pin is NOT protection against a hostile copy
# of this script: the HTTPS origin you fetched it from is what protects you
# there. What it catches is a truncated download, a mangled paste, and a
# certificate quietly replaced in a diff nobody read. It also gives you a value
# to compare out of band, against the copy in the Telimatic ansible repository
# at roles/internal-ca-trust/files/telimatic-internal-root-ca.crt.
# ---------------------------------------------------------------------------
$TelimaticExpectedFingerprint = '4A107FF153744DA64C70DD19F51EE9F6221906986FE3FBD113AE180195C26C79'

# The base64 body of the PEM IS the certificate's DER encoding.
$TelimaticCertBase64 = @'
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
'@

# ---------------------------------------------------------------------------
# THE STEP RELEASE. One version, and the SHA-256 of each Windows archive this
# script may install, copied from that release's checksums.txt
# (https://github.com/smallstep/cli/releases/download/v0.31.0/checksums.txt).
# How those values were checked, and how to move to a new version: the same
# block in telimatic-setup.sh. A download whose SHA-256 differs is refused.
# ---------------------------------------------------------------------------
$TelimaticStepVersion = '0.31.0'
$TelimaticStepSha256 = @{
    'amd64' = '3b8dc1245fb1dffe3b57bf10cac9b3da9808ed42f7274f869085e1086214d0f4'
    'arm64' = 'f5be7139b78db9d051274c029cc3aefa7d87c16d4867a430eddfebdc8689d922'
}
$TelimaticStepCaUrl = 'https://ssh-ca.telimatic.internal'

# ---------------------------------------------------------------------------
# THE SSH HOST CA: step-ca's host CA, which signs every Telimatic host's SSH host
# certificate. Its PUBLIC key: it can check a host certificate, it cannot sign
# anything and gives no access to any host. Why, and where it comes from: the
# same block in telimatic-setup.sh. ssh/known_hosts in this repository holds the
# same line; tests/team-setup-rig checks both scripts against it.
# SHA-256 fingerprint: SHA256:Vg7bjM2AUVjUzv1JsCfBC3s+nGR3/ZF+o8BdBxaMoUQ
# ---------------------------------------------------------------------------
$TelimaticHostCaKey = 'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBF8JNgZmEjwbuJu/MdTGhrttdvBPYBrquN4NX2dQzn5gU/AR1L3GkuXe6UCehDQaX99a3yBU5Q9B+HSzEsngIlw='
$TelimaticHostCaLine = "@cert-authority *.telimatic.internal $TelimaticHostCaKey"
$TelimaticHostCaMark = '# added by telimatic-setup: the Telimatic SSH host CA (get.telimatic.com/setup)'
# Our ssh settings are in a file of our own, %USERPROFILE%\.ssh\telimatic_config, and these two lines with one
# Include line between them, at the top of %USERPROFILE%\.ssh\config, make ssh read it. Why a file: the
# comment in telimatic-setup.sh. The lines are the same as there.
$TelimaticSshConfigBegin = '# >>> telimatic-setup: refuse an unknown host key for *.telimatic.internal (get.telimatic.com/setup) >>>'
$TelimaticSshConfigEnd = '# <<< telimatic-setup <<<'
$TelimaticSshStrictLines = @(
    '# written by telimatic-setup (get.telimatic.com/setup): ssh settings for our servers only'
    'Host *.telimatic.internal'
    '    StrictHostKeyChecking yes'
)
# After a sign-in that worked, more lines follow in our file (Get-TelimaticSshLines). First the
# short names: `ssh web1.east.oci` for web1.east.oci.telimatic.internal (a name that your own config or
# known_hosts has already is left out, "!name"; the comment in telimatic-setup.sh says why, and what the
# two Canonicalize lines do). Then a "Match" part: your username, and IdentitiesOnly no, so that a config
# with "IdentitiesOnly yes" does not hide the certificate. ssh runs the `exec` command at each
# connection to one of our names, once ("!canonical": not again when it reads a short name's lines a second
# time), and not with another name before the @. telimatic-login.cmd --check says whether the agent holds
# a certificate that has not ended. When it says no, telimatic-login-auto.ps1 opens the browser, when a
# person waits at a terminal. Without a valid certificate your own settings hold.
# About the line itself: "%%" is a "%" for ssh, and `cd` takes a folder with spaces with no quotes,
# which this line cannot hold. ">nul" must stay: Windows ssh gives the command its own standard output, and
# a line there breaks scp, sftp, git and rsync. "<nul" too: the standard input is ssh's data. The errors of the
# .ps1 have no "2>nul": it looks there for the terminal. It is not inside the .cmd, because after Ctrl-C cmd
# asks "Terminate batch job (Y/N)?" and waits. `cd` has no "2>nul" because the ssh of Git for Windows
# runs this line with a Unix shell: that one stops at `cd`, but first it would make a file named "nul".
# One thing differs from telimatic-setup.sh. No IdentityAgent line: on Windows ssh finds the agent by its pipe.
$TelimaticSshShort = 'Host *.*.oci *.*.aws'
$TelimaticSshMatch = 'Match !canonical host *.telimatic.internal user'
$TelimaticSshHeld = 'exec "cd /d %%LOCALAPPDATA%%\Programs\step && (.\telimatic-login.cmd --check >nul 2>nul || powershell -NoProfile -ExecutionPolicy Bypass -File .\telimatic-login-auto.ps1 <nul >nul)"'
# The certificate's name in the key agent, and the mark in our two files beside step.exe.
$TelimaticCertComment = 'telimatic-ssh'
$TelimaticLoginAutoMark = '# written by telimatic-setup (get.telimatic.com/setup): ssh opens the browser for a new SSH certificate for our servers'
$TelimaticLoginCmdMark = 'rem written by telimatic-setup (get.telimatic.com/setup): a new SSH certificate for our servers'

function Stop-TelimaticSetup([string]$Message) {
    Write-Host "ERROR: $Message" -ForegroundColor Red
    throw "telimatic-setup stopped: $Message"
}

function Test-TelimaticOnWindows {
    if (Test-Path variable:IsWindows) { return [bool]$IsWindows }   # $IsWindows exists only on PS 6+
    return $true                                                     # Windows PowerShell 5.1
}

# ==========================================================================
# The certificate: decode it and CHECK IT BEFORE ANYTHING TRUSTS IT.
# ==========================================================================
function Get-TelimaticCert {
    try {
        $der  = [Convert]::FromBase64String(($TelimaticCertBase64 -replace '\s', ''))
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (,$der)
    } catch {
        Stop-TelimaticSetup "the certificate embedded in this script could not be decoded: your copy is damaged. Download it again. ($($_.Exception.Message))"
    }
    # Computed from the raw DER rather than read off a property: GetCertHashString()
    # with no argument is SHA-1 on every Windows PowerShell 5.1, and the SHA-256
    # overload exists only on newer runtimes. This works on both.
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $fp = ($sha256.ComputeHash($cert.RawData) | ForEach-Object { $_.ToString('X2') }) -join ''
    if ($fp -ne $TelimaticExpectedFingerprint) {
        Stop-TelimaticSetup @"
FINGERPRINT MISMATCH - refusing to trust anything.
  this script pins : $TelimaticExpectedFingerprint
  the certificate  : $fp
Your copy of this script has been altered or truncated. Do not run it. Fetch it again
from the original link, and if it still mismatches, tell whoever gave you the link.
"@
    }

    # The name constraint is the reason this is safe to install, so it is CHECKED
    # rather than assumed. .NET has no strongly typed NameConstraints class, so the
    # extension is located by OID (2.5.29.30), its critical flag is read, and the
    # permitted name is found in its raw bytes as ASCII, which is exactly how it is
    # encoded in an IA5String.
    $nc = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.30' }
    $constrained = $false
    $constraintText = 'NONE'
    if ($nc) {
        $raw = [System.Text.Encoding]::ASCII.GetString($nc.RawData)
        if ($raw -match 'telimatic\.internal') {
            $constrained = $true
            $constraintText = 'DNS:telimatic.internal' + $(if ($nc.Critical) { ' (critical)' } else { ' (NOT critical)' })
        } else {
            $constraintText = 'present, but does not permit telimatic.internal'
        }
    }

    Write-Host 'Telimatic internal root CA'
    Write-Host ("  subject      : " + $cert.Subject)
    Write-Host ("  expires      : " + $cert.NotAfter.ToString('yyyy-MM-dd'))
    Write-Host ("  SHA-256      : " + $fp)
    Write-Host ("  limited to   : " + $constraintText)
    Write-Host ''
    if (-not $constrained) {
        Write-Host '  WARNING: this certificate does not carry a name constraint permitting only' -ForegroundColor Yellow
        Write-Host '  telimatic.internal, which means trusting it would let it vouch for ANY' -ForegroundColor Yellow
        Write-Host '  website. That is not what this CA is supposed to be. Stop and ask.' -ForegroundColor Yellow
        Stop-TelimaticSetup 'the certificate has no name constraint.'
    }
    return $cert
}

function Get-TelimaticCertPem {
    $body = (($TelimaticCertBase64 -split '\s+') | Where-Object { $_ }) -join "`n"
    return "-----BEGIN CERTIFICATE-----`n$body`n-----END CERTIFICATE-----`n"
}

# ==========================================================================
# Part 1: CA trust. LocalMachine when elevated, CurrentUser when not. Writing
# to LocalMachine\Root without elevation throws an access-denied that reads
# like a bug; picking the store from the token the script runs under does not.
# ==========================================================================
function Test-TelimaticElevated {
    if (-not (Test-TelimaticOnWindows)) { return $false }
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Open-TelimaticRootStore([string]$Location, [string]$Mode) {
    $s = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', $Location)
    try { $s.Open($Mode) } catch {
        Stop-TelimaticSetup "could not open the $Location\Root certificate store for $Mode. $($_.Exception.Message)"
    }
    return $s
}

function Test-TelimaticCaPresent($Cert, [string]$Location) {
    $store = Open-TelimaticRootStore $Location 'ReadOnly'
    try {
        return [bool]($store.Certificates | Where-Object { $_.Thumbprint -eq $Cert.Thumbprint })
    } finally { $store.Close() }
}

function Install-TelimaticCa($Cert, [string]$Location) {
    if (Test-TelimaticCaPresent $Cert $Location) {
        Write-Host "CA trust: already in $Location\Root, nothing to do."
        return
    }
    if ($Location -eq 'CurrentUser') {
        Write-Host 'CA trust: installing for THIS USER only (CurrentUser\Root). Windows asks you to confirm.'
    }
    $store = Open-TelimaticRootStore $Location 'ReadWrite'
    try { $store.Add($Cert) } finally { $store.Close() }
    # Read the write back rather than trusting that Add() returning is the same as
    # the certificate being there.
    if (-not (Test-TelimaticCaPresent $Cert $Location)) {
        Stop-TelimaticSetup "the certificate does not appear in $Location\Root after adding it."
    }
    Write-Host "CA trust: installed into $Location\Root. Close and reopen Chrome or Edge."
}

function Uninstall-TelimaticCa($Cert, [string]$Location) {
    # An install from an elevated window went to LocalMachine\Root. Without elevation it cannot be
    # removed from there (reading it needs no elevation), so say so instead of failing on it.
    if ($Location -eq 'CurrentUser' -and (Test-TelimaticCaPresent $Cert 'LocalMachine')) {
        Stop-TelimaticSetup 'the certificate is installed for all users (LocalMachine\Root). Run -Uninstall from an Administrator PowerShell.'
    }
    if (-not (Test-TelimaticCaPresent $Cert $Location)) {
        Write-Host "CA trust: not in $Location\Root, nothing to remove."
        return
    }
    $store = Open-TelimaticRootStore $Location 'ReadWrite'
    try { $store.Remove($Cert) } finally { $store.Close() }
    # Read the write back: a removal can be undone by Group Policy, which pushes
    # certificates into this store and re-applies them.
    if (Test-TelimaticCaPresent $Cert $Location) {
        Stop-TelimaticSetup "the certificate is still in $Location\Root after removing it. If this machine is domain-joined, Group Policy may be pushing it: ask IT."
    }
    Write-Host "CA trust: removed from $Location\Root. Close and reopen Chrome or Edge."
}

# ==========================================================================
# Part 2: the step CLI.
# ==========================================================================
function Get-TelimaticStepHome {
    return (Join-Path $env:LOCALAPPDATA 'Programs\step')
}

function Get-TelimaticStepVersionLine([string]$Exe) {
    # 'Continue' in this function only: Windows PowerShell 5.1 turns a native command's stderr
    # into a terminating error under 'Stop' when stderr is redirected.
    $ErrorActionPreference = 'Continue'
    try { $out = & $Exe version 2>$null } catch { return '' }
    if ($null -eq $out) { return '' }
    return [string](@($out)[0])
}

function Test-TelimaticSmallstep([string]$Exe) {
    return (Get-TelimaticStepVersionLine $Exe).StartsWith('Smallstep CLI/')
}

function Test-TelimaticPinnedStep([string]$Exe) {
    return (Get-TelimaticStepVersionLine $Exe).StartsWith("Smallstep CLI/$TelimaticStepVersion ")
}

# The step to use, or '': a `step` on PATH that is not ours (winget, scoop: the person's, used as it
# is), else OUR copy, but only when it is the pinned version: when the pin moves (a security fix),
# the next run installs the new one.
function Test-TelimaticStepHasComment([string]$Exe) {
    $ErrorActionPreference = 'Continue'
    return (((& $Exe ssh login --help 2>$null) -join "`n") -match '--comment')
}

function Find-TelimaticStep {
    $ours = ''
    if (Test-TelimaticOnWindows) { $ours = Join-Path (Get-TelimaticStepHome) 'step.exe' }
    $onPath = Get-Command step -CommandType Application -ErrorAction SilentlyContinue |
        Where-Object { -not $ours -or $_.Source -ine $ours } | Select-Object -First 1
    if ($onPath) {
        if (-not (Test-TelimaticSmallstep $onPath.Source)) {
            Stop-TelimaticSetup "the program named step at $($onPath.Source) is not the smallstep CLI. Remove or rename it, then run this script again."
        }
        # `step ssh login --comment` came with step 0.26.2: an older one is left alone, and ours is used.
        if (Test-TelimaticStepHasComment $onPath.Source) { return $onPath.Source }
        Write-Host "step: $($onPath.Source) is too old for this script; it stays as it is, and the pinned one goes beside it."
    }
    if ($ours -and (Test-Path -LiteralPath $ours) -and (Test-TelimaticPinnedStep $ours)) { return $ours }
    return ''
}

# @{ Name = <archive>; Sha256 = <hex> } for a processor architecture, or $null.
function Get-TelimaticStepAsset([string]$Architecture) {
    switch ($Architecture) {
        'AMD64' { $a = 'amd64' }
        'ARM64' { $a = 'arm64' }
        default { return $null }
    }
    return @{ Name = "step_windows_$($TelimaticStepVersion)_$a.zip"; Sha256 = $TelimaticStepSha256[$a] }
}

function Get-TelimaticArchitecture {
    # A 32-bit PowerShell on 64-bit Windows says x86 here and names the real one in ...W6432.
    if ($env:PROCESSOR_ARCHITEW6432) { return $env:PROCESSOR_ARCHITEW6432 }
    return $env:PROCESSOR_ARCHITECTURE
}

# Checks the archive at $Archive against the pin and unpacks it under $WorkDir. Returns the
# unpacked step.exe; nothing is unpacked unless the SHA-256 matches.
function Expand-TelimaticStepArchive([string]$Archive, [string]$Sha256, [string]$WorkDir) {
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLowerInvariant()
    if ($got -ne $Sha256) {
        Stop-TelimaticSetup @"
SHA-256 MISMATCH for $(Split-Path -Leaf $Archive): refusing to install it.
  this script pins : $Sha256
  the download     : $got
Nothing was installed. Run the script again later; if it still mismatches, tell whoever gave you the link.
"@
    }
    Write-Host "step: SHA-256 matches the pin ($Sha256)."
    $unpack = Join-Path $WorkDir 'unpack'
    Expand-Archive -LiteralPath $Archive -DestinationPath $unpack -Force
    $exe = Join-Path (Join-Path (Join-Path $unpack "step_$TelimaticStepVersion") 'bin') 'step.exe'
    if (-not (Test-Path -LiteralPath $exe)) { Stop-TelimaticSetup "the archive holds no step_$TelimaticStepVersion\bin\step.exe. Nothing was installed." }
    return $exe
}

function Install-TelimaticStep {
    $asset = Get-TelimaticStepAsset (Get-TelimaticArchitecture)
    if (-not $asset) {
        Stop-TelimaticSetup "there is no pinned step build for this processor ($(Get-TelimaticArchitecture)). Install step yourself (https://smallstep.com/docs/step-cli/installation), then run this script again with -Step."
    }
    $url = "https://github.com/smallstep/cli/releases/download/v$TelimaticStepVersion/$($asset.Name)"
    $work = Join-Path ([IO.Path]::GetTempPath()) ('telimatic-setup-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        $archive = Join-Path $work $asset.Name
        Write-Host "step: downloading $url"
        # Windows PowerShell 5.1 may offer only TLS 1.0/1.1 by default; GitHub needs 1.2.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $archive
        } catch {
            Stop-TelimaticSetup "the download of $url failed. Nothing was installed. ($($_.Exception.Message))"
        }
        $unpacked = Expand-TelimaticStepArchive $archive $asset.Sha256 $work
        # The unpacked file must run, and be the pinned version, BEFORE it goes in place: a file
        # that does not run must not be left on PATH.
        $version = Get-TelimaticStepVersionLine $unpacked
        if (-not $version.StartsWith("Smallstep CLI/$TelimaticStepVersion ")) {
            Stop-TelimaticSetup "the unpacked step answered 'step version' with '$version', not Smallstep CLI/$TelimaticStepVersion. Nothing was installed."
        }
        New-Item -ItemType Directory -Force -Path (Get-TelimaticStepHome) | Out-Null
        $exe = Join-Path (Get-TelimaticStepHome) 'step.exe'
        Copy-Item -LiteralPath $unpacked -Destination $exe -Force
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    # Read it back: the installed file is the pinned version.
    if (-not (Test-TelimaticPinnedStep $exe)) { Stop-TelimaticSetup "$exe does not answer Smallstep CLI/$TelimaticStepVersion after the install." }
    Write-Host "step: installed $exe ($version)."
    return $exe
}

function Test-TelimaticPathHas([string]$PathValue, [string]$Dir) {
    $want = $Dir.TrimEnd('\')
    foreach ($p in ($PathValue -split ';')) {
        if ($p.TrimEnd('\') -ieq $want) { return $true }
    }
    return $false
}

# The user PATH lives in HKCU\Environment as REG_EXPAND_SZ. [Environment]::SetEnvironmentVariable
# would read it EXPANDED and write it back as REG_SZ, which breaks every %VAR% in it; so it is
# read raw and written back with its kind, then one dummy variable is set and cleared through
# .NET, which broadcasts the change so new terminals see it.
function Add-TelimaticUserPath([string]$Dir) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $raw = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if (Test-TelimaticPathHas $raw $Dir) { return $false }
        $new = if ($raw) { $raw.TrimEnd(';') + ';' + $Dir } else { $Dir }
        $key.SetValue('Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally { $key.Close() }
    [Environment]::SetEnvironmentVariable('TELIMATIC_SETUP_PATH_CHANGED', '1', 'User')
    [Environment]::SetEnvironmentVariable('TELIMATIC_SETUP_PATH_CHANGED', $null, 'User')
    return $true
}

function Get-TelimaticUserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $false)
    try { return [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $key.Close() }
}

function Set-TelimaticStepPath([string]$Dir) {
    if (Add-TelimaticUserPath $Dir) {
        if (-not (Test-TelimaticPathHas (Get-TelimaticUserPath) $Dir)) {
            Stop-TelimaticSetup "$Dir is not on your user PATH after adding it."
        }
        Write-Host "step: added $Dir to your user PATH (new terminals)."
    }
    # This PowerShell, too: with `irm | iex` the script runs in it.
    if (-not (Test-TelimaticPathHas $env:Path $Dir)) { $env:Path = $env:Path.TrimEnd(';') + ';' + $Dir }
}

# ==========================================================================
# Part 3: step's settings, in the person's own step directory (`step path`).
# step checks the CA's TLS against the ONE root file it is given, never the
# Windows store, so part 1 does not reach it.
# ==========================================================================
function Get-TelimaticStepFiles([string]$StepDir) {
    if (-not [IO.Path]::IsPathRooted($StepDir)) {
        Stop-TelimaticSetup "'step path' did not answer an absolute directory ('$StepDir'), so this step is not the smallstep CLI; nothing written for step."
    }
    return @{
        Dir      = $StepDir
        Root     = Join-Path (Join-Path $StepDir 'certs') 'telimatic-internal-root-ca.crt'
        Defaults = Join-Path (Join-Path $StepDir 'config') 'defaults.json'
    }
}

# 'ours', 'other' (a defaults.json for another CA, or one we cannot read), or 'none'.
function Get-TelimaticStepDefaultsState($Files) {
    if (-not (Test-Path -LiteralPath $Files.Defaults)) { return 'none' }
    try {
        $json = [IO.File]::ReadAllText($Files.Defaults) | ConvertFrom-Json
    } catch { return 'other' }
    if ($json.'ca-url' -eq $TelimaticStepCaUrl) { return 'ours' }
    return 'other'
}

function Test-TelimaticStepConfigDone($Files) {
    if ((Get-TelimaticStepDefaultsState $Files) -ne 'ours') { return $false }
    if (-not (Test-Path -LiteralPath $Files.Root)) { return $false }
    return ([IO.File]::ReadAllText($Files.Root) -ceq (Get-TelimaticCertPem))
}

# Returns 'done', 'written' or 'other'.
function Set-TelimaticStepConfig($Files) {
    if (Test-TelimaticStepConfigDone $Files) {
        Write-Host "step settings: already point at $TelimaticStepCaUrl, nothing to do."
        return 'done'
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Files.Root) | Out-Null
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Files.Defaults) | Out-Null
    # WriteAllText with no encoding writes UTF-8 with NO byte-order mark; step's JSON
    # reader (Go) refuses a file that starts with one, which Set-Content -Encoding UTF8 writes.
    [IO.File]::WriteAllText($Files.Root, (Get-TelimaticCertPem))
    $state = Get-TelimaticStepDefaultsState $Files
    if ($state -eq 'other') {
        Write-Host "NOTE: $($Files.Defaults) already points step at another CA; it is left as it is."
        Write-Host "      Use --ca-url $TelimaticStepCaUrl --root `"$($Files.Root)`" on each step command instead."
        return 'other'
    }
    if ($state -eq 'ours') {
        $keys = @(([IO.File]::ReadAllText($Files.Defaults) | ConvertFrom-Json).PSObject.Properties).Count
        if ($keys -gt 2) {
            Copy-Item -LiteralPath $Files.Defaults -Destination ($Files.Defaults + '.bak') -Force
            Write-Host "NOTE: $($Files.Defaults) had more settings than ours; the old file is kept as $($Files.Defaults).bak."
        }
    }
    $json = [ordered]@{ 'ca-url' = $TelimaticStepCaUrl; 'root' = $Files.Root } | ConvertTo-Json
    [IO.File]::WriteAllText($Files.Defaults, $json + "`n")
    Write-Host "step settings: written to $($Files.Defaults) (CA $TelimaticStepCaUrl)."
    return 'written'
}

function Remove-TelimaticStepConfig($Files) {
    if ((Get-TelimaticStepDefaultsState $Files) -eq 'ours') {
        Remove-Item -LiteralPath $Files.Defaults, $Files.Root -Force -ErrorAction SilentlyContinue
        Write-Host "step settings: removed ($TelimaticStepCaUrl)."
    } else {
        Write-Host 'step settings: not ours, nothing to remove.'
    }
}

# ==========================================================================
# Part 4: SSH host trust: one @cert-authority line in the person's own
# known_hosts (%USERPROFILE%\.ssh\known_hosts, which Windows OpenSSH reads), under
# a comment line that says where it came from. No Administrator. -Uninstall
# takes out exactly those two lines.
# ==========================================================================
function Get-TelimaticKnownHostsPath {
    $base = $env:USERPROFILE
    if (-not $base) { $base = $HOME }
    return (Join-Path (Join-Path $base '.ssh') 'known_hosts')
}

function Get-TelimaticKnownHostsLines([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    return @([IO.File]::ReadAllLines($Path))
}

function Test-TelimaticHostCaPresent([string]$Path) {
    return (@(Get-TelimaticKnownHostsLines $Path) -ccontains $TelimaticHostCaLine)
}

# Returns 'done' or 'written'.
function Install-TelimaticHostCa([string]$Path) {
    Assert-TelimaticNoStaleCopy $Path
    if (Test-TelimaticHostCaPresent $Path) {
        Write-Host "SSH host CA: already in $Path, nothing to do."
        return 'done'
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    # A last line with no newline would have our comment line joined onto it.
    $prefix = ''
    if ((Test-Path -LiteralPath $Path) -and (Get-Item -LiteralPath $Path).Length -gt 0) {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes[$bytes.Length - 1] -ne 10) { $prefix = "`n" }
    }
    # AppendAllText with no encoding writes UTF-8 with no byte-order mark; both lines are ASCII.
    [IO.File]::AppendAllText($Path, $prefix + $TelimaticHostCaMark + "`n" + $TelimaticHostCaLine + "`n")
    if (-not (Test-TelimaticHostCaPresent $Path)) {
        Stop-TelimaticSetup "the SSH host CA line is not in $Path after it was written."
    }
    Write-Host "SSH host CA: added to $Path (*.telimatic.internal)."
    return 'written'
}

# A copy left by an earlier run that was cut while it wrote $Path: stop, and name it. A new run
# must not copy over it (the copy is the person's file as it was).
function Assert-TelimaticNoStaleCopy([string]$Path) {
    if (Test-Path -LiteralPath ($Path + '.telimatic-setup.bak')) {
        Stop-TelimaticSetup "an earlier run was cut while it wrote $Path. Your file as it was is $Path.telimatic-setup.bak: compare the two, put back what you need, delete the .telimatic-setup.bak copy, then run this script again. Nothing was changed."
    }
}

# Writes $Text to the existing file $Path through a copy beside it: the copy stays until the
# write is done, so a cut write loses nothing (Assert-TelimaticNoStaleCopy finds it next time).
# A write that fails with the file unchanged removes the copy again.
function Write-TelimaticThroughCopy([string]$Path, [string]$Text) {
    $backup = $Path + '.telimatic-setup.bak'
    Copy-Item -LiteralPath $Path -Destination $backup -Force
    try {
        [IO.File]::WriteAllText($Path, $Text)
    } catch {
        $why = $_.Exception.Message
        $same = $false
        try { $same = ([Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) -ceq [Convert]::ToBase64String([IO.File]::ReadAllBytes($backup))) } catch { }
        if ($same) {
            Remove-Item -LiteralPath $backup -Force
            Stop-TelimaticSetup "could not write $Path; nothing was changed. ($why)"
        }
        Stop-TelimaticSetup "could not write $Path. Your file as it was is $($backup): put it back by hand. ($why)"
    }
    Remove-Item -LiteralPath $backup -Force
}

function Uninstall-TelimaticHostCa([string]$Path) {
    Assert-TelimaticNoStaleCopy $Path
    $lines = @(Get-TelimaticKnownHostsLines $Path)
    $kept = @($lines | Where-Object { $_ -cne $TelimaticHostCaMark -and $_ -cne $TelimaticHostCaLine })
    if ($kept.Count -eq $lines.Count) {
        Write-Host "SSH host CA: not in $Path, nothing to remove."
        return
    }
    $text = ''
    if ($kept.Count -gt 0) { $text = ($kept -join "`n") + "`n" }
    Write-TelimaticThroughCopy $Path $text
    if (Test-TelimaticHostCaPresent $Path) {
        Stop-TelimaticSetup "the SSH host CA line is still in $Path after it was removed."
    }
    Write-Host "SSH host CA: removed from $Path."
}

# ==========================================================================
# Part 4, second half: our file %USERPROFILE%\.ssh\telimatic_config, and the block in
# %USERPROFILE%\.ssh\config that reads it. ssh uses the FIRST value it reads for each option, so
# the block goes at the TOP of the file, where a "Host *" or a global "StrictHostKeyChecking no"
# further down cannot win over ours. The block has no "Host" line, so your other hosts do not
# change. Why the strict lines exist: the HOST CA block in telimatic-setup.sh. -Uninstall takes
# out exactly the block and our file.
# ==========================================================================
# The config's lines, read as strict UTF-8: a file in another encoding (an ANSI byte) would be
# written back with that byte replaced, so it stops the run with the file unchanged instead.
function Get-TelimaticSshConfigLines([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try {
        return @([IO.File]::ReadAllLines($Path, (New-Object Text.UTF8Encoding($false, $true))))
    } catch [Text.DecoderFallbackException] {
        Stop-TelimaticSetup "$Path is not UTF-8 text, so this script does not rewrite it. Nothing was changed. Save it as UTF-8, then run this script again."
    }
}

function Get-TelimaticSshConfigPath {
    return (Join-Path (Split-Path -Parent (Get-TelimaticKnownHostsPath)) 'config')
}

function Get-TelimaticSshOursPath([string]$Path) {
    return (Join-Path (Split-Path -Parent $Path) 'telimatic_config')
}

# The three lines at the top of the config $Path. ssh takes "/" in a path on Windows; "\" is an escape.
function Get-TelimaticSshConfigBlock([string]$Path) {
    return @($TelimaticSshConfigBegin, "Include `"$((Get-TelimaticSshOursPath $Path).Replace('\', '/'))`"", $TelimaticSshConfigEnd)
}

# The lines of the file beside the config $Path when this script wrote it, else none.
function Get-TelimaticSshOursLines([string]$Path) {
    $ours = Get-TelimaticSshOursPath $Path
    if (-not (Test-Path -LiteralPath $ours)) { return @() }
    $lines = @([IO.File]::ReadAllLines($ours))
    if ($lines.Count -gt 0 -and $lines[0] -ceq $TelimaticSshStrictLines[0]) { return $lines }
    return @()
}

# Our lines as they are now: in our file, or in the block itself when an older run wrote them there.
function Get-TelimaticSshHeldLines([string]$Path) {
    $in = $false
    $old = @(foreach ($l in @(Get-TelimaticSshConfigLines $Path)) {
        if ($l -ceq $TelimaticSshConfigBegin) { $in = $true } elseif ($l -ceq $TelimaticSshConfigEnd) { $in = $false }
        if ($in) { $l }
    })
    if ($old -ccontains $TelimaticSshStrictLines[1]) { return $old }
    return @(Get-TelimaticSshOursLines $Path)
}

# The username in our lines, or ''.
function Get-TelimaticSshConfigUser([string]$Path) {
    foreach ($l in @(Get-TelimaticSshHeldLines $Path)) {
        if ($l -cmatch '^    User ([a-z0-9_][a-z0-9_-]*)$') { return $Matches[1] }
    }
    return ''
}

# The names for "Match user": the name that ssh uses when none is typed, and yours on our servers. ssh itself
# says the first ("domain\user" on some PCs); any unusual letter becomes "?".
function Get-TelimaticSshMatchUsers([string]$Username) {
    $none = [IO.Path]::GetTempFileName()
    try { $me = Get-TelimaticSshSetting $none 'host.telimatic.internal' 'user' } finally { Remove-Item -LiteralPath $none -Force }
    $me = $me -replace '[^A-Za-z0-9._-]', '?'
    if (-not $me -or $me -ceq $Username) { return $Username }
    return "$me,$Username"
}

# The lines of our file for a username, or the strict ones only. $Plain: with no Match line, for an ssh
# that does not run `exec`; then the username holds with or without a certificate.
function Get-TelimaticSshLines([string]$Username, [bool]$Plain = $false, [string]$LeftOut = '') {
    if (-not $Username) { return $TelimaticSshStrictLines }
    $mine = @("    User $Username", '    IdentitiesOnly no')
    if (-not $Plain) { $mine = @("$TelimaticSshMatch $(Get-TelimaticSshMatchUsers $Username) $TelimaticSshHeld") + $mine }
    $short = @("$TelimaticSshShort$LeftOut", '    HostName %h.telimatic.internal', '    StrictHostKeyChecking yes',
               '    CanonicalizeHostname yes', '    CanonicalizeMaxDots 1')
    # The plain form's lines come first: they belong to "Host *.telimatic.internal".
    if ($Plain) { $mine = $mine + $short + $mine } else { $mine = $short + $mine }
    return @($TelimaticSshStrictLines) + $mine
}

# The short names left out in our lines (" !name !name"), or ''.
function Get-TelimaticSshConfigLeftOut([string]$Path) {
    foreach ($l in @(Get-TelimaticSshHeldLines $Path)) {
        if ($l.StartsWith($TelimaticSshShort)) { return $l.Substring($TelimaticSshShort.Length) }
    }
    return ''
}

function Test-TelimaticSshConfigOnTop([string]$Path) {
    return ((@(Get-TelimaticSshConfigLines $Path | Select-Object -First 3) -join "`n") -ceq ((Get-TelimaticSshConfigBlock $Path) -join "`n"))
}

# The lines that our file must have. With no $Username, lines of an earlier run that hold a username stay.
function Get-TelimaticSshWantedLines([string]$Path, [string]$Username, [bool]$Plain, [string]$LeftOut) {
    if ($Username) { return @(Get-TelimaticSshLines $Username $Plain $LeftOut) }
    if (Get-TelimaticSshConfigUser $Path) { return @(Get-TelimaticSshHeldLines $Path) }
    return $TelimaticSshStrictLines
}

# Lines of an older script that hold a username. A run leaves them as they are until its sign-in has worked
# (Install-TelimaticSignedInConfig then writes today's lines): a sign-in that fails takes nothing away.
function Test-TelimaticSshConfigOlder([string]$Path) {
    $name = Get-TelimaticSshConfigUser $Path
    if (-not $name) { return $false }
    $now = @(Get-TelimaticSshHeldLines $Path) -join "`n"
    foreach ($form in $false, $true) {
        if ($now -ceq ((Get-TelimaticSshLines $name $form (Get-TelimaticSshConfigLeftOut $Path)) -join "`n")) { return $false }
    }
    return $true
}

# "Done" means that our file has the lines and that the config STARTS with the block: further down it
# would lose.
function Test-TelimaticSshConfigDone([string]$Path, [string]$Username = '', [bool]$Plain = $false, [string]$LeftOut = '') {
    if (-not (Test-TelimaticSshConfigOnTop $Path)) { return $false }
    return ((@(Get-TelimaticSshOursLines $Path) -join "`n") -ceq (@(Get-TelimaticSshWantedLines $Path $Username $Plain $LeftOut) -join "`n"))
}

function Test-TelimaticSshConfigHasBlock([string]$Path) {
    $lines = @(Get-TelimaticSshConfigLines $Path)
    return (($lines -ccontains $TelimaticSshConfigBegin) -or ($lines -ccontains $TelimaticSshConfigEnd))
}

# The file's lines with our block taken out. Stops on a broken block (a start or end line
# alone, two of them, or the end before the start), so nothing of the person's is dropped.
function Get-TelimaticSshConfigOthers([string]$Path) {
    $lines = @(Get-TelimaticSshConfigLines $Path)
    $begin = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -ceq $TelimaticSshConfigBegin) { $i } })
    $end = @(for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -ceq $TelimaticSshConfigEnd) { $i } })
    if ($begin.Count -eq 0 -and $end.Count -eq 0) { return ,$lines }
    if ($begin.Count -ne 1 -or $end.Count -ne 1 -or $end[0] -lt $begin[0]) {
        Stop-TelimaticSetup "$Path holds a broken telimatic-setup block. Fix it by hand: delete the lines from '$TelimaticSshConfigBegin' to '$TelimaticSshConfigEnd', then run this script again."
    }
    $others = @()
    if ($begin[0] -gt 0) { $others += $lines[0..($begin[0] - 1)] }
    if ($end[0] -lt $lines.Count - 1) { $others += $lines[($end[0] + 1)..($lines.Count - 1)] }
    return ,$others
}

# Writes the lines back with the file's own line ending, keeping a copy beside it until the
# write is done, so an interrupt in that moment loses nothing.
function Write-TelimaticSshConfig([string]$Path, $Lines) {
    $nl = "`n"
    if ((Test-Path -LiteralPath $Path) -and ([IO.File]::ReadAllText($Path).Contains("`r`n"))) { $nl = "`r`n" }
    $text = ''
    if (@($Lines).Count -gt 0) { $text = (@($Lines) -join $nl) + $nl }
    if (Test-Path -LiteralPath $Path) {
        Write-TelimaticThroughCopy $Path $text
    } else {
        [IO.File]::WriteAllText($Path, $text)
    }
}

# Writes our file in one step: ssh never reads half of it.
function Write-TelimaticSshOurs([string]$Path, $Lines) {
    $ours = Get-TelimaticSshOursPath $Path
    if ((Test-Path -LiteralPath $ours) -and @(Get-TelimaticSshOursLines $Path).Count -eq 0) {
        Stop-TelimaticSetup "$ours is not a file of this script, so it was not changed. Give it another name, then run the script again."
    }
    $new = "$ours.$PID.new"
    [IO.File]::WriteAllText($new, (@($Lines) -join "`n") + "`n")
    Move-Item -LiteralPath $new -Destination $ours -Force
}

# Returns 'done', 'written' or 'kept'.
function Install-TelimaticSshConfig([string]$Path, [string]$Username = '', [bool]$Plain = $false, [string]$LeftOut = '') {
    Assert-TelimaticNoStaleCopy $Path
    if (-not $Username -and (Test-TelimaticSshConfigOlder $Path)) {
        [void](Get-TelimaticSshConfigOthers $Path)     # it stops on a broken block, before the browser
        Write-Host 'SSH config: the lines of an earlier run stay as they are. A sign-in that works replaces them.'
        return 'kept'
    }
    if (Test-TelimaticSshConfigDone $Path $Username $Plain $LeftOut) {
        if (-not $Username) { Write-Host "SSH config: $Path already reads our settings ($(Get-TelimaticSshOursPath $Path)) at the top, nothing to do." }
        return 'done'
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    $lines = Get-TelimaticSshWantedLines $Path $Username $Plain $LeftOut
    $others = Get-TelimaticSshConfigOthers $Path     # before our file: it stops on a broken block
    Write-TelimaticSshOurs $Path $lines
    if (-not (Test-TelimaticSshConfigOnTop $Path)) {
        Write-TelimaticSshConfig $Path (@(Get-TelimaticSshConfigBlock $Path) + @($others))
    }
    if (-not (Test-TelimaticSshConfigDone $Path $Username $Plain $LeftOut)) {
        Stop-TelimaticSetup "$Path does not read $(Get-TelimaticSshOursPath $Path) at the top after it was written."
    }
    if (-not $Username) { Write-Host "SSH config: $Path now reads $(Get-TelimaticSshOursPath $Path) at the top (strict host keys for *.telimatic.internal only)." }
    return 'written'
}

# One setting that ssh would use for $Name with the config file $Path, or ''. Connects nowhere.
function Get-TelimaticSshSetting([string]$Path, [string]$Name, [string]$Key) {
    $ErrorActionPreference = 'Continue'
    $line = @(& ssh -G -F $Path $Name 2>$null | Where-Object { $_ -match "^$Key " })[0]
    if ($line) { return ([string]$line).Substring($Key.Length + 1).Trim() }
    return ''
}

# What the person's OWN config (without our block) says for our names: @{ Users; LeftOut }, the
# usernames, and the names under .oci and .aws that the person has already (in the config or in known_hosts,
# and not known there as our server), as " !name !name". ssh itself answers: with -v it names each file it
# reads (so an Include counts), and -G connects nowhere. The names: every Host and Match pattern of those
# files, and known_hosts.
function Get-TelimaticOwnSshSettings([string]$Path) {
    $ErrorActionPreference = 'Continue'
    if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) { return @{ Users = @(); LeftOut = '' } }
    $lines = Get-TelimaticSshConfigOthers $Path   # no @() here: it would wrap the array in another one
    $lines = @($lines)
    $own = [IO.Path]::GetTempFileName(); $none = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllLines($own, [string[]]$lines)
        $words = @('host.telimatic.internal')
        $files = @(& ssh -v -G -F $own host.telimatic.internal 2>&1 | ForEach-Object { if ("$_" -match 'Reading configuration data (.+?)\s*$') { $Matches[1] } } | Select-Object -Unique)
        foreach ($f in $files) {
            if (-not (Test-Path -LiteralPath $f)) { continue }
            foreach ($l in [IO.File]::ReadAllLines($f)) { if ($l -match '^\s*(Host|Match)\s+(.+)$') { $words += @($Matches[2] -split '[\s,"!]+') } }
        }
        foreach ($l in @(Get-TelimaticKnownHostsLines (Get-TelimaticKnownHostsPath))) { if ($l -notmatch '^[@#|]') { $words += @((($l -split '\s+')[0]) -split ',') } }
        $words = @($words | ForEach-Object { $_ -replace '^\[(.*)\]:\d+$', '$1' })
        $names = @($words | ForEach-Object { $_ -replace '[*?]', 'x' } | Where-Object { $_ -match '^[A-Za-z0-9.-]+\.telimatic\.internal$' } | Select-Object -Unique -First 100)
        $default = Get-TelimaticSshSetting $none 'host.telimatic.internal' 'user'
        $users = @($names | ForEach-Object { Get-TelimaticSshSetting $own $_ 'user' } | Where-Object { $_ -and $_ -cne $default } | Select-Object -Unique)
        $leftOut = ''
        foreach ($p in @($words | Where-Object { $_ -match '^[A-Za-z0-9.*?-]+\.(oci|aws)$' } | Select-Object -Unique -First 500)) {
            $n = $p -replace '[*?]', 'x'
            $to = Get-TelimaticSshSetting $own $n 'hostname'
            if (-not $to -or $to -ieq "$n.telimatic.internal") { continue }
            if ($to -ieq $n -and ($p -match '^\*(\.\*)?\.(oci|aws)$' -or $words -contains "$n.telimatic.internal")) { continue }
            $leftOut += " !$p"
        }
        return @{ Users = $users; LeftOut = $leftOut }
    } finally { Remove-Item -LiteralPath $own, $none -Force }
}

# After the sign-in: the lines that hold while the certificate is there. ssh is asked whether it
# follows them; an ssh that does not run `exec` gets the plain form. Returns $true for the Match form.
function Install-TelimaticSignedInConfig([string]$Path, [string]$Username, [string]$LeftOut = '') {
    [void](Install-TelimaticSshConfig $Path $Username $false $LeftOut)
    if ((Get-TelimaticSshSetting $Path 'host.telimatic.internal' 'user') -ceq $Username) { return $true }
    [void](Install-TelimaticSshConfig $Path $Username $true $LeftOut)
    return $false
}

function Uninstall-TelimaticSshConfig([string]$Path) {
    Assert-TelimaticNoStaleCopy $Path
    if (-not (Test-TelimaticSshConfigHasBlock $Path)) {
        Write-Host "SSH config: no telimatic-setup block in $Path, nothing to remove."
        Remove-TelimaticSshOurs $Path
        return
    }
    Write-TelimaticSshConfig $Path (Get-TelimaticSshConfigOthers $Path)
    if (Test-TelimaticSshConfigHasBlock $Path) {
        Stop-TelimaticSetup "the telimatic-setup block is still in $Path after it was removed."
    }
    Write-Host "SSH config: removed the telimatic-setup block from $Path."
    Remove-TelimaticSshOurs $Path
}

function Remove-TelimaticSshOurs([string]$Path) {
    if (@(Get-TelimaticSshOursLines $Path).Count -eq 0) { return }
    $ours = Get-TelimaticSshOursPath $Path
    Remove-Item -LiteralPath $ours -Force
    Write-Host "SSH config: removed $ours."
}

# ==========================================================================
# Part 5: sign in. One certificate carries exactly one name: your username from the `users`
# list, never derived from your email. A request with no name gets that name, and this script reads it
# from the certificate. A request with another name is refused, and the refusal names the right one ("...
# signs only the one principal <name> for this account"). An `ext-` username is an outside person and signs in through
# `google-outside` (services/ssh-ca/templates in the ansible repository).
# ==========================================================================
function Get-TelimaticProvisioner([string]$Username) {
    if ($Username.StartsWith('ext-')) { return 'google-outside' }
    return 'google'
}

# The one rule for a username, wherever it comes from (-User, the login server's refusal, the
# certificate): it goes into telimatic-login.cmd and into the ssh config.
function Test-TelimaticUsername([string]$Username) { return ($Username -cmatch '\A[a-z0-9_][a-z0-9_-]*\z') }

function Test-TelimaticLoginInput([string]$Username) {
    if ($Username -and -not (Test-TelimaticUsername $Username)) { Stop-TelimaticSetup "'$Username' is not a username (lower-case letters, digits, - and _ only)." }
}

function Get-TelimaticLoginArgs([string]$Username) {
    $a = @('ssh', 'login', '--provisioner', (Get-TelimaticProvisioner $Username), '--comment', $TelimaticCertComment)
    if ($Username) { $a += @('--principal', $Username) }
    return ,$a
}

function Get-TelimaticLoginCommand([string]$Username) {
    return 'step ' + ((Get-TelimaticLoginArgs $Username) -join ' ')
}

# The username in the CA's refusal, or ''.
function Get-TelimaticToldUser([string]$Text) {
    if ($Text -cmatch 'signs only the one principal ([a-z0-9_][a-z0-9_-]*) for this account') { return $Matches[1] }
    return ''
}

# The username and the end time in `ssh-keygen -L` text, or $null.
function Read-TelimaticCertText([string]$Text) {
    if ($Text -notmatch '(?m)^\s*Principals:\s*\r?\n\s*(\S+)') { return $null }
    $name = $Matches[1]
    $end = ''
    if ($Text -match '(?m)^\s*Valid: from \S+ to (\S+)') { $end = $Matches[1] -replace 'T', ' ' }
    return @{ User = $name; End = $end }
}

# Our certificate in the key agent: @{User; End; Before} (Before: the keys offered ahead of it), or $null.
function Get-TelimaticCertificate {
    $ErrorActionPreference = 'Continue'
    $all = @(& ssh-add -L 2>$null)
    $at = -1
    for ($i = 0; $i -lt $all.Count; $i++) {
        if ($all[$i] -match '^\S+-cert-v01@openssh\.com ' -and $all[$i].TrimEnd().EndsWith(" $TelimaticCertComment")) { $at = $i }
    }
    if ($at -lt 0) { return $null }
    $tmp = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($tmp, $all[$at] + "`n")
        $cert = Read-TelimaticCertText ((& ssh-keygen -L -f $tmp 2>$null) -join "`n")
    } finally { Remove-Item -LiteralPath $tmp -Force }
    if ($cert -and -not (Test-TelimaticUsername $cert.User)) {
        Stop-TelimaticSetup 'the certificate in your key agent names an unexpected username, so nothing was written with it. Say so in #engineering on Slack.'
    }
    if ($cert) { $cert.Before = $at }
    return $cert
}

# telimatic-login.cmd: the same sign-in in one word, for the next day. step itself says when a
# valid certificate is already there, and takes an expired one out of the agent. With --check: exit 0 when
# the agent holds our certificate and it has not ended (the Windows agent keeps one that has). step reads the
# end time: `needs-renewal` ends with 1 for a certificate that is good for longer than the time given, with 0
# for one that is not, and with 255 for no certificate. The file "pause": see telimatic-login-auto.ps1.
function Get-TelimaticLoginCmdText([string]$Exe, [string]$Username) {
    $pause = '"%LOCALAPPDATA%\telimatic-login\pause"'
    return (@(
        '@echo off'
        $TelimaticLoginCmdMark
        'if "%~1"=="--check" goto check'
        # `call`: a step that is a .cmd file (a package manager's) would else end this file with it.
        "call `"$Exe`" ca health >nul 2>nul"
        'if errorlevel 1 ('
        '  echo The login server does not answer. Turn on WARP, then run telimatic-login again.'
        '  exit /b 1'
        ')'
        "call `"$Exe`" $((Get-TelimaticLoginArgs $Username) -join ' ') %*"
        'if errorlevel 1 exit /b 1'
        'call "%~f0" --check'
        'if errorlevel 1 ('
        '  echo Sign-in FAILED: the key agent holds no certificate. Run the setup script again, it says what to do.'
        '  exit /b 1'
        ')'
        'exit /b 0'
        ':check'
        "ssh-add -L 2>nul | findstr /r /c:`"-cert-v01@openssh.com .* $TelimaticCertComment`" | call `"$Exe`" ssh needs-renewal - --expires-in 1s >nul 2>nul"
        'if errorlevel 2 exit /b 1'
        'if not errorlevel 1 exit /b 1'
        "if exist $pause del $pause"
        'exit /b 0'
    ) -join "`r`n") + "`r`n"
}

# telimatic-login-auto.ps1: what ssh runs when telimatic-login.cmd --check says no (the exec line above).
# Exit 0 only when the agent then holds a valid certificate; else ssh uses the person's own settings.
$TelimaticLoginAuto = @'
$pause = Join-Path $env:LOCALAPPDATA 'telimatic-login\pause'

function Tell([string]$Text) { [Console]::Error.WriteLine("telimatic-login: $Text") }

function Test-Held { & .\telimatic-login.cmd --check *> $null; return ($LASTEXITCODE -eq 0) }

# The process that started this one, or nothing when it is gone (its number can belong to a newer one).
function Get-Above($Process) {
    $up = Get-CimInstance Win32_Process -Filter "ProcessId=$($Process.ParentProcessId)"
    if ($up -and $up.CreationDate -le $Process.CreationDate) { return $up }
}

# What ssh reads of its command line: its options, and not the command for the server (`ssh web1 ls -G`).
function Get-SshOptions([string]$Line) {
    $words = @([regex]::Matches($Line, '(?:"[^"]*"|[^\s"])+') | ForEach-Object { $_.Value })
    $named = $false
    return (@(for ($i = 1; $i -lt $words.Count; $i++) {
        if ($words[$i] -notmatch '^-') {
            if ($named) { break }     # the server's name was before: this is the command for it
            $named = $true
        } else {
            $words[$i]
            if ($words[$i] -cmatch '^-[1246AaCfGgKkMNnqsTtVvXxYy]*[BbcDEeFIiJLlmOoPpQRSWw]$') { $i++; $words[$i] }     # its value
        }
    }) -join ' ')
}

# Is a person at a terminal waiting for this ssh? Not when ssh's errors go to a file or a program (a program with
# windows; but VS Code Remote-SSH gives ssh a hidden terminal and waits, so it counts), in a session on another computer, when the ssh command says BatchMode, or
# -G or -O (it logs in nowhere), when the Task Scheduler started this terminal, or when nobody used the
# keyboard or the mouse in the minute before ssh started (a loop that runs at night).
function Test-Person {
    if ([Console]::IsErrorRedirected -or $env:TELIMATIC_LOGIN_AUTO -eq 'no' -or $env:GIT_TERMINAL_PROMPT -eq '0' -or $env:SSH_CONNECTION) { return $false }
    $ssh = Get-CimInstance Win32_Process -Filter "ProcessId=$PID"
    for ($n = 0; $n -lt 3 -and $ssh -and $ssh.Name -ne 'ssh.exe'; $n++) { $ssh = Get-Above $ssh }
    if (-not $ssh -or $ssh.Name -ne 'ssh.exe' -or $ssh.SessionId -eq 0) { return $false }
    $options = " $(Get-SshOptions $ssh.CommandLine)"
    if ($options -cmatch ' -[1246AaCfgKkMNnqsTtVvXxYy]*[GO]' -or $options -match 'BatchMode[ =]+y') { return $false }
    Add-Type -Namespace TelimaticLogin -Name Native -MemberDefinition @"
[StructLayout(LayoutKind.Sequential)] struct LastInput { public uint Size; public uint Time; }
[DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LastInput i);
[DllImport("kernel32.dll")] public static extern uint GetConsoleProcessList(uint[] ids, uint count);
delegate bool OnKey(uint key);
[DllImport("kernel32.dll")] static extern bool SetConsoleCtrlHandler(OnKey handler, bool add);
[DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process, uint code);
static OnKey onKey = delegate(uint key) { return key <= 1 && TerminateProcess((IntPtr)(-1), 1); };
public static void EndOnCtrlC() { SetConsoleCtrlHandler(onKey, true); }
public static double SecondsSinceInput() {
    LastInput i = new LastInput(); i.Size = 8;
    return GetLastInputInfo(ref i) ? unchecked((uint)Environment.TickCount - i.Time) / 1000.0 : double.MaxValue;
}
"@
    # The first program of this terminal, and who started it. (wscript is how a task hides its window.)
    $attached = New-Object 'uint32[]' 256
    [void][TelimaticLogin.Native]::GetConsoleProcessList($attached, 256)
    $first = $ssh
    while (($up = Get-Above $first) -and $attached -contains $up.ProcessId) { $first = $up }
    $starter = Get-Above $first
    if ($starter -and $starter.Name -eq 'wscript.exe') { $starter = Get-Above $starter }
    if ($starter -and $starter.ProcessId -eq (Get-CimInstance Win32_Service -Filter "Name='Schedule'").ProcessId) { return $false }
    if ([TelimaticLogin.Native]::SecondsSinceInput() -gt ([DateTime]::Now - $ssh.CreationDate).TotalSeconds + 60) {
        Tell 'no valid certificate, and nobody used this PC in the last minute, so no browser opens. To sign in: telimatic-login'
        return $false
    }
    return $true
}

# Does the login server answer? With WARP off it does not, and ssh must not wait long for that.
function Test-Server {
    $info = New-Object Diagnostics.ProcessStartInfo($step, 'ca health')
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($info)
    if (-not $p.WaitForExit(5000)) { $p.Kill(); return $false }
    return ($p.ExitCode -eq 0)
}

# No new try while the file "pause" says so: until the time in it, 1 minute after a refused sign-in; or, with
# "nobody" in it, until a certificate is there again, because nobody answered the browser.
function Test-Paused {
    if (-not (Test-Path -LiteralPath $pause)) { return $false }
    $until = [IO.File]::ReadAllText($pause).Trim()
    return ($until -eq 'nobody' -or ($until -match '^\d{1,12}$' -and [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt [long]$until))
}

function Set-Pause([string]$Until) {
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $pause))
    [IO.File]::WriteAllText($pause, $Until)
}

function Get-InOneMinute { return [string]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 60) }

function Invoke-SignIn {
    if (Test-Held) { return $true }     # another ssh got one while this one waited
    if (Test-Paused) {
        Tell 'the last sign-in did not work, so ssh goes on with your own settings. To try again now: telimatic-login'
        return $false
    }
    if (-not (Test-Server)) {
        Tell 'no valid certificate, and the login server does not answer (is WARP on?). ssh goes on with your own settings.'
        return $false
    }
    if (-not (Test-AgentTakesCertificate)) {
        Set-Pause (Get-InOneMinute)
        Tell 'the ssh-agent of Windows is off, or cannot hold a certificate. Run the setup script again: it says what to do.'
        return $false
    }
    Tell 'no valid certificate: a browser opens for the next one. Choose your Google account for our servers. (Ctrl-C stops. ssh <other name>@<server> does not ask.)'
    $said = @(& $step @signIn 2>&1 | ForEach-Object { $line = Get-StepLine $_; [Console]::Error.WriteLine($line); $line }) -join "`n"
    if (Test-Held) { return $true }
    if ($said -match 'timed out') {     # step's own word after 2 minutes
        Set-Pause 'nobody'
        Tell 'nobody answered the browser. ssh goes on with your own settings, and opens no browser until you ran telimatic-login.'
    } else {
        Set-Pause (Get-InOneMinute)
        Tell 'the sign-in did not work. ssh goes on with your own settings. To try again: telimatic-login'
    }
    return $false
}

# One sign-in at a time: the others wait for it. Windows itself frees the lock when its holder ends.
function Invoke-Auto {
    if (-not (Test-Person)) { return $false }
    # Ctrl-C ends this program at once. PowerShell's own way to stop hangs at times while step runs (measured:
    # 1 of 400), and then ssh does not end either, also not at a second Ctrl-C.
    [TelimaticLogin.Native]::EndOnCtrlC()
    $lock = New-Object Threading.Mutex($false, 'Local\telimatic-login')
    $mine = $false
    for ($n = 0; $n -lt 300 -and -not $mine; $n++) {     # 150 seconds: step gives up after 120
        if ($n -eq 1) { Tell 'another ssh is signing in; this one waits for it.' }
        try { $mine = $lock.WaitOne(500) } catch [Threading.AbandonedMutexException] { $mine = $true }
    }
    if (-not $mine) {
        Tell 'another ssh still holds the sign-in, so ssh goes on with your own settings. To sign in now: telimatic-login'
        return $false
    }
    try { return (Invoke-SignIn) } finally { $lock.ReleaseMutex() }
}

[Environment]::Exit([int](-not (Invoke-Auto)))
'@

function Get-TelimaticLoginAutoText([string]$Exe, [string]$Username) {
    $text = @(
        $TelimaticLoginAutoMark
        '# It runs only from the ssh config, in this folder, after telimatic-login.cmd --check said no.'
        "`$step = '$($Exe.Replace("'", "''"))'"
        "`$signIn = '$((Get-TelimaticLoginArgs $Username) -join "', '")'"
        "function Test-AgentTakesCertificate {${function:Test-TelimaticAgentTakesCertificate}}"
        "function Get-StepLine {${function:Get-TelimaticStepLine}}"
        $TelimaticLoginAuto
    ) -join "`n"
    return (($text -replace "`r", '') -replace "`n", "`r`n") + "`r`n"
}

function Get-TelimaticLoginCmdPath { return (Join-Path (Get-TelimaticStepHome) 'telimatic-login.cmd') }

function Get-TelimaticLoginAutoPath { return (Join-Path (Get-TelimaticStepHome) 'telimatic-login-auto.ps1') }

# Our telimatic-login.cmd, or our telimatic-login-auto.ps1?
function Test-TelimaticLoginCmdOurs([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $text = [IO.File]::ReadAllText($Path)
    return ($text.Contains($TelimaticLoginCmdMark) -or $text.Contains($TelimaticLoginAutoMark))
}

# Returns $false when there is one that is not ours.
function Install-TelimaticLoginCmd([string]$Exe, [string]$Username) {
    $path = Get-TelimaticLoginCmdPath
    foreach ($p in $path, (Get-TelimaticLoginAutoPath)) {
        if ((Test-Path -LiteralPath $p) -and -not (Test-TelimaticLoginCmdOurs $p)) {
            Write-Host "NOTE: $p exists and is not ours, so it was not changed, and ssh gets no lines that need it."
            return $false
        }
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
    [IO.File]::WriteAllText($path, (Get-TelimaticLoginCmdText $Exe $Username))
    # With a byte-order mark: Windows PowerShell 5.1 reads a letter like "e" with an accent in the path only then.
    [IO.File]::WriteAllText((Get-TelimaticLoginAutoPath), (Get-TelimaticLoginAutoText $Exe $Username), (New-Object Text.UTF8Encoding($true)))
    return $true
}

function Uninstall-TelimaticLoginCmd {
    $path = Get-TelimaticLoginCmdPath
    if (Test-TelimaticLoginCmdOurs $path) {
        Remove-Item -LiteralPath $path -Force
        if (Test-TelimaticLoginCmdOurs (Get-TelimaticLoginAutoPath)) { Remove-Item -LiteralPath (Get-TelimaticLoginAutoPath) -Force }
        $state = Join-Path $env:LOCALAPPDATA 'telimatic-login'
        if (Test-Path -LiteralPath $state) { Remove-Item -LiteralPath $state -Recurse -Force }
        Write-Host 'telimatic-login: removed.'
    }
}

# 'ready', 'sock' (SSH_AUTH_SOCK names one), 'start' (the service is there but
# not running), or 'missing' (no OpenSSH client).
function Get-TelimaticAgentState {
    if ($env:SSH_AUTH_SOCK) { return 'sock' }
    $svc = Get-Service ssh-agent -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { return 'ready' }
    # Another agent on the same pipe (1Password's needs the service stopped).
    try {
        if ([IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\openssh-ssh-agent') { return 'ready' }
    } catch { }
    if ($svc) { return 'start' }
    return 'missing'
}

function Enable-TelimaticAgent {
    Set-Service ssh-agent -StartupType Automatic
    Start-Service ssh-agent
    if ((Get-Service ssh-agent).Status -ne 'Running') { Stop-TelimaticSetup 'the ssh-agent service did not start.' }
    Write-Host 'Sign-in: the Windows ssh-agent service is on (it starts with Windows from now on).'
}

# One sign-in: step's words go to the person (without the refusal that names the username) and
# back to the caller. Returns @{Ok; Text}, as the last item: a caller that redirects Write-Host (6>&1)
# gets step's lines before it.
function Invoke-TelimaticLoginOnce([string]$Exe, [string]$Username) {
    $ErrorActionPreference = 'Continue'
    $a = Get-TelimaticLoginArgs $Username
    $text = New-Object Collections.Generic.List[string]
    & $Exe @a 2>&1 | ForEach-Object {
        $line = Get-TelimaticStepLine $_
        $text.Add($line)
        if ($line -notmatch 'signs only the one principal|Re-run with STEPDEBUG') { Write-Host $line }
    }
    return @{ Ok = ($LASTEXITCODE -eq 0); Text = ($text -join "`n") }
}

# A line of step as a person can read it. Windows PowerShell shows an empty line of a program's errors as the
# name of a class, and step's green check mark as three other letters.
function Get-TelimaticStepLine($Line) {
    $plain = "$Line" -replace '\x1b\[[0-9;]*m', ''
    return ($plain -replace '^System\.Management\.Automation\.RemoteException$|^[^ -~]+ ?', '')
}

# Can the key agent hold a certificate? A throw-away key and certificate go in and come out again,
# BEFORE the browser opens. 1Password's agent takes none. No ssh-keygen: not checked.
function Test-TelimaticAgentTakesCertificate {
    $ErrorActionPreference = 'Continue'
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('telimatic-agent-test-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $k = Join-Path $dir 'key'
        # Windows PowerShell 5.1 drops an empty argument: '""' is what reaches ssh-keygen as one.
        $empty = '""'
        if ($PSVersionTable.PSVersion.Major -ge 7) { $empty = '' }
        & ssh-keygen -q -t ecdsa -N $empty -C telimatic-setup-test -f $k *> $null
        & ssh-keygen -q -s $k -I test -n test -V +5m "$k.pub" *> $null
        if (-not (Test-Path -LiteralPath "$k-cert.pub")) { return $true }
        & ssh-add -q $k *> $null
        $blob = ([IO.File]::ReadAllText("$k-cert.pub") -split ' ')[1]
        $held = ((& ssh-add -L 2>$null) -join "`n").Contains($blob)
        & ssh-add -q -d $k *> $null
        return $held
    } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Write-TelimaticAgentHelp {
    Write-Host '  The 1Password SSH agent cannot hold a certificate. In 1Password, Settings, Developer, turn off'
    Write-Host '  "Use the SSH agent". Then, in an Administrator PowerShell, run once:'
    Write-Host '    Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent'
    Write-Host '  Then run this script again. (Keys that are only in 1Password then no longer reach ssh.)'
}

function Write-TelimaticLoginFailed([string]$Text) {
    Write-Host ''
    Write-Host 'Sign-in FAILED. What to do:'
    if ($Text -match 'people list|only for an account of the|is not allowed|not authorized|lacked necessary authorization') {
        Write-Host '  The Google account that you chose has no login on our servers.'
        Write-Host '  - Do you have more than one Google account? Run this again and choose the one that ends in @telimatic.com.'
        Write-Host '    (No list to choose from? Open the address above in a private browser window.)'
        Write-Host '  - It was the right account? Say in #engineering on Slack which address you used.'
        Write-Host '  - You do not work at Telimatic? Run this again with -User ext-<your name>.'
    } elseif ($Text -match 'ssh.?agent' -or $Text -match 'SSH Agent: yes') {
        Write-Host '  The key agent did not take the certificate.'
        Write-TelimaticAgentHelp
    } else {
        Write-Host '  - Did the browser open? If not, open the address above by hand, on this same computer.'
        Write-Host '  - Is WARP on? Then run this again. If it fails again, post the lines above in #engineering on Slack.'
    }
    Write-Host '  Your ssh works as it did before this sign-in.'
}

# The proof: one real login, with no question and strict host-key checking.
function Test-TelimaticServerLogin([string]$Name, [string]$Username) {
    $ErrorActionPreference = 'Continue'
    $full = ($Name -replace '\.telimatic\.internal$', '') + '.telimatic.internal'
    $out = ((& ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=20 "$Username@$full" true 2>&1) | ForEach-Object { "$_" }) -join "`n"
    if ($LASTEXITCODE -eq 0) { Write-Host "  login         : ok, ssh $Username@$full logged in, and the host CA vouched for the host."; return $true }
    if ($out -match 'Host key verification failed') { Write-Host "  login         : FAILED: ssh did not accept the host key of $full. Stop and report it." }
    elseif ($out -match 'Permission denied') { Write-Host "  login         : FAILED: $full refused the login. You may have no account on this server: ask." }
    else { Write-Host "  login         : FAILED: $(@($out -split "`n")[-1]) Is WARP on? Is the name right?" }
    return $false
}

function Invoke-TelimaticLogin([string]$Exe, [string]$Username, [string]$ServerName = '') {
    # 'Continue' in this function only: Windows PowerShell 5.1 turns a native command's stderr
    # into a terminating error under 'Stop' when stderr is redirected (step and ssh-add below).
    # Every stop here is Stop-TelimaticSetup's throw, which does not depend on it.
    $ErrorActionPreference = 'Continue'
    & $Exe ca health *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Sign-in: $TelimaticStepCaUrl does not answer. Turn on WARP (Cloudflare One), then run this script again."
        return $false
    }
    $agent = Get-TelimaticAgentState
    if ($agent -eq 'start') {
        if (Test-TelimaticElevated) { Enable-TelimaticAgent }
        else {
            Write-Host 'Sign-in: the Windows ssh-agent service is off, and only an Administrator can turn it on.'
            Write-Host '  In an Administrator PowerShell, run once:'
            Write-Host '    Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent'
            Write-Host '  Then run this script again in this window.'
            return $false
        }
    } elseif ($agent -eq 'missing') {
        Write-Host 'Sign-in: the OpenSSH client is not installed. In an Administrator PowerShell, run once:'
        Write-Host '    Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0'
        Write-Host '  Then run this script again.'
        return $false
    }
    if (-not (Test-TelimaticAgentTakesCertificate)) {
        Write-Host 'Sign-in: the key agent on this machine does not take a certificate.'
        Write-TelimaticAgentHelp
        return $false
    }
    # A name from an earlier run. (Without one, a login server of before 2026-12-23 refuses the first sign-in and
    # names it, and a second one follows. The server of today signs for the right name at once.)
    $config = Get-TelimaticSshConfigPath
    if (-not $Username) { $Username = Get-TelimaticSshConfigUser $config }
    Write-Host 'Sign-in: a browser opens. Choose your Google account that ends in @telimatic.com.'
    Write-Host '  No password for our servers exists, and you do not need to know your username there.'
    $r = @(Invoke-TelimaticLoginOnce $Exe $Username)[-1]
    if (-not $r.Ok) {
        $told = Get-TelimaticToldUser $r.Text
        if ($told -and $told -cne $Username) {
            Write-Host ''
            Write-Host "The login server told us your username: '$told'. The browser opens ONE more time."
            Write-Host 'Choose the same Google account again.'
            $Username = $told
            $r = @(Invoke-TelimaticLoginOnce $Exe $Username)[-1]
        }
    }
    # Read it back: the agent must now hold the certificate, and the certificate says who we are.
    $cert = $null
    if ($r.Ok) { $cert = Get-TelimaticCertificate }
    if (-not $cert) {
        Write-TelimaticLoginFailed $r.Text
        return $false
    }
    $settings = Get-TelimaticOwnSshSettings $config
    $own = @($settings.Users | Where-Object { $_ -cne $cert.User })
    # The command first: the lines in the ssh config call it. Without it, the username goes before the @.
    $matchForm = $false
    $at = "$($cert.User)@"
    if (@(Install-TelimaticLoginCmd $Exe $cert.User)[-1]) {
        $matchForm = Install-TelimaticSignedInConfig $config $cert.User $settings.LeftOut
        $at = ''
    }
    $next = Get-TelimaticLoginCmdPath
    if (Test-TelimaticPathHas $env:Path (Split-Path -Parent $next)) { $next = 'telimatic-login' }
    Write-Host ''
    Write-Host "DONE. You are signed in. Your username on our servers is '$($cert.User)'."
    $shown = '<server>'
    if ($ServerName) { $shown = $ServerName -replace '\.telimatic\.internal$', '' }
    if ($at -or (Get-TelimaticSshSetting $config $shown 'hostname') -ine "$shown.telimatic.internal") { $shown = "$shown.telimatic.internal" }
    Write-Host "  Log in      : ssh $at$shown"
    if (-not $at) {
        Write-Host '                The short name works too, without .telimatic.internal: ssh <name>.<region>.oci'
        Write-Host '                Every name <x>.<y>.oci or <x>.<y>.aws now goes to our servers. To keep one of your own,'
        Write-Host "                add a Host line for it to $config and run this again."
    }
    Write-Host '  Also for    : scp, git over ssh, VS Code Remote-SSH, and a jump:'
    Write-Host "                ssh -J $at<server>.telimatic.internal $at<server>.telimatic.internal"
    $left = @($settings.LeftOut -split ' !' | Where-Object { $_ })
    if ($left.Count -gt 0 -and -not $at) {
        $more = if ($left.Count -gt 5) { " and $($left.Count - 5) more" } else { '' }
        Write-Host '  Not changed : your own ssh config or known_hosts has these names, so they go where they went before:'
        Write-Host "                $(@($left | Select-Object -First 5) -join ' ')$more. If one of them is our server, type its full name."
    }
    if ($own.Count -gt 0 -and -not $at) {
        $while = if ($matchForm) { 'While the certificate is valid' } else { 'From now on' }
        Write-Host "  Changed     : your own ssh config logs in to our servers as $($own -join ' '). $while, ssh"
        Write-Host "                uses $($cert.User). For the old one, write $($own[0])@ before the server's name."
    }
    Write-Host "  Until       : $($cert.End)."
    if ($matchForm) {
        Write-Host '  After that  : ssh in a terminal opens the browser for the next certificate by itself, and so does VS Code'
        Write-Host "                Remote-SSH. For another program with no terminal, run first: $next"
    } else { Write-Host "  Then run    : $next" }
    if ($cert.Before -gt 4) {
        Write-Host "  WARNING     : your key agent offers $($cert.Before) other keys before the certificate, and a server stops"
        Write-Host "                after 3 to 6 tries ('Too many authentication failures'). If you see that, run"
        Write-Host "                ssh-add -D (on Windows it REMOVES the keys from the agent: keep your key files), then $next."
    }
    if ($ServerName) {
        Write-Host ''
        Write-Host 'The proof, one real login:'
        return (Test-TelimaticServerLogin $ServerName $cert.User)
    }
    return $true
}

# ==========================================================================
# The plan: what each part would change, printed by -Show and before any change.
# ==========================================================================
function Write-TelimaticPlan($Cert, [string]$Mode, [string]$Location, [string]$StepExe, [bool]$SkipLogin) {
    $onWindows = Test-TelimaticOnWindows
    Write-Host 'What this script does on this machine:'
    if ($Mode -ne 'step') {
        if (-not $onWindows) { Write-Host '  1. CA trust      : (Windows only; this is not Windows.)' }
        elseif (Test-TelimaticCaPresent $Cert $Location) { Write-Host "  1. CA trust      : already in $Location\Root, no change." }
        else { Write-Host "  1. CA trust      : add the certificate above to $Location\Root." }
    }
    if ($Mode -eq 'ca-only') { Write-Host ''; return }
    if ($StepExe) {
        Write-Host "  2. step          : use $StepExe ($(Get-TelimaticStepVersionLine $StepExe)), no download."
    } else {
        $asset = Get-TelimaticStepAsset (Get-TelimaticArchitecture)
        if ($asset) {
            Write-Host "  2. step          : download $($asset.Name) from github.com/smallstep/cli,"
            Write-Host "                     check its SHA-256 against $($asset.Sha256),"
            if ($onWindows) { Write-Host "                     install it to $(Get-TelimaticStepHome)\step.exe and put that folder on your user PATH." }
        } else {
            Write-Host "  2. step          : NO pinned build for this processor ($(Get-TelimaticArchitecture)): the script stops here."
        }
    }
    if ($StepExe) {
        $files = Get-TelimaticStepFiles ((& $StepExe path) | Select-Object -First 1)
        if (Test-TelimaticStepConfigDone $files) { Write-Host "  3. step settings : already point at $TelimaticStepCaUrl, no change." }
        elseif ((Get-TelimaticStepDefaultsState $files) -eq 'other') { Write-Host "  3. step settings : $($files.Defaults) points at another CA: left as it is." }
        else { Write-Host "  3. step settings : write $($files.Defaults) (ca-url $TelimaticStepCaUrl) and $($files.Root)." }
    } else {
        Write-Host "  3. step settings : write `$(step path)\config\defaults.json (ca-url $TelimaticStepCaUrl) and the root beside it."
    }
    $knownHosts = Get-TelimaticKnownHostsPath
    if (Test-TelimaticHostCaPresent $knownHosts) { Write-Host "  4. SSH host CA   : already in $knownHosts, no change." }
    else { Write-Host "  4. SSH host CA   : add one @cert-authority line for *.telimatic.internal to $knownHosts." }
    $sshConfig = Get-TelimaticSshConfigPath
    if (Test-TelimaticSshConfigOlder $sshConfig) { Write-Host '                     The lines of an earlier run stay as they are. A sign-in that works replaces them.' }
    elseif (Test-TelimaticSshConfigDone $sshConfig) { Write-Host "                     $sshConfig already reads our settings ($(Get-TelimaticSshOursPath $sshConfig)) at the top, no change." }
    else {
        Write-Host "                     Write $(Get-TelimaticSshOursPath $sshConfig), for our servers only:"
        foreach ($l in $TelimaticSshStrictLines) { Write-Host "                       | $l" }
        Write-Host "                     Put these lines at the top of $sshConfig (the rest of the file stays as it is):"
        foreach ($l in (Get-TelimaticSshConfigBlock $sshConfig)) { Write-Host "                       | $l" }
    }
    Write-Host '                     ssh matches it against the name you type: for an alias of your own that goes'
    Write-Host '                     to one of our hosts, add StrictHostKeyChecking yes to that alias. If ssh still asks'
    Write-Host '                     "authenticity of host" for one of our hosts, answer no and report it.'
    if ($SkipLogin) { Write-Host '  5. sign-in       : skipped.' }
    else {
        Write-Host '  5. sign-in       : a browser opens: choose your @telimatic.com Google account. No question is asked here.'
        Write-Host '                     Then, only when it worked: lines for your username into our file above, which'
        Write-Host "                     hold while the certificate is valid (16 hours), and telimatic-login.cmd with its .ps1 into"
        Write-Host "                     $(if ($onWindows) { Get-TelimaticStepHome } else { 'the step folder' }). Then ssh in a terminal opens the"
        Write-Host '                     browser by itself when the certificate has ended.'
    }
    if ($onWindows -and -not $SkipLogin) {
        switch (Get-TelimaticAgentState) {
            'start'   { Write-Host "                     ssh-agent service: off; $(if (Test-TelimaticElevated) { 'turn it on (Automatic) and start it.' } else { 'only an Administrator can turn it on; the script prints the command.' })" }
            'missing' { Write-Host '                     OpenSSH client: not installed; the script prints the Administrator command.' }
            default   { Write-Host '                     SSH agent: ready.' }
        }
    }
    Write-Host ''
}

function Test-TelimaticInteractive {
    try { return ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) } catch { return $false }
}

function Invoke-TelimaticSetup {
    param([switch]$Uninstall, [switch]$Show, [switch]$CaOnly, [switch]$Step, [switch]$NoLogin,
          [string]$Email = '', [string]$User = '', [string]$Server = '', [switch]$Yes)
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'   # Windows PowerShell 5.1's download progress bar is very slow

    $mode = 'install'
    if ($Step)      { $mode = 'step' }
    if ($CaOnly)    { $mode = 'ca-only' }
    if ($Show)      { $mode = 'show' }
    if ($Uninstall) { $mode = 'uninstall' }

    $cert = Get-TelimaticCert
    $onWindows = Test-TelimaticOnWindows
    $location = if (Test-TelimaticElevated) { 'LocalMachine' } else { 'CurrentUser' }
    if ($location -eq 'LocalMachine' -and -not $Show) {
        Write-Host "NOTE: this window runs as Administrator, as the account $env:USERNAME. step, its settings and the"
        Write-Host '      SSH certificate go to THAT account. If it is not your own, stop (Ctrl-C) and run the script'
        Write-Host '      in a normal PowerShell; run only the ssh-agent command it prints as Administrator.'
        Write-Host ''
    }
    $User = $User.Trim()
    Test-TelimaticLoginInput $User
    if ($Server -and $Server -notmatch '\A[A-Za-z0-9][A-Za-z0-9.-]*\z') { Stop-TelimaticSetup "'$Server' is not a server name." }
    if ($Server -and ($NoLogin -or $CaOnly)) { Stop-TelimaticSetup '-Server works only with a sign-in.' }
    if ($Email) { Write-Host 'NOTE: -Email is not needed any more: you choose your Google account in the browser.'; Write-Host '' }

    if ($mode -eq 'show') {
        Write-TelimaticPlan $cert $mode $location (Find-TelimaticStep) ([bool]$NoLogin)
        Write-Host '-Show: nothing was changed.'
        return
    }
    if (-not $onWindows) {
        Stop-TelimaticSetup 'this script changes WINDOWS settings and cannot do anything on this operating system. Use telimatic-setup.sh instead: it covers macOS and Linux. (-Show works here.)'
    }
    if ($mode -eq 'uninstall') {
        Uninstall-TelimaticCa $cert $location
        Uninstall-TelimaticLoginCmd
        $exe = Find-TelimaticStep
        if ($exe) {
            Remove-TelimaticStepConfig (Get-TelimaticStepFiles ((& $exe path) | Select-Object -First 1))
            if ($exe -eq (Join-Path (Get-TelimaticStepHome) 'step.exe')) {
                Write-Host "NOTE: step itself stays at $exe. To remove it too, delete $(Get-TelimaticStepHome) and take it off your user PATH."
            }
        }
        Uninstall-TelimaticHostCa (Get-TelimaticKnownHostsPath)
        Uninstall-TelimaticSshConfig (Get-TelimaticSshConfigPath)
        return
    }

    $skipLogin = [bool]$NoLogin -or $mode -eq 'ca-only'
    $stepExe = ''
    if ($mode -ne 'ca-only') { $stepExe = Find-TelimaticStep }
    Write-TelimaticPlan $cert $mode $location $stepExe $skipLogin
    if (-not $Yes -and (Test-TelimaticInteractive)) {
        [void](Read-Host 'Press Enter to go on, or Ctrl-C to stop')
        Write-Host ''
    }

    if ($mode -ne 'step') {
        Install-TelimaticCa $cert $location
        # Here, not at the end: the last thing on the screen is how to log in.
        Write-Host 'Firefox keeps its own trust store and ignores Windows. Set'
        Write-Host 'security.enterprise_roots.enabled to true in about:config, or import the'
        Write-Host 'certificate under Settings -> Privacy & Security -> Certificates -> Authorities.'
        Write-Host ''
    }
    $loginOk = $true
    if ($mode -ne 'ca-only') {
        if ($stepExe) { Write-Host "step: using $stepExe ($(Get-TelimaticStepVersionLine $stepExe))." }
        else { $stepExe = Install-TelimaticStep }
        if ($stepExe -eq (Join-Path (Get-TelimaticStepHome) 'step.exe')) { Set-TelimaticStepPath (Get-TelimaticStepHome) }
        $files = Get-TelimaticStepFiles ((& $stepExe path) | Select-Object -First 1)
        $config = Set-TelimaticStepConfig $files
        [void](Install-TelimaticHostCa (Get-TelimaticKnownHostsPath))
        # The username of an earlier run.
        if (-not $User) { $User = Get-TelimaticSshConfigUser (Get-TelimaticSshConfigPath) }
        [void](Install-TelimaticSshConfig (Get-TelimaticSshConfigPath))
        if (-not $skipLogin) {
            if ($config -eq 'other') {
                Write-Host 'Sign-in: skipped, because step''s settings point at another CA. With WARP on, run:'
                Write-Host "  $(Get-TelimaticLoginCommand $User) --ca-url $TelimaticStepCaUrl --root `"$($files.Root)`""
            } else {
                $loginOk = Invoke-TelimaticLogin $stepExe $User $Server
            }
        }
    }
    if (-not $loginOk) { Stop-TelimaticSetup 'the sign-in did not complete; the lines above say what to do.' }
}

Invoke-TelimaticSetup @PSBoundParameters
} @args
