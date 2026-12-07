#Requires -Version 5.1
<#
    Tests for pq-github-ssh.ps1. No network and no changes outside a temp dir.

    Run: pwsh -NoProfile -File test/run.ps1
#>

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'pq-github-ssh.ps1'
$pwshExe = (Get-Process -Id $PID).Path

$script:Passed = 0
$script:Failed = 0

function Assert-Equal {
    param([string]$Name, $Expected, $Actual)
    if ("$Expected" -eq "$Actual") {
        $script:Passed++
        Write-Host "ok   $Name"
    }
    else {
        $script:Failed++
        Write-Host "FAIL $Name" -ForegroundColor Red
        Write-Host "     expected [$Expected], got [$Actual]" -ForegroundColor Red
    }
}

function Assert-Contains {
    param([string]$Name, [string]$Needle, [string]$Haystack)
    if ($Haystack -like "*$Needle*") {
        $script:Passed++
        Write-Host "ok   $Name"
    }
    else {
        $script:Failed++
        Write-Host "FAIL $Name (missing [$Needle])" -ForegroundColor Red
    }
}

function Assert-NotContains {
    param([string]$Name, [string]$Needle, [string]$Haystack)
    if ($Haystack -like "*$Needle*") {
        $script:Failed++
        Write-Host "FAIL $Name (unexpected [$Needle])" -ForegroundColor Red
    }
    else {
        $script:Passed++
        Write-Host "ok   $Name"
    }
}

function Assert-True {
    param([string]$Name, $Condition)
    if ($Condition) {
        $script:Passed++
        Write-Host "ok   $Name"
    }
    else {
        $script:Failed++
        Write-Host "FAIL $Name" -ForegroundColor Red
    }
}

function Invoke-Cli {
    param([string[]]$CliArgs)
    $output = & $pwshExe -NoProfile -File $scriptPath @CliArgs 2>&1 | Out-String
    return [pscustomobject]@{ Output = $output; ExitCode = $LASTEXITCODE }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('pq-tests-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    # Load only the functions: dot-sourcing skips the entry point.
    . $scriptPath

    # -----------------------------------------------------------------------
    # ssh -vv parsing
    # -----------------------------------------------------------------------
    $log = @'
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: Offering public key: C:\\Users\\u\\.ssh\\id_ecdsa_github ECDSA SHA256:abc explicit
debug1: Server accepts key: C:\\Users\\u\\.ssh\\id_ecdsa_github ECDSA SHA256:abc explicit
Authenticated to github.com ([140.82.121.3]:22) using "publickey".
'@
    $parsed = ConvertFrom-SshLog -Log $log
    Assert-Equal 'parses negotiated kex' 'mlkem768x25519-sha256' $parsed.NegKex
    Assert-Contains 'parses server kex' 'sntrup761x25519-sha512' $parsed.ServerKex
    Assert-Equal 'parses accepted type' 'ECDSA' $parsed.AcceptedType
    Assert-Equal 'unescapes a Windows key path' 'C:\Users\u\.ssh\id_ecdsa_github' $parsed.AcceptedKey
    Assert-True 'detects authentication' $parsed.Authed

    $denied = ConvertFrom-SshLog -Log @'
debug1: kex: algorithm: curve25519-sha256
git@github.com: Permission denied (publickey).
'@
    Assert-True 'detects rejected authentication' $denied.Denied
    Assert-Equal 'keeps non-PQ kex' 'curve25519-sha256' $denied.NegKex

    Assert-True 'ECDSA-384 passes' (Test-AuthRule -KeyType 'ECDSA' -KeyBits 384)
    Assert-True 'RSA-3072 passes' (Test-AuthRule -KeyType 'RSA' -KeyBits 3072)
    Assert-True 'RSA-2048 fails' (-not (Test-AuthRule -KeyType 'RSA' -KeyBits 2048))
    Assert-True 'Ed25519 fails' (-not (Test-AuthRule -KeyType 'ED25519' -KeyBits 256))

    # -----------------------------------------------------------------------
    # KEX selection
    # -----------------------------------------------------------------------
    $local = @('curve25519-sha256', 'sntrup761x25519-sha512@openssh.com', 'mlkem768x25519-sha256')
    Assert-Equal 'selects PQ algorithms in preference order' `
        'mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com' `
        (Select-KexAlgorithms -Local $local)
    Assert-True 'returns nothing without PQ support' `
        ($null -eq (Select-KexAlgorithms -Local @('curve25519-sha256', 'ecdh-sha2-nistp256')))

    # -----------------------------------------------------------------------
    # ssh_config rendering
    # -----------------------------------------------------------------------
    $new = Update-SshConfigText -Text '' -TargetHost 'github.com' -Kex 'mlkem768x25519-sha256' -IdentityFile 'C:/Users/u/.ssh/k'
    Assert-Contains 'creates a Host block' 'Host github.com' $new
    Assert-Contains 'writes KexAlgorithms' 'KexAlgorithms mlkem768x25519-sha256' $new
    Assert-Contains 'writes IdentityFile' 'IdentityFile C:/Users/u/.ssh/k' $new
    Assert-Contains 'writes IdentitiesOnly' 'IdentitiesOnly yes' $new

    $input = @'
Host *
  AddKeysToAgent yes
  KexAlgorithms curve25519-sha256

Host github.com
  HostName ssh.github.com
  Port 443
  KexAlgorithms sntrup761x25519-sha512@openssh.com
  IdentityFile ~/.ssh/old_ed25519
  IdentitiesOnly no
  User git

Host gitlab.com
  IdentityFile ~/.ssh/gitlab
'@
    $edited = Update-SshConfigText -Text $input -TargetHost 'github.com' -Kex 'mlkem768x25519-sha256' -IdentityFile 'C:/Users/u/.ssh/new'
    Assert-Contains 'keeps HostName' 'HostName ssh.github.com' $edited
    Assert-Contains 'keeps Port' 'Port 443' $edited
    Assert-Contains 'keeps User' 'User git' $edited
    Assert-Contains 'keeps other hosts' 'Host gitlab.com' $edited
    Assert-Contains 'keeps other IdentityFile' 'IdentityFile ~/.ssh/gitlab' $edited
    Assert-Contains 'uses the new key' 'IdentityFile C:/Users/u/.ssh/new' $edited
    Assert-NotContains 'drops the old key' 'old_ed25519' $edited
    Assert-Contains 'leaves global KexAlgorithms' 'KexAlgorithms curve25519-sha256' $edited
    Assert-Equal 'sets IdentitiesOnly once' 1 ([regex]::Matches($edited, '(?m)^\s*IdentitiesOnly yes\s*$').Count)

    $again = Update-SshConfigText -Text $edited -TargetHost 'github.com' -Kex 'mlkem768x25519-sha256' -IdentityFile 'C:/Users/u/.ssh/new'
    Assert-Equal 'rendering is idempotent' $edited $again

    $appended = Update-SshConfigText -Text "Host *`n  Compression yes`n" -TargetHost 'github.com' -Kex 'k' -IdentityFile 'i'
    Assert-Contains 'appends a block when missing' 'Host github.com' $appended
    Assert-Contains 'keeps existing global block' 'Compression yes' $appended

    Assert-Equal 'host lookup uses the right block' 'sntrup761x25519-sha512@openssh.com' `
        (Get-ConfigValueForHost -Text $input -TargetHost 'github.com' -KeyName 'KexAlgorithms')
    Assert-Equal 'counts host blocks' 1 (Get-CountHostBlocks -Text $input -TargetHost 'github.com')

    # -----------------------------------------------------------------------
    # CLI: key generation
    # -----------------------------------------------------------------------
    $sshDir = Join-Path $tmp 'ssh'
    $gitConfig = Join-Path $tmp 'gitconfig'
    $keygen = (Get-Command ssh-keygen -ErrorAction SilentlyContinue).Source

    $r = Invoke-Cli @('key', '-SshDir', $sshDir, '-NoAgent', '-Yes')
    Assert-Equal 'key command exits 0' 0 $r.ExitCode
    Assert-True 'creates the private key' (Test-Path (Join-Path $sshDir 'id_ecdsa_github'))
    Assert-True 'creates the public key' (Test-Path (Join-Path $sshDir 'id_ecdsa_github.pub'))
    $bits = (& $keygen -lf (Join-Path $sshDir 'id_ecdsa_github.pub') 2>$null | Out-String).Trim().Split(' ')[0]
    Assert-Equal 'generates ECDSA P-384' '384' $bits

    $first = (& $keygen -lf (Join-Path $sshDir 'id_ecdsa_github.pub') 2>$null | Out-String)
    $r = Invoke-Cli @('key', '-SshDir', $sshDir, '-NoAgent', '-Yes')
    $second = (& $keygen -lf (Join-Path $sshDir 'id_ecdsa_github.pub') 2>$null | Out-String)
    Assert-Equal 'keeps an existing key untouched' $first $second

    $r = Invoke-Cli @('key', '-SshDir', $sshDir, '-NoAgent', '-Yes', '-Force')
    Assert-Equal 'backs up the old key on -Force' 1 `
        (@(Get-ChildItem $sshDir -Filter 'id_ecdsa_github.pq-backup*' -ErrorAction SilentlyContinue).Count)

    # -----------------------------------------------------------------------
    # CLI: signing
    # -----------------------------------------------------------------------
    $r = Invoke-Cli @('sign', '-SshDir', $sshDir, '-GitConfig', $gitConfig, '-Signing', 'enable')
    Assert-Equal 'sign exits 0' 0 $r.ExitCode
    Assert-Equal 'sets gpg.format' 'ssh' (& git config --file $gitConfig --get gpg.format)
    Assert-Equal 'sets commit.gpgsign' 'true' (& git config --file $gitConfig --get commit.gpgsign)
    $expectedSigningKey = ((Join-Path $sshDir 'id_ecdsa_github') -replace '\\', '/')
    Assert-Equal 'sets user.signingkey' $expectedSigningKey (& git config --file $gitConfig --get user.signingkey)

    # -----------------------------------------------------------------------
    # CLI: kex, dry run, fix (depends on the local ssh having PQ support)
    # -----------------------------------------------------------------------
    $sshCmd = (Get-Command ssh -ErrorAction SilentlyContinue).Source
    $localKex = @(& $sshCmd -Q kex 2>$null)
    $hasPq = @($localKex | Where-Object { $_ -match '^(mlkem|sntrup)' }).Count -gt 0
    $sshOverride = @()
    if (-not $hasPq) {
        # Git for Windows ships a newer OpenSSH than Windows itself.
        $gitSsh = 'C:\Program Files\Git\usr\bin\ssh.exe'
        if (Test-Path $gitSsh) {
            $gitKex = @(& $gitSsh -Q kex 2>$null)
            if (@($gitKex | Where-Object { $_ -match '^(mlkem|sntrup)' }).Count -gt 0) {
                $hasPq = $true
                $sshOverride = @('-SshPath', $gitSsh, '-SshKeygenPath', (Join-Path (Split-Path $gitSsh) 'ssh-keygen.exe'))
            }
        }
    }

    $kexDir = Join-Path $tmp 'kex'
    $r = Invoke-Cli (@('kex', '-SshDir', $kexDir, '-Offline', '-Yes') + $sshOverride)
    if ($hasPq) {
        Assert-Equal 'kex exits 0 with PQ support' 0 $r.ExitCode
        Assert-Contains 'kex writes KexAlgorithms' 'KexAlgorithms' (Get-Content (Join-Path $kexDir 'config') -Raw)
    }
    else {
        Assert-Equal 'kex exits 2 without PQ support' 2 $r.ExitCode
        Assert-True 'kex writes no config without PQ support' (-not (Test-Path (Join-Path $kexDir 'config')))
    }

    $dryDir = Join-Path $tmp 'dry'
    $r = Invoke-Cli @('fix', '-SshDir', $dryDir, '-GitConfig', (Join-Path $dryDir 'gitconfig'), '-NoAgent', '-Yes', '-DryRun', '-Offline')
    Assert-True 'dry run writes no key' (-not (Test-Path (Join-Path $dryDir 'id_ecdsa_github')))
    Assert-True 'dry run writes no config' (-not (Test-Path (Join-Path $dryDir 'config')))
    Assert-True 'dry run writes no git config' (-not (Test-Path (Join-Path $dryDir 'gitconfig')))

    if ($hasPq) {
        $fixDir = Join-Path $tmp 'fix'
        $r = Invoke-Cli (@('fix', '-SshDir', $fixDir, '-GitConfig', (Join-Path $fixDir 'gitconfig'), '-NoAgent', '-Yes', '-Offline', '-Signing', 'enable') + $sshOverride)
        Assert-Equal 'fix exits 0 offline' 0 $r.ExitCode
        $config = Get-Content (Join-Path $fixDir 'config') -Raw
        Assert-Contains 'fix pins a PQ KEX' 'KexAlgorithms' $config
        Assert-Contains 'fix sets IdentityFile' 'IdentityFile' $config
        Assert-Contains 'fix sets IdentitiesOnly' 'IdentitiesOnly yes' $config

        $before = Get-Content (Join-Path $fixDir 'config') -Raw
        $r = Invoke-Cli (@('fix', '-SshDir', $fixDir, '-GitConfig', (Join-Path $fixDir 'gitconfig'), '-NoAgent', '-Yes', '-Offline', '-Signing', 'enable') + $sshOverride)
        Assert-Equal 'second fix is a no-op' $before (Get-Content (Join-Path $fixDir 'config') -Raw)

        $r = Invoke-Cli (@('audit', '-SshDir', $fixDir, '-GitConfig', (Join-Path $fixDir 'gitconfig'), '-Offline') + $sshOverride)
        Assert-Equal 'audit passes a hardened offline config' 0 $r.ExitCode

        $r = Invoke-Cli (@('print-config', '-SshDir', $fixDir, '-Offline') + $sshOverride)
        Assert-Equal 'print-config exits 0' 0 $r.ExitCode
        Assert-Contains 'print-config shows the host' 'Host github.com' $r.Output
    }

    $r = Invoke-Cli @('validate', '-Offline')
    Assert-Equal 'validate refuses to run offline' 2 $r.ExitCode

    $r = Invoke-Cli @('bogus')
    Assert-Equal 'unknown command exits 2' 2 $r.ExitCode

    Write-Host ''
    Write-Host "$($script:Passed) passed, $($script:Failed) failed"
}
finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:Failed -gt 0) { exit 1 }
exit 0
