#Requires -Version 5.1
<#
.SYNOPSIS
    Post-quantum hardening for GitHub SSH on Windows.

.DESCRIPTION
    Implements the checklist from
      https://bauer.codes/post/2026/12/post-quantum-github-ssh/

    for the two SSH attack points that matter here:

      1. key exchange   - pin a hybrid post-quantum KEX (ML-KEM / sntrup)
      2. authentication - replace Ed25519 with ECDSA P-384 (or RSA >= 3072)

    and, optionally, switch git commit signing to the same SSH key.

    The KEX list written to the ssh config is computed from `ssh -Q kex` and
    verified against the server, so a client that does not support an
    algorithm is never configured into a broken state.

    NOTE: Windows' built-in OpenSSH (C:\Windows\System32\OpenSSH) is often too
    old for post-quantum KEX. If this script says so, point -SshPath at Git for
    Windows' ssh (C:\Program Files\Git\usr\bin\ssh.exe, OpenSSH 10.x) or use
    the bash script inside WSL.

.PARAMETER Command
    audit | fix | kex | key | sign | validate | print-config

.EXAMPLE
    .\pq-github-ssh.ps1 audit

.EXAMPLE
    .\pq-github-ssh.ps1 fix -Register

.EXAMPLE
    .\pq-github-ssh.ps1 fix -SshPath 'C:\Program Files\Git\usr\bin\ssh.exe' -Offline -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = 'help',

    [string]$Key = '',
    [ValidateSet('ecdsa', 'rsa')]
    [string]$Type = 'ecdsa',
    [int]$Bits = 0,
    [string]$Comment = '',

    [string]$HostName = 'github.com',
    [string]$SshUser = 'git',

    [string]$SshDir = '',
    [string]$GitConfig = '',

    [ValidateSet('auto', 'enable', 'skip')]
    [string]$Signing = 'auto',

    [string]$SshPath = '',
    [string]$SshKeygenPath = '',
    [string]$GitPath = '',

    [switch]$Register,
    [switch]$Offline,
    [switch]$DryRun,
    [switch]$Force,
    [switch]$AskPassphrase,
    [string]$PassphraseFile = '',
    [switch]$NoAgent,
    [switch]$Yes,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
$script:ToolVersion = '1.0.0'
$script:IsDotSourced = ($MyInvocation.InvocationName -eq '.')

# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------

# Preference order. Only names listed by the local client are ever used.
$script:KexPreference = @(
    'mlkem768x25519-sha256'
    'sntrup761x25519-sha512'
    'sntrup761x25519-sha512@openssh.com'
)

# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

function Write-Info {
    param([string]$Message = '')
    Write-Host $Message
}

function Write-Warn {
    param([string]$Message)
    Write-Host "warning: $Message" -ForegroundColor Yellow
}

function Write-Err {
    param([string]$Message)
    Write-Host "error: $Message" -ForegroundColor Red
}

function Write-Heading {
    param([string]$Message)
    Write-Host ''
    Write-Host $Message -ForegroundColor Cyan
}

function Write-Pass {
    param([string]$Message)
    Write-Host "  PASS  $Message" -ForegroundColor Green
}

function Write-Fail {
    param([string]$Message)
    Write-Host "  FAIL  $Message" -ForegroundColor Red
}

function Write-Note {
    param([string]$Message)
    Write-Host "  note  $Message" -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

function Get-HomeDirectory {
    if ($env:USERPROFILE) { return $env:USERPROFILE }
    if ($HOME) { return $HOME }
    throw 'cannot determine the home directory'
}

function Get-AbsolutePath {
    param([string]$Path)
    if ($Path -match '^[A-Za-z]:[\\/]' -or $Path.StartsWith('\\')) { return $Path }
    return [IO.Path]::GetFullPath($Path)
}

function Assert-Settings {
    if (-not $SshDir) {
        $script:SshDir = Join-Path (Get-HomeDirectory) '.ssh'
    }
    if (-not $GitConfig) {
        $script:GitConfig = Join-Path (Get-HomeDirectory) '.gitconfig'
    }
    $script:SshDir = Get-AbsolutePath $script:SshDir

    $script:Bits = Get-EffectiveBits
    if ($Type -eq 'ecdsa' -and ($script:Bits -notin @(256, 384, 521))) {
        throw "invalid ECDSA size: $($script:Bits) (use 256, 384 or 521)"
    }
    if ($Type -eq 'rsa' -and $script:Bits -lt 3072) {
        throw "RSA keys below 3072 bits are not accepted"
    }

    if (-not $Comment) {
        $user = if ($env:USERNAME) { $env:USERNAME } else { 'user' }
        $machine = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'host' }
        $script:Comment = "$user@$machine-pq"
    }

    if (-not $SshPath) {
        $cmd = Get-Command ssh -ErrorAction SilentlyContinue
        if ($cmd) { $script:SshPath = $cmd.Source }
    }
    if (-not $script:SshPath -or -not (Test-Path -LiteralPath $script:SshPath)) {
        throw 'ssh.exe not found; pass -SshPath or install OpenSSH'
    }

    if (-not $SshKeygenPath) {
        $cmd = Get-Command ssh-keygen -ErrorAction SilentlyContinue
        if ($cmd) { $script:SshKeygenPath = $cmd.Source }
    }
    if (-not $script:SshKeygenPath -or -not (Test-Path -LiteralPath $script:SshKeygenPath)) {
        throw 'ssh-keygen.exe not found; pass -SshKeygenPath'
    }

    if (-not $GitPath) {
        $cmd = Get-Command git -ErrorAction SilentlyContinue
        if ($cmd) { $script:GitPath = $cmd.Source }
    }
}

function Get-EffectiveBits {
    if ($Bits -gt 0) { return $Bits }
    if ($Type -eq 'rsa') { return 3072 }
    return 384
}

function Get-KeyTag {
    if ($HostName -eq 'github.com') { return 'github' }
    return ($HostName -replace '[^A-Za-z0-9._-]', '-')
}

function Get-KeyPath {
    if ($Key) { return (Get-AbsolutePath $Key) }
    return (Join-Path $SshDir ("id_{0}_{1}" -f $Type, (Get-KeyTag)))
}

function Get-KeyPathForConfig {
    return ((Get-KeyPath) -replace '\\', '/')
}

function Get-ConfigPath {
    return (Join-Path $SshDir 'config')
}

# ---------------------------------------------------------------------------
# pure ssh_config helpers (covered by tests)
# ---------------------------------------------------------------------------

function Split-TextLines {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $lines = $Text -split "`r?`n"
    if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') {
        $lines = $lines[0..($lines.Count - 2)]
    }
    return $lines
}

function Test-HostPattern {
    param([string]$Line, [string]$TargetHost)
    $rest = $Line -replace '^\s*(?i:Host)\s+', ''
    foreach ($pattern in ($rest -split '\s+')) {
        if ($pattern -ieq $TargetHost) { return $true }
    }
    return $false
}

function Add-ManagedBlock {
    param(
        [System.Collections.Generic.List[string]]$Out,
        [string]$Header,
        [string[]]$Body,
        [string]$Kex,
        [string]$IdentityFile
    )
    $Out.Add($Header)
    $indent = '    '
    foreach ($line in $Body) {
        if ($line -match '^[ \t]+[^ \t#]') {
            $indent = [regex]::Match($line, '^[ \t]+').Value
            break
        }
    }
    if ($Kex) { $Out.Add($indent + 'KexAlgorithms ' + $Kex) }
    if ($IdentityFile) { $Out.Add($indent + 'IdentityFile ' + $IdentityFile) }
    $Out.Add($indent + 'IdentitiesOnly yes')
    foreach ($line in $Body) {
        if ($line -match '^\s*(?i:KexAlgorithms|IdentityFile|IdentitiesOnly)\s') { continue }
        $Out.Add($line)
    }
}

function Update-SshConfigText {
    <#
        Returns the edited ssh_config text. The first matching Host block is
        edited in place; other directives and other hosts are preserved.
    #>
    param(
        [AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][string]$TargetHost,
        [AllowEmptyString()][string]$Kex = '',
        [AllowEmptyString()][string]$IdentityFile = ''
    )

    $newline = "`n"
    if ($Text.Contains("`r`n")) { $newline = "`r`n" }

    $lines = Split-TextLines $Text
    $out = New-Object 'System.Collections.Generic.List[string]'
    $buffer = New-Object 'System.Collections.Generic.List[string]'
    $inBlock = $false
    $found = $false
    $header = ''

    foreach ($line in $lines) {
        if ($line -match '^\s*(?i:Host)\s') {
            if ($inBlock) {
                Add-ManagedBlock -Out $out -Header $header -Body $buffer.ToArray() `
                    -Kex $Kex -IdentityFile $IdentityFile
                $buffer.Clear()
                $inBlock = $false
            }
            if (-not $found -and (Test-HostPattern -Line $line -TargetHost $TargetHost)) {
                $found = $true
                $inBlock = $true
                $header = $line
            }
            else {
                $out.Add($line)
            }
            continue
        }

        if ($line -match '^\s*(?i:Match)\s') {
            if ($inBlock) {
                Add-ManagedBlock -Out $out -Header $header -Body $buffer.ToArray() `
                    -Kex $Kex -IdentityFile $IdentityFile
                $buffer.Clear()
                $inBlock = $false
            }
            $out.Add($line)
            continue
        }

        if ($inBlock) { $buffer.Add($line) } else { $out.Add($line) }
    }

    if ($inBlock) {
        Add-ManagedBlock -Out $out -Header $header -Body $buffer.ToArray() `
            -Kex $Kex -IdentityFile $IdentityFile
    }

    if (-not $found) {
        if ($out.Count -gt 0) { $out.Add('') }
        $out.Add("# Post-quantum SSH for $TargetHost (managed by pq-github-ssh)")
        $out.Add("Host $TargetHost")
        if ($Kex) { $out.Add('    KexAlgorithms ' + $Kex) }
        if ($IdentityFile) { $out.Add('    IdentityFile ' + $IdentityFile) }
        $out.Add('    IdentitiesOnly yes')
    }

    return (($out -join $newline) + $newline)
}

function Get-ConfigValueForHost {
    param(
        [AllowEmptyString()][string]$Text,
        [Parameter(Mandatory)][string]$TargetHost,
        [Parameter(Mandatory)][string]$KeyName
    )
    $inBlock = $false
    $found = $false
    foreach ($line in (Split-TextLines $Text)) {
        if ($line -match '^\s*(?i:Host)\s') {
            $inBlock = (-not $found -and (Test-HostPattern -Line $line -TargetHost $TargetHost))
            if ($inBlock) { $found = $true }
            continue
        }
        if ($line -match '^\s*(?i:Match)\s') { $inBlock = $false; continue }
        if ($inBlock -and $line -match "^\s*(?i:$([regex]::Escape($KeyName)))\s+(.+)") {
            return $Matches[1].Trim()
        }
    }
    return ''
}

function Get-CountHostBlocks {
    param([AllowEmptyString()][string]$Text, [Parameter(Mandatory)][string]$TargetHost)
    $count = 0
    foreach ($line in (Split-TextLines $Text)) {
        if ($line -match '^\s*(?i:Host)\s' -and (Test-HostPattern -Line $line -TargetHost $TargetHost)) {
            $count++
        }
    }
    return $count
}

# ---------------------------------------------------------------------------
# ssh debug-log parsing (pure; covered by tests)
# ---------------------------------------------------------------------------

function ConvertFrom-SshLog {
    param([AllowEmptyString()][string]$Log)
    $result = [pscustomobject]@{
        NegKex       = ''
        ServerKex    = ''
        AcceptedKey  = ''
        AcceptedType = ''
        AcceptedFp   = ''
        Authed       = $false
        Denied       = $false
        KexFail      = $false
        HostkeyFail  = $false
    }
    foreach ($line in ($Log -split "`r?`n")) {
        if (-not $result.ServerKex -and $line -match 'KEX algorithms:\s*(.+?)\s*$') {
            $result.ServerKex = $Matches[1]
        }
        if (-not $result.NegKex -and $line -match 'kex: algorithm:\s*(\S+)') {
            $result.NegKex = $Matches[1]
        }
        if (-not $result.AcceptedKey -and $line -match 'Server accepts key:\s*(\S+)\s+(\S+)\s+(\S+)') {
            # Windows ssh escapes backslashes in debug output.
            $result.AcceptedKey = $Matches[1].Replace('\\', '\')
            $result.AcceptedType = $Matches[2]
            $result.AcceptedFp = $Matches[3]
        }
        if ($line -match 'Authenticated to') { $result.Authed = $true }
        if ($line -match 'Permission denied') { $result.Denied = $true }
        if ($line -match 'no matching key exchange method') { $result.KexFail = $true }
        if ($line -match 'Host key verification failed') { $result.HostkeyFail = $true }
    }
    return $result
}

# ---------------------------------------------------------------------------
# keys
# ---------------------------------------------------------------------------

function Get-KeyInfo {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $line = & $script:SshKeygenPath -lf $Path 2>$null | Select-Object -First 1
    if (-not $line) { return $null }
    $parts = $line.Trim() -split '\s+'
    $type = $parts[$parts.Count - 1].Trim('(', ')')
    return [pscustomobject]@{
        Bits        = [int]$parts[0]
        Fingerprint = $parts[1]
        Type        = $type
        Description = $line
    }
}

function Test-AuthRule {
    param([string]$KeyType, [int]$KeyBits)
    switch ($KeyType.ToUpperInvariant()) {
        'ECDSA' { return ($KeyBits -ge 384) }
        'RSA' { return ($KeyBits -ge 3072) }
        default { return $false }
    }
}

function Backup-File {
    param([string]$Path)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backup = "$Path.pq-backup.$stamp.$PID"
    Copy-Item -LiteralPath $Path -Destination $backup -Force
    return $backup
}

function Confirm-Action {
    param([string]$Question)
    if ($Yes) { return $true }
    if (-not [Environment]::UserInteractive) { return $true }
    $answer = Read-Host "$Question [y/N]"
    return ($answer -match '^(?i)y')
}

function New-PqKey {
    $keyPath = Get-KeyPath
    $pubPath = "$keyPath.pub"

    if (Test-Path -LiteralPath $keyPath) {
        $info = Get-KeyInfo -Path $pubPath
        if (-not $info) { $info = Get-KeyInfo -Path $keyPath }

        if ($Force) {
            if (-not (Confirm-Action "Replace existing key $keyPath (a backup is kept)?")) {
                Write-Info 'keeping existing key'
                return
            }
            $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
            foreach ($file in @($keyPath, $pubPath)) {
                if (Test-Path -LiteralPath $file) {
                    Move-Item -LiteralPath $file -Destination "$file.pq-backup.$stamp.$PID"
                }
            }
            Write-Info "moved existing key aside (.pq-backup.$stamp.$PID)"
        }
        else {
            Write-Info "using existing key: $keyPath"
            if ($info -and $info.Type -eq 'ED25519') {
                Write-Warn 'this is an Ed25519 key; it does not meet the P-384 / RSA-3072 goal'
                Write-Warn 're-run with -Force to replace it (the old key is backed up)'
            }
            elseif ($info -and $info.Type -eq 'ECDSA' -and $info.Bits -lt 384) {
                Write-Warn "this ECDSA key is only $($info.Bits) bits; P-384 or larger is recommended"
            }
            return
        }
    }

    $pass = ''
    if ($AskPassphrase) {
        $secure = Read-Host -AsSecureString 'Passphrase for the new key (empty for none)'
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    elseif ($PassphraseFile) {
        if (-not (Test-Path -LiteralPath $PassphraseFile)) {
            throw "cannot read $PassphraseFile"
        }
        $pass = Get-Content -LiteralPath $PassphraseFile -TotalCount 1
    }
    else {
        Write-Warn 'generating a key without a passphrase (use -AskPassphrase to set one)'
    }

    if ($DryRun) {
        Write-Info ('would run: ssh-keygen -q -t {0} -b {1} -f {2}' -f $Type, $Bits, $keyPath)
        return
    }

    if (-not (Test-Path -LiteralPath $SshDir)) {
        New-Item -ItemType Directory -Path $SshDir -Force | Out-Null
    }

    & $script:SshKeygenPath -q -t $Type -b $script:Bits -C $script:Comment -f $keyPath -N $pass
    if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen failed' }

    Write-Info "generated $Type-$script:Bits key: $keyPath"
    Get-KeyInfo -Path $pubPath | ForEach-Object { Write-Info ('  ' + $_.Description) }
}

function Add-KeyToAgent {
    param([string]$KeyPath)
    if ($NoAgent) { return }
    if ($DryRun) { Write-Note "would add $KeyPath to ssh-agent"; return }

    $add = Get-Command ssh-add -ErrorAction SilentlyContinue
    if (-not $add) { return }

    & $add.Source -l *> $null
    if ($LASTEXITCODE -eq 2) {
        Write-Note 'no ssh-agent available; skipping ssh-add'
        Write-Note 'Windows: set the ssh-agent service to Automatic and start it'
        return
    }

    & $add.Source $KeyPath *> $null
    if ($LASTEXITCODE -eq 0) {
        Write-Info "added $KeyPath to ssh-agent"
    }
    else {
        Write-Warn 'could not add the key to ssh-agent (wrong passphrase, or agent not usable)'
    }
    Write-Note 'remove stale keys from your agent yourself with: ssh-add -D'
}

function Show-ManualRegistration {
    param([string]$KeyPath)
    Write-Info ''
    Write-Info 'Register the public key at https://github.com/settings/keys'
    Write-Info '  - as an Authentication Key, for git over SSH'
    Write-Info '  - as a Signing Key too, if you use SSH commit signing'
    Write-Info ''
    Get-KeyInfo -Path "$KeyPath.pub" | ForEach-Object { Write-Info ('  ' + $_.Description) }
    $pub = "$KeyPath.pub"
    if (Get-Command Set-Clipboard -ErrorAction SilentlyContinue) {
        try {
            Set-Clipboard -Value (Get-Content -LiteralPath $pub -Raw)
            Write-Info '  (the public key is on your clipboard)'
            return
        }
        catch { }
    }
    Write-Info "  public key: $pub"
}

function Add-GhSshKey {
    param([string]$GhPath, [string]$KeyPath, [string]$KeyType, [string]$Title)
    $out = & $GhPath ssh-key add "$KeyPath.pub" --title $Title --type $KeyType 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Info "registered $KeyType key with GitHub: $Title"
        return $true
    }
    if ("$out" -match 'already in use|already exists|key is already') {
        Write-Info "$KeyType key is already registered with GitHub"
        return $true
    }
    Write-Warn "gh could not add the $KeyType key: $out"
    Write-Warn 'you may need: gh auth refresh -h github.com -s admin:public_key'
    return $false
}

function Register-PublicKey {
    param([string]$KeyPath)
    if (-not $Register) { return }
    if ($Offline) { Write-Warn '-Offline prevents key registration; register it later'; return }
    if ($DryRun) { Write-Note "would register $KeyPath.pub with gh"; return }

    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if (-not $gh) {
        Write-Warn 'gh CLI not found; register the key manually'
        Show-ManualRegistration -KeyPath $KeyPath
        return
    }

    & $gh.Source auth status *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Warn 'gh is not authenticated; register the key manually'
        Show-ManualRegistration -KeyPath $KeyPath
        return
    }

    $title = "pq-github-ssh $Type-$script:Bits $(Get-Date -Format yyyy-MM-dd)"
    if (-not (Add-GhSshKey -GhPath $gh.Source -KeyPath $KeyPath -KeyType 'authentication' -Title $title)) {
        Show-ManualRegistration -KeyPath $KeyPath
        return
    }

    $signingActive = ((Get-GitValue 'gpg.format') -eq 'ssh' -and (Get-GitValue 'commit.gpgsign') -eq 'true')
    if ($script:GitPath -and $signingActive) {
        if (-not (Add-GhSshKey -GhPath $gh.Source -KeyPath $KeyPath -KeyType 'signing' -Title "$title (signing)")) {
            Write-Warn 'add it as a signing key at https://github.com/settings/keys'
        }
    }
    else {
        Write-Note 'SSH commit signing is off; add the key as a signing key if you enable it'
    }
}

# ---------------------------------------------------------------------------
# git signing
# ---------------------------------------------------------------------------

function Get-GitValue {
    param([string]$Name)
    if (-not $script:GitPath) { return '' }
    $value = & $script:GitPath config --file $GitConfig --get $Name 2>$null
    if ($LASTEXITCODE -ne 0) { return '' }
    return ($value | Select-Object -First 1)
}

function Set-GitValue {
    param([string]$Name, [string]$Value)
    if ($DryRun) {
        Write-Note "would set $Name = $Value"
        return
    }
    & $script:GitPath config --file $GitConfig --replace-all $Name $Value
}

function Show-SigningReport {
    $fmt = Get-GitValue 'gpg.format'
    $key = Get-GitValue 'user.signingkey'
    $sign = Get-GitValue 'commit.gpgsign'
    if (-not $fmt) { $fmt = '<unset>' }
    if (-not $key) { $key = '<unset>' }
    if (-not $sign) { $sign = '<unset>' }
    Write-Info ('  {0,-22} {1}' -f 'gpg.format', $fmt)
    Write-Info ('  {0,-22} {1}' -f 'user.signingkey', $key)
    Write-Info ('  {0,-22} {1}' -f 'commit.gpgsign', $sign)
}

function Set-CommitSigning {
    if (-not $script:GitPath) {
        Write-Warn 'git not found; skipping commit signing'
        return
    }
    $keyPath = Get-KeyPath
    $configKeyPath = Get-KeyPathForConfig
    $pub = "$keyPath.pub"
    if (-not (Test-Path -LiteralPath $pub)) {
        Write-Warn "$pub not found; skipping commit signing"
        return
    }

    $format = Get-GitValue 'gpg.format'
    $gpgsign = Get-GitValue 'commit.gpgsign'
    $current = Get-GitValue 'user.signingkey'

    switch ($Signing) {
        'skip' {
            Write-Info 'commit signing: skipped (-Signing skip)'
            return
        }
        'auto' {
            if ($format -ne 'ssh' -or $gpgsign -ne 'true') {
                Write-Info 'commit signing: not enabled for SSH signing; leaving git config alone'
                Write-Info "  (enable it with: .\pq-github-ssh.ps1 sign -Signing enable)"
                return
            }
        }
        'enable' {
            Set-GitValue 'gpg.format' 'ssh'
            Set-GitValue 'commit.gpgsign' 'true'
        }
    }

    if (($current -replace '\\', '/') -eq $configKeyPath) {
        Write-Info "commit signing: already uses $configKeyPath"
        return
    }

    Set-GitValue 'user.signingkey' $configKeyPath
    Write-Info "commit signing: user.signingkey = $configKeyPath"
    if ($Signing -eq 'enable') {
        Write-Info 'commit signing: gpg.format = ssh, commit.gpgsign = true'
        Write-Note 'GitHub must have this key registered to show commits as Verified.'
    }
}

# ---------------------------------------------------------------------------
# ssh probes
# ---------------------------------------------------------------------------

function Get-LocalKex {
    $raw = & $script:SshPath -Q kex 2>$null
    if ($LASTEXITCODE -ne 0) { return @() }
    return @($raw | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
}

function Select-KexAlgorithms {
    param([string[]]$Local)
    $chosen = @()
    foreach ($candidate in $script:KexPreference) {
        if ($Local -contains $candidate) { $chosen += $candidate }
    }
    if ($chosen.Count -eq 0) { return $null }
    return ($chosen -join ',')
}

function Test-KexAlgorithm {
    param([string]$Algorithm)
    $target = "$SshUser@$HostName"
    $out = & $script:SshPath -o "KexAlgorithms=$Algorithm" -o BatchMode=yes `
        -o ConnectTimeout=10 -o ControlPath=none -T $target 2>&1 | Out-String
    if ($out -match 'Host key verification failed') { return 'hostkey' }
    if ($out -match 'no matching key exchange method') { return 'unsupported' }
    if ($out -match 'Permission denied|successfully authenticated|Authenticated to') { return 'ok' }
    return 'network'
}

function Get-VerifiedKex {
    param([string[]]$Candidates)
    $verified = @()
    $network = 0
    foreach ($candidate in $Candidates) {
        switch (Test-KexAlgorithm -Algorithm $candidate) {
            'ok' { $verified += $candidate }
            'hostkey' { return [pscustomobject]@{ Status = 'hostkey'; Kex = '' } }
            'network' { $network++ }
        }
    }
    if ($verified.Count -eq 0) {
        if ($network -gt 0) { return [pscustomobject]@{ Status = 'network'; Kex = '' } }
        return [pscustomobject]@{ Status = 'none'; Kex = '' }
    }
    return [pscustomobject]@{ Status = 'ok'; Kex = ($verified -join ',') }
}

function Get-SshVersion {
    return ((& $script:SshPath -V 2>&1 | Out-String).Trim())
}

function Show-UpgradeAdvice {
    Write-Host -ForegroundColor Yellow @"
This OpenSSH client has no hybrid post-quantum key exchange:
  $(Get-SshVersion)

Neither ML-KEM nor sntrup is listed by 'ssh -Q kex', so there is no safe
KexAlgorithms value to write. You need:
  - OpenSSH 9.9+ for mlkem768x25519-sha256 (recommended), or
  - OpenSSH 9.0+ for sntrup761x25519-sha512@openssh.com

Windows options:
  - Use Git for Windows' ssh, which ships OpenSSH 10.x:
      -SshPath 'C:\Program Files\Git\usr\bin\ssh.exe'
  - Or run pq-github-ssh.sh inside WSL 2 / Git Bash.
  - Windows' own OpenSSH can be updated with:
      winget install Microsoft.OpenSSH.Preview
"@
}

function Get-EffectiveOption {
    param([string]$Name)
    $config = Get-ConfigPath
    if (-not (Test-Path -LiteralPath $config)) { return '' }
    $lines = & $script:SshPath -G -F $config $HostName 2>$null
    foreach ($line in $lines) {
        $parts = $line.Trim() -split '\s+', 2
        if ($parts.Count -eq 2 -and $parts[0] -ieq $Name) { return $parts[1] }
    }
    return ''
}

function Set-SshConfig {
    param([string]$Text)

    $config = Get-ConfigPath
    $dir = Split-Path -Parent $config
    $tmp = "$config.pq-tmp.$PID"

    if (-not (Test-Path -LiteralPath $dir)) {
        if ($DryRun) {
            Write-Info "--- $config (dry run, directory would be created) ---"
            Write-Info $Text
            return
        }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $encoding = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($tmp, $Text, $encoding)

    & $script:SshPath -G -F $tmp $HostName *> $null
    if ($LASTEXITCODE -ne 0) {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "the edited config would not parse; $config was left unchanged"
    }

    if ($DryRun) {
        Write-Info "--- $config (dry run, not written) ---"
        Write-Info $Text
        Write-Info "--- end of $config ---"
        Remove-Item -LiteralPath $tmp -Force
        return
    }

    if (Test-Path -LiteralPath $config) {
        $backup = Backup-File -Path $config
        Write-Info "backed up $config -> $backup"
    }
    Move-Item -LiteralPath $tmp -Destination $config -Force
}

function Invoke-Probe {
    $target = "$SshUser@$HostName"
    $sshArgs = @(
        '-vv'
        '-o', 'BatchMode=yes'
        '-o', 'ConnectTimeout=10'
        '-o', 'ControlPath=none'
        '-T', $target
    )
    return ((& $script:SshPath @sshArgs 2>&1 | Out-String))
}

function Get-KeyBitsFromProbe {
    param([string]$AcceptedKey, [string]$Fingerprint)
    if ($AcceptedKey -and (Test-Path -LiteralPath $AcceptedKey)) {
        $info = Get-KeyInfo -Path $AcceptedKey
        if ($info) { return $info.Bits }
    }
    if ($Fingerprint) {
        foreach ($pub in (Get-ChildItem -Path $SshDir -Filter '*.pub' -ErrorAction SilentlyContinue)) {
            $info = Get-KeyInfo -Path $pub.FullName
            if ($info -and $info.Fingerprint -eq $Fingerprint) { return $info.Bits }
        }
    }
    return $null
}

function Show-HostkeyHint {
    Write-Host -ForegroundColor Yellow @"
ssh does not trust $HostName yet, so the connection was refused. This script
never accepts host keys for you. Run once, verify the fingerprint against
https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
and answer "yes":

  ssh -T $SshUser@$HostName
"@
}

# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

function Invoke-Audit {
    Write-Heading 'OpenSSH'
    Write-Info "  $(Get-SshVersion)"

    Write-Heading 'Key exchange'
    $local = Get-LocalKex
    $localPq = Select-KexAlgorithms -Local $local
    if ($localPq) {
        Write-Info ('  {0,-18} {1}' -f 'local supports', $localPq)
    }
    else {
        Write-Fail 'local OpenSSH has no hybrid post-quantum KEX'
        Show-UpgradeAdvice
    }

    $effKex = Get-EffectiveOption -Name 'kexalgorithms'
    $effFirst = ($effKex -split ',')[0]
    $probe = $null
    $status = 0

    if ($Offline) {
        Write-Note '-Offline: not contacting the server'
        if ($effFirst) {
            Write-Info ('  {0,-18} {1}' -f 'effective', $effKex)
            if ($effFirst -match '^(mlkem|sntrup)') {
                Write-Pass 'configured key exchange starts with a PQ hybrid'
            }
            else {
                Write-Fail "configured key exchange starts with $effFirst"
                $status = 1
            }
        }
        elseif (Test-Path -LiteralPath (Get-ConfigPath)) {
            Write-Fail "this ssh cannot evaluate $(Get-ConfigPath)"
            $status = 1
        }
        else {
            Write-Note "no $(Get-ConfigPath) to inspect"
        }
    }
    else {
        $probe = ConvertFrom-SshLog -Log (Invoke-Probe)
        if ($probe.HostkeyFail) {
            Write-Fail "could not verify the $HostName host key"
            Show-HostkeyHint
            $status = 2
        }
        elseif ($probe.NegKex) {
            Write-Info ('  {0,-18} {1}' -f 'negotiated', $probe.NegKex)
            if ($probe.NegKex -match '^(mlkem|sntrup)') {
                Write-Pass 'key exchange is post-quantum (hybrid)'
            }
            else {
                Write-Fail "key exchange is not post-quantum: $($probe.NegKex)"
                $status = 1
            }
            if ($probe.ServerKex) {
                Write-Info ('  {0,-18} {1}' -f 'server offers', $probe.ServerKex)
            }
        }
        else {
            Write-Fail "no connection to $HostName"
            $status = 2
        }
    }

    if (Test-Path -LiteralPath (Get-ConfigPath)) {
        $text = Get-Content -LiteralPath (Get-ConfigPath) -Raw
        $cfgKex = Get-ConfigValueForHost -Text $text -TargetHost $HostName -KeyName 'KexAlgorithms'
        Write-Info ('  {0,-18} {1}' -f 'config block', $(if ($cfgKex) { $cfgKex } else { '(no KexAlgorithms)' }))
        if ($effKex) { Write-Info ('  {0,-18} {1}' -f 'effective', $effKex) }
        if ($cfgKex -and $effKex -and $cfgKex -ne $effKex) {
            Write-Note "another block (Host * or an Include) overrides $HostName"
        }
    }
    else {
        Write-Info ('  {0,-18} {1}' -f 'config', "$(Get-ConfigPath) does not exist")
    }

    Write-Heading 'Authentication'
    if ($Offline) {
        Write-Note 'not checked (-Offline)'
    }
    elseif ($probe -and $probe.AcceptedType) {
        $bits = Get-KeyBitsFromProbe -AcceptedKey $probe.AcceptedKey -Fingerprint $probe.AcceptedFp
        Write-Info ('  {0,-18} {1}' -f 'key accepted', $probe.AcceptedKey)
        Write-Info ('  {0,-18} {1}' -f 'type', "$($probe.AcceptedType)-$bits")
        if ($bits -and (Test-AuthRule -KeyType $probe.AcceptedType -KeyBits $bits)) {
            Write-Pass 'authentication key meets ECDSA >= 384 or RSA >= 3072'
        }
        else {
            Write-Fail "authentication key is $($probe.AcceptedType)-$bits"
            Write-Note "generate a new key: .\pq-github-ssh.ps1 key"
            $status = 1
        }
    }
    elseif ($probe -and $probe.Denied) {
        Write-Fail 'GitHub rejected every offered key (none of your keys is registered?)'
        Write-Note 'generate and register a key: .\pq-github-ssh.ps1 fix -Register'
        $status = 1
    }
    elseif (-not ($probe -and $probe.HostkeyFail)) {
        Write-Note 'authentication result unknown'
    }

    Write-Heading 'Commit signing'
    if ($script:GitPath) {
        Show-SigningReport
        if ((Get-GitValue 'gpg.format') -eq 'ssh' -and (Get-GitValue 'commit.gpgsign') -eq 'true') {
            Write-Pass 'git is signing commits with SSH'
        }
        else {
            Write-Note 'SSH commit signing is not enabled (optional)'
        }
    }
    else {
        Write-Note 'git not found'
    }

    Write-Heading 'Verdict'
    switch ($status) {
        0 { Write-Pass 'no action needed' }
        1 { Write-Info '  run: .\pq-github-ssh.ps1 fix' }
        default { Write-Info '  could not finish the check (network or host key)' }
    }
    return $status
}

function Invoke-Kex {
    $local = Get-LocalKex
    $base = Select-KexAlgorithms -Local $local
    if (-not $base) {
        Show-UpgradeAdvice
        return 2
    }
    Write-Info "local PQ KEX: $base"

    if ($Offline) {
        $chosen = $base
        Write-Note '-Offline: skipping server verification'
    }
    else {
        $candidates = $base -split ','
        $result = Get-VerifiedKex -Candidates $candidates
        switch ($result.Status) {
            'ok' {
                $chosen = $result.Kex
                Write-Info "verified with $HostName`: $chosen"
            }
            'hostkey' {
                Show-HostkeyHint
                return 2
            }
            'network' {
                Write-Warn "could not reach $HostName to verify the algorithm list"
                Write-Warn "writing the locally supported list; re-run 'validate' later"
                $chosen = $base
            }
            default {
                Write-Err "none of [$base] negotiated with $HostName"
                return 2
            }
        }
    }

    Write-Info "KexAlgorithms: $chosen"

    $config = Get-ConfigPath
    $keyPath = Get-KeyPathForConfig
    if (Test-Path -LiteralPath $config) {
        $old = Get-Content -LiteralPath $config -Raw
        $existingCount = Get-CountHostBlocks -Text $old -TargetHost $HostName
        if ($existingCount -gt 1) {
            Write-Warn "$config has $existingCount 'Host $HostName' blocks; only the first one is used"
        }
        $new = Update-SshConfigText -Text $old -TargetHost $HostName -Kex $chosen -IdentityFile $keyPath
    }
    else {
        $old = ''
        $new = Update-SshConfigText -Text '' -TargetHost $HostName -Kex $chosen -IdentityFile $keyPath
    }

    if ($new -eq $old) {
        Write-Info "ssh config already up to date: $config"
    }
    else {
        Set-SshConfig -Text $new
    }

    if (-not $DryRun) {
        $effective = Get-EffectiveOption -Name 'kexalgorithms'
        Write-Info "effective KexAlgorithms: $effective"
        if ($effective -ne $chosen) {
            Write-Warn 'another ssh_config block wins over this one (first match wins)'
            Write-Warn "check 'Host *' blocks and Include files that set KexAlgorithms"
            return 1
        }
    }

    Write-Info 'key exchange hardened.'
    return 0
}

function Invoke-Key {
    New-PqKey
    if (-not $DryRun) {
        $keyPath = Get-KeyPath
        Add-KeyToAgent -KeyPath $keyPath
        Register-PublicKey -KeyPath $keyPath
    }
    return 0
}

function Invoke-Sign {
    Set-CommitSigning
    return 0
}

function Invoke-Validate {
    if ($Offline) {
        Write-Err 'validate needs a connection (drop -Offline)'
        return 2
    }

    $log = Invoke-Probe
    $probe = ConvertFrom-SshLog -Log $log

    if ($probe.HostkeyFail) {
        Show-HostkeyHint
        return 2
    }
    if ($probe.KexFail -or -not $probe.NegKex) {
        Write-Err 'no post-quantum key exchange was negotiated'
        if ($probe.NegKex) { Write-Err "negotiated: $($probe.NegKex)" }
        Write-Err "run '.\pq-github-ssh.ps1 kex' to pin a supported algorithm"
        return 1
    }
    if ($probe.NegKex -notmatch '^(mlkem|sntrup)') {
        Write-Fail "kex=$($probe.NegKex)"
        Write-Err "key exchange is not post-quantum; run '.\pq-github-ssh.ps1 kex'"
        return 1
    }
    if (-not $probe.AcceptedType) {
        if ($probe.Denied) {
            Write-Fail "kex=$($probe.NegKex) auth=none"
            Write-Err 'GitHub rejected every key; register one at https://github.com/settings/keys'
            return 1
        }
        Write-Fail "kex=$($probe.NegKex) auth=unknown"
        Write-Err 'could not determine which key was accepted'
        return 1
    }

    $bits = Get-KeyBitsFromProbe -AcceptedKey $probe.AcceptedKey -Fingerprint $probe.AcceptedFp
    if ($bits -and (Test-AuthRule -KeyType $probe.AcceptedType -KeyBits $bits)) {
        Write-Pass "kex=$($probe.NegKex) auth=$($probe.AcceptedType)-$bits"
        return 0
    }

    Write-Fail "kex=$($probe.NegKex) auth=$($probe.AcceptedType)-$bits"
    Write-Err 'authentication key is below the ECDSA-384 / RSA-3072 target'
    Write-Err "create and register a new key: .\pq-github-ssh.ps1 fix -Register"
    return 1
}

function Show-PrintConfig {
    $local = Get-LocalKex
    $chosen = Select-KexAlgorithms -Local $local
    if (-not $chosen) {
        Show-UpgradeAdvice
        return 2
    }
    $keyPath = Get-KeyPathForConfig
    Write-Info "# proposed ssh_config block for $HostName"
    Write-Info "# KexAlgorithms: $chosen"
    Write-Info "Host $HostName"
    Write-Info "    KexAlgorithms $chosen"
    Write-Info "    IdentityFile $keyPath"
    Write-Info '    IdentitiesOnly yes'
    return 0
}

function Invoke-Fix {
    Write-Heading '1/4  Key'
    New-PqKey

    Write-Heading '2/4  Key exchange'
    $kexStatus = Invoke-Kex
    if ($kexStatus -ne 0) { return $kexStatus }

    Write-Heading '3/4  Commit signing'
    Set-CommitSigning

    Write-Heading '4/4  Agent and registration'
    if (-not $DryRun) {
        $keyPath = Get-KeyPath
        Add-KeyToAgent -KeyPath $keyPath
        Register-PublicKey -KeyPath $keyPath
        Get-KeyInfo -Path "$keyPath.pub" | ForEach-Object { Write-Info ('  ' + $_.Description) }
    }
    else {
        Write-Note 'dry run: no key, config or git changes were written'
    }

    Write-Info ''
    Write-Info 'Next:'
    Write-Info '  .\pq-github-ssh.ps1 validate'
    Write-Info '  register the .pub at https://github.com/settings/keys (if not done above)'
    Write-Info ''
    return 0
}

# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

function Show-Usage {
    Write-Host @"
pq-github-ssh.ps1 $script:ToolVersion - post-quantum hardening for GitHub SSH

Usage: .\pq-github-ssh.ps1 <command> [options]

Commands:
  audit         Read-only report: key exchange, authentication key, git signing.
  fix           Apply everything: key, KEX pin, ssh config, git signing.
  kex           Only pin the hybrid post-quantum key exchange algorithm.
  key           Only generate the ECDSA P-384 (or RSA-3072) key.
  sign          Only point git commit signing at the SSH key.
  validate      Connect to GitHub and print PASS/FAIL.
  print-config  Print the ssh_config block that would be written.

Options:
  -Key PATH             Key path (default: <SshDir>\id_ecdsa_github)
  -Type ecdsa|rsa       Key type (default: ecdsa)
  -Bits N               Key size (default: 384 for ecdsa, 3072 for rsa)
  -Comment TEXT         Key comment
  -HostName HOST        SSH host (default: github.com)
  -SshUser USER         SSH user (default: git)
  -SshDir DIR           ssh directory (default: %USERPROFILE%\.ssh)
  -GitConfig PATH       git config file (default: %USERPROFILE%\.gitconfig)
  -Signing auto|enable|skip   (default: auto)
  -SshPath PATH         ssh.exe to use (e.g. Git for Windows' OpenSSH 10)
  -SshKeygenPath PATH   ssh-keygen.exe to use
  -AskPassphrase        Prompt for a key passphrase
  -PassphraseFile F     Read the passphrase from the first line of F
  -NoAgent              Do not add the key to ssh-agent
  -Register             Register the public key with gh
  -Offline              Do not contact GitHub
  -DryRun               Show what would change; write nothing
  -Force                Replace an existing key
  -Yes                  Do not ask for confirmation
  -Help                 Show this help

Examples:
  .\pq-github-ssh.ps1 audit
  .\pq-github-ssh.ps1 fix -Register
  .\pq-github-ssh.ps1 fix -SshPath 'C:\Program Files\Git\usr\bin\ssh.exe'
  .\pq-github-ssh.ps1 validate
"@
}

if (-not $script:IsDotSourced) {
    try {
        if ($Help) { Show-Usage; exit 0 }
        switch ($Command.ToLowerInvariant()) {
            'help' { Show-Usage; exit 0 }
            '-h' { Show-Usage; exit 0 }
            '--help' { Show-Usage; exit 0 }
            'version' { Write-Info "pq-github-ssh.ps1 $script:ToolVersion"; exit 0 }
            '--version' { Write-Info "pq-github-ssh.ps1 $script:ToolVersion"; exit 0 }
            'audit' { Assert-Settings; exit (Invoke-Audit) }
            'fix' { Assert-Settings; exit (Invoke-Fix) }
            'kex' { Assert-Settings; exit (Invoke-Kex) }
            'key' { Assert-Settings; exit (Invoke-Key) }
            'sign' { Assert-Settings; Invoke-Sign; exit 0 }
            'validate' { Assert-Settings; exit (Invoke-Validate) }
            'print-config' { Assert-Settings; exit (Show-PrintConfig) }
            default {
                Write-Err "unknown command: $Command"
                Show-Usage
                exit 2
            }
        }
    }
    catch {
        Write-Err $_.Exception.Message
        exit 2
    }
}
