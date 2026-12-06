# uvsign installer for Windows (x64; Windows 11 on Arm runs it under emulation).
#
#   irm https://uvstack.xyz/install.ps1 | iex
#
# What it does, in order (read it before you run it):
#   1. downloads SHA256SUMS and SHA256SUMS.sig from the uvsign GitHub release;
#   2. checks the signature with Windows' own ssh-keygen (the OpenSSH client
#      that ships with Windows 10 and 11) against the release key below, which
#      is also printed in the README and built into uvsign itself;
#   3. downloads uvsign.exe and checks its SHA-256 against the signed list;
#   4. refuses to replace a newer installed uvsign with an older release
#      (unless UVSIGN_VERSION asks for that release), runs the new
#      uvsign.exe --version before installing it, then
#      installs it to %LOCALAPPDATA%\uvsign\bin (no administrator rights),
#      keeping the old one as uvsign.prev.exe, and adds that folder to your
#      user PATH;
#   5. tells you the next step.
# Any failed check stops it before anything is installed.
#
# uvsign.exe is not signed with a Windows code-signing certificate. Its
# integrity comes from the signature check in step 2, not from Authenticode.
#
# Settings (environment):
#   $env:UVSIGN_VERSION = '0.2.4'      a given release instead of the latest (also
#                                      to go back to an older one on purpose)
#   $env:UVSIGN_INSTALL_DIR = '<dir>'  instead of %LOCALAPPDATA%\uvsign\bin
#
# Everything runs inside Install-Uvsign, so a download cut short runs nothing.

function Install-Uvsign {
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version 3.0
    $ProgressPreference = 'SilentlyContinue'

    $ReleaseKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID13RU4V3zE8uRQ/y6X+sbyB+76eSkhKSc2r/jttKmVG uvsign-release'
    $Namespace = 'uvsign-release'
    $Releases = 'https://github.com/uvstarr97/uvsign/releases'
    $Target = 'x86_64-pc-windows-msvc'

    function Fail([string]$msg) { throw "uvsign install: $msg" }

    if (-not $ReleaseKey.StartsWith('ssh-ed25519 ')) {
        Fail 'this installer has no release key yet, so it cannot check a download. Build from source: https://github.com/uvstarr97/uvsign#build-from-source'
    }
    if (-not [Environment]::Is64BitOperatingSystem) { Fail 'uvsign needs 64-bit Windows.' }

    $sshKeygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
    if (-not $sshKeygen) {
        Fail 'ssh-keygen.exe is needed to check the release signature. Turn on "OpenSSH Client" in Settings > System > Optional features, then run this again.'
    }

    # Windows PowerShell 5.1 may still default to TLS 1.0.
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    if ($env:UVSIGN_VERSION) {
        # \z, not $: .NET's $ also matches before a final newline.
        if ($env:UVSIGN_VERSION -notmatch '\A[0-9]+\.[0-9]+\.[0-9]+\z') { Fail 'UVSIGN_VERSION must look like 0.2.4' }
        $base = "$Releases/download/v$($env:UVSIGN_VERSION)"
    } else {
        $base = "$Releases/latest/download"
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("uvsign-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $sums = Join-Path $tmp 'SHA256SUMS'
        $sig = Join-Path $tmp 'SHA256SUMS.sig'
        Write-Host 'Downloading the signed file list'
        try { Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums } catch { Fail 'could not download SHA256SUMS.' }
        try { Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS.sig" -OutFile $sig } catch { Fail 'could not download SHA256SUMS.sig (an unsigned release is never installed).' }

        # ssh-keygen reads the exact bytes of SHA256SUMS from stdin (a file
        # redirect: PowerShell's own pipeline would re-encode the text).
        $allowed = Join-Path $tmp 'allowed_signers'
        [IO.File]::WriteAllText($allowed, "$Namespace namespaces=`"$Namespace`" $ReleaseKey`n", (New-Object Text.UTF8Encoding $false))
        $out = Join-Path $tmp 'verify.out'
        $err = Join-Path $tmp 'verify.err'
        $argList = @('-Y', 'verify', '-f', "`"$allowed`"", '-I', $Namespace, '-n', $Namespace, '-s', "`"$sig`"")
        $p = Start-Process -FilePath $sshKeygen.Source -ArgumentList $argList -RedirectStandardInput $sums `
            -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -Wait -PassThru
        if ($p.ExitCode -ne 0) {
            Get-Content $err -ErrorAction SilentlyContinue | Write-Host
            Fail 'the release signature does NOT verify. Nothing was installed. Please report this (SECURITY.md).'
        }
        Write-Host '  signature ok'

        $pattern = '^[0-9a-f]{64}  uvsign-[0-9]+\.[0-9]+\.[0-9]+-' + [Regex]::Escape($Target) + '\.exe$'
        $lines = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -cmatch $pattern })
        if ($lines.Count -ne 1) { Fail "the release has no single build for $Target." }
        $want = $lines[0].Substring(0, 64)
        $name = $lines[0].Substring(66)
        $version = $name.Substring(7).Split('-')[0]
        if ($env:UVSIGN_VERSION -and $version -ne $env:UVSIGN_VERSION) { Fail "asked for $($env:UVSIGN_VERSION), the signed list is for $version." }

        Write-Host "Downloading uvsign $version ($Target)"
        $exeTmp = Join-Path $tmp 'uvsign.exe'
        try { Invoke-WebRequest -UseBasicParsing -Uri "$Releases/download/v$version/$name" -OutFile $exeTmp } catch { Fail "could not download $name." }
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $exeTmp).Hash.ToLowerInvariant()
        if ($got -ne $want) { Fail "the download does not match the signed SHA-256 (got $got, want $want). Nothing was installed." }
        Write-Host '  SHA-256 ok'

        if ($env:UVSIGN_INSTALL_DIR) {
            # One absolute folder: a relative one would be a working-directory
            # PATH entry, and a ';' would add several.
            if ($env:UVSIGN_INSTALL_DIR.Contains(';') -or -not [IO.Path]::IsPathRooted($env:UVSIGN_INSTALL_DIR)) {
                Fail 'UVSIGN_INSTALL_DIR must be one absolute folder (no ";").'
            }
            $dir = [IO.Path]::GetFullPath($env:UVSIGN_INSTALL_DIR)
        } else {
            $dir = Join-Path $env:LOCALAPPDATA 'uvsign\bin'
        }
        $exe = Join-Path $dir 'uvsign.exe'
        $prev = Join-Path $dir 'uvsign.prev.exe'

        # Never a silent downgrade: whoever can re-point "latest" at an older,
        # validly signed release must not get it installed over a newer one.
        if (-not $env:UVSIGN_VERSION -and (Test-Path -LiteralPath $exe)) {
            $have = $null
            try { $have = (& $exe --version 2>$null | Select-Object -First 1) } catch { }
            if ($have -is [string] -and $have -cmatch '\Auvsign ([0-9]+\.[0-9]+\.[0-9]+)\z') {
                if ([Version]$Matches[1] -gt [Version]$version) {
                    Fail "uvsign $($Matches[1]) is installed, newer than the release offered ($version). Nothing was changed. To install $version anyway: `$env:UVSIGN_VERSION = '$version'"
                }
            }
        }

        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $new = Join-Path $dir ('.uvsign-new-' + [Guid]::NewGuid().ToString('N') + '.exe')
        Copy-Item -LiteralPath $exeTmp -Destination $new
        # The new binary must run and report the signed version before it
        # replaces anything.
        $v = $null
        $ran = $false
        try { $v = (& $new --version 2>$null | Select-Object -First 1); $ran = ($LASTEXITCODE -eq 0) } catch { }
        if (-not $ran -or $v -ne "uvsign $version") {
            Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
            Fail "the new uvsign.exe does not run on this system or reports another version (`"$v`"). Nothing was installed."
        }
        # A running uvsign.exe cannot be replaced, but it can be renamed: the
        # old one moves to uvsign.prev.exe, the new one takes its name.
        if (Test-Path -LiteralPath $exe) {
            if (Test-Path -LiteralPath $prev) {
                $aside = Join-Path $dir ('.uvsign-old-' + [Guid]::NewGuid().ToString('N') + '.exe')
                Move-Item -LiteralPath $prev -Destination $aside
                Remove-Item -LiteralPath $aside -ErrorAction SilentlyContinue
            }
            Move-Item -LiteralPath $exe -Destination $prev
        }
        try { Move-Item -LiteralPath $new -Destination $exe }
        catch {
            if (Test-Path -LiteralPath $prev) { Move-Item -LiteralPath $prev -Destination $exe }
            throw
        }

        # The user PATH, read and written raw so %VARIABLES% in it stay as they are.
        $key = Get-Item -Path 'HKCU:\Environment'
        $userPath = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $kind = if ($key.GetValueNames() -contains 'Path') { [string]$key.GetValueKind('Path') } elseif ($userPath -match '%') { 'ExpandString' } else { 'String' }
        $parts = @($userPath.Split(';') | Where-Object { $_ -ne '' })
        $onPath = $parts | Where-Object { $_.TrimEnd('\') -ieq $dir.TrimEnd('\') }
        if (-not $onPath) {
            Set-ItemProperty -Path 'HKCU:\Environment' -Name 'Path' -Value (($parts + $dir) -join ';') -Type $kind
            # Tell open programs (Explorer, new terminals) that the environment changed.
            [Environment]::SetEnvironmentVariable('UVSIGN_PATH_REFRESH', '1', 'User')
            [Environment]::SetEnvironmentVariable('UVSIGN_PATH_REFRESH', $null, 'User')
            $env:Path = "$env:Path;$dir"
            Write-Host "Added $dir to your user PATH (new terminals see it)."
        }

        Write-Host ''
        Write-Host "uvsign $version installed: $exe"
        Write-Host ''
        Write-Host 'Next: run  uvsign  for the guided setup (wallet, MCP clients).'
        Write-Host 'Later updates: uvsign update'
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-Uvsign
