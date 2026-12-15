# 7.3 (.NET 7): -TestRuntime uses Directory.CreateTempSubdirectory and File.SetUnixFileMode.
#requires -Version 7.3
param(
    [string] $WorkflowPath = '',
    [switch] $TestRuntime
)

# Protects: Supply-chain integrity and runner hygiene of cargo-audit in CI.
# Detects: unpinned cargo install cargo-audit, missing/wrong SHA-256, curl|sh,
# non-strict checksum verification, extract-before-verify, missing version pin,
# non-RUNNER_TEMP installation paths, missing archive trap cleanup, and missing
# or unguarded if: always() binary-directory cleanup. -TestRuntime also checks
# direct dispatch when Cargo can find another auditor.
# Breadcrumbs: .github/workflows/ci.yml Security Scan; scripts/check-security-audit.ps1
$ErrorActionPreference = 'Stop'

$ExpectedUrl = 'https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz'
$ExpectedSha256 = '4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811'
$ExpectedArchiveMember = 'cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit'
$ExpectedVersionString = 'cargo-audit 0.23.0'
$ExpectedBinPrefix = '${RUNNER_TEMP:-/tmp}/cargo-audit-bin.'

function Test-SelectedAuditExecutable {
    # Protects: the audit gate runs the exact selected executable even when Cargo can resolve a second tool.
    # Detects: PATH-only selection, a fallback through Cargo, lost audit arguments, or leaked fixture settings.
    # Needs: Linux, Cargo, PowerShell, and an isolated no-dependency fixture with fake auditors.
    # Breadcrumb: scripts/check-security-audit.ps1
    if (-not $IsLinux) { throw 'The duplicate-tool runtime control requires Linux' }
    $root = [IO.Directory]::CreateTempSubdirectory('rtk-cargo-audit-proof-').FullName
    $settings = @('CARGO_HOME', 'CARGO_NET_OFFLINE', 'PATH', 'RTK_AUDIT_FIXTURE_LOG', 'RTK_AUDIT_FIXTURE_LOCK')
    $previous = @{}
    foreach ($name in $settings) { $previous[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        $project = Join-Path $root 'project with spaces'
        $scripts = Join-Path $project 'scripts'
        $src = Join-Path $project 'src'
        $approvedDir = Join-Path $root 'approved'
        $cargoHome = Join-Path $root 'cargo-home'
        $shadowDir = Join-Path $cargoHome 'bin'
        foreach ($path in @($scripts, $src, $approvedDir, $shadowDir)) {
            [void] [IO.Directory]::CreateDirectory($path)
        }
        $manifest = Join-Path $project 'Cargo.toml'
        [IO.File]::WriteAllText($manifest, "[package]`nname = 'audit-proof'`nversion = '0.1.0'`nedition = '2021'`n")
        [IO.File]::WriteAllText((Join-Path $src 'lib.rs'), '')
        $checker = Join-Path $scripts 'check-security-audit.ps1'
        [IO.File]::Copy((Join-Path $PSScriptRoot 'check-security-audit.ps1'), $checker)
        $mode = [IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute
        $stub = @'
#!/bin/sh
set -eu
[ "$#" = 4 ] && [ "$1" = audit ] && [ "$2" = --json ] && [ "$3" = --file ] && [ "$4" = "$RTK_AUDIT_FIXTURE_LOCK" ] || exit 87
printf '%s\n' '@tool@' >> "$RTK_AUDIT_FIXTURE_LOG"
printf '%s\n' '{"vulnerabilities":{"found":false,"count":0,"list":[]}}'
'@
        foreach ($tool in @{ approved = $approvedDir; shadow = $shadowDir }.GetEnumerator()) {
            $file = Join-Path $tool.Value 'cargo-audit'
            [IO.File]::WriteAllText($file, $stub.Replace('@tool@', $tool.Key).Replace("`r`n", "`n") + "`n")
            [IO.File]::SetUnixFileMode($file, $mode)
        }
        $approved = Join-Path $approvedDir 'cargo-audit'
        $env:CARGO_HOME = $cargoHome
        $env:CARGO_NET_OFFLINE = 'true'
        $env:PATH = "$approvedDir$([IO.Path]::PathSeparator)$($previous['PATH'])"
        $env:RTK_AUDIT_FIXTURE_LOG = Join-Path $root 'called.txt'
        $env:RTK_AUDIT_FIXTURE_LOCK = Join-Path $project 'Cargo.lock'
        $cargo = (Get-Command cargo -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        & $cargo generate-lockfile --offline --manifest-path $manifest
        if ($LASTEXITCODE -ne 0) { throw 'Could not prepare the inert Cargo lockfile' }
        if ((Get-Command cargo-audit -CommandType Application | Select-Object -First 1).Source -cne $approved) {
            throw 'The selected auditor is missing from the front of PATH in the fixture'
        }

        $pwsh = [Environment]::ProcessPath
        $fallbackReport = & $pwsh -NoProfile -File $checker
        if ($LASTEXITCODE -ne 0 -or ($fallbackReport | ConvertFrom-Json).status -cne 'PASS' -or
            [IO.File]::ReadAllText($env:RTK_AUDIT_FIXTURE_LOG).Trim() -cne 'shadow') {
            throw 'Local fallback positive control did not reproduce Cargo selecting the second auditor'
        }
        [IO.File]::WriteAllText($env:RTK_AUDIT_FIXTURE_LOG, '')
        $report = & $pwsh -NoProfile -File $checker -CargoAuditExecutable $approved
        $auditExit = $LASTEXITCODE
        $called = [IO.File]::ReadAllText($env:RTK_AUDIT_FIXTURE_LOG).Trim()
        if ($auditExit -ne 0 -or ($report | ConvertFrom-Json).status -cne 'PASS' -or $called -cne 'approved') {
            throw "The audit gate did not run only the selected executable (recorded '$called', exit $auditExit)"
        }

        # Negative controls: every invalid -CargoAuditExecutable selection must be
        # refused before any auditor runs, with the reason in the error.
        $fileLink = Join-Path $root 'linked-cargo-audit'
        [void] [IO.File]::CreateSymbolicLink($fileLink, $approved)
        $rejected = [ordered]@{
            'empty'          = @{ path = ''; reason = 'must have an absolute path' }
            'whitespace'     = @{ path = '   '; reason = 'must have an absolute path' }
            'relative'       = @{ path = 'approved/cargo-audit'; reason = 'must have an absolute path' }
            'dot-dot'        = @{ path = "$approvedDir/../approved/cargo-audit"; reason = 'must be canonical' }
            'missing'        = @{ path = (Join-Path $approvedDir 'missing-cargo-audit'); reason = 'does not exist' }
            'directory'      = @{ path = $approvedDir; reason = 'must be a regular file' }
            'symbolic link'  = @{ path = $fileLink; reason = 'must be a regular file' }
        }
        foreach ($case in $rejected.GetEnumerator()) {
            [IO.File]::WriteAllText($env:RTK_AUDIT_FIXTURE_LOG, '')
            $output = & $pwsh -NoProfile -File $checker -CargoAuditExecutable $case.Value.path 2>&1 | Out-String
            $rejectExit = $LASTEXITCODE
            $called = [IO.File]::ReadAllText($env:RTK_AUDIT_FIXTURE_LOG).Trim()
            if ($rejectExit -eq 0 -or $called -or -not $output.Contains($case.Value.reason)) {
                throw "Invalid selection '$($case.Key)' was not refused before any auditor ran (exit $rejectExit, recorded '$called'): $output"
            }
        }
        Write-Output "[ok] runtime: $($rejected.Count) invalid -CargoAuditExecutable selections were refused before any auditor ran"
    } finally {
        foreach ($name in $settings) {
            if ($null -eq $previous[$name]) {
                # Cargo distinguishes an absent option from an empty setting.
                Remove-Item -LiteralPath "Env:$name" -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable($name, $previous[$name])
            }
        }
        [IO.Directory]::Delete($root, $true)
    }
    foreach ($name in $settings) {
        if ([Environment]::GetEnvironmentVariable($name) -cne $previous[$name]) {
            throw "The duplicate-tool fixture did not restore $name after the test"
        }
    }
    Write-Output '[ok] runtime: Cargo found the duplicate and the audit gate ran only the selected executable'
}

function Get-SecurityJobInfo {
    param([string] $WorkflowText)

    $normalized = $WorkflowText.Replace("`r`n", "`n").Replace("`r", "`n")
    $lines = $normalized.Split("`n")

    $inJobs = $false
    $inSecurity = $false
    $securityLines = [System.Collections.Generic.List[string]]::new()

    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i]
        if (-not $inJobs) {
            if ($line -cmatch '^jobs:\s*(#.*)?$') {
                $inJobs = $true
            }
            continue
        }
        if ($line -cmatch '^[A-Za-z0-9_-]+:\s*(#.*)?$') {
            if ($inSecurity) { break }
            $inJobs = $false
            continue
        }
        if (-not $inSecurity) {
            if ($line -cmatch '^  security:\s*(#.*)?$') {
                $inSecurity = $true
            }
            continue
        }
        if ($line -cmatch '^  [A-Za-z0-9_-]+:\s*(#.*)?$') {
            break
        }
        $securityLines.Add($line)
    }

    if (-not $inSecurity) {
        throw 'Workflow is missing jobs.security'
    }

    $runsOn = ''
    $inSteps = $false
    $steps = [System.Collections.Generic.List[hashtable]]::new()
    $current = $null

    for ($i = 0; $i -lt $securityLines.Count; $i++) {
        $line = $securityLines[$i]
        if (-not $inSteps) {
            if ($line -cmatch '^    runs-on:\s*(.+?)\s*(#.*)?$') {
                $runsOn = $Matches[1].Trim('"', "'")
            } elseif ($line -cmatch '^    steps:\s*(#.*)?$') {
                $inSteps = $true
            }
            continue
        }

        if ($line -cmatch '^    [A-Za-z0-9_-]+:\s*') {
            break
        }

        if ($line -cmatch '^      -\s+(.*)$') {
            if ($null -ne $current) {
                $steps.Add($current)
            }
            $current = @{
                name = ''
                if = ''
                timeoutMinutes = ''
                shell = ''
                run = ''
                raw = [System.Collections.Generic.List[string]]::new()
            }
            $current.raw.Add($line)
            $rest = $Matches[1]
            if ($rest -cmatch '^name:\s*(.+?)\s*$') {
                $current.name = $Matches[1].Trim('"', "'")
            } elseif ($rest -cmatch '^if:\s*(.+?)\s*$') {
                $current.if = $Matches[1].Trim()
            } elseif ($rest -cmatch '^timeout-minutes:\s*(.+?)\s*$') {
                $current.timeoutMinutes = $Matches[1].Trim()
            } elseif ($rest -cmatch '^shell:\s*(.+?)\s*$') {
                $current.shell = $Matches[1].Trim('"', "'")
            } elseif ($rest -cmatch '^run:\s*(.+)$') {
                $val = $Matches[1].Trim()
                if ($val -cmatch '^[|>][-+]?$') {
                    $runLines = [System.Collections.Generic.List[string]]::new()
                    while (($i + 1) -lt $securityLines.Count) {
                        $next = $securityLines[$i + 1]
                        if ($next -eq '' -or $next -cmatch '^          ') {
                            $i++
                            $current.raw.Add($next)
                            $runLines.Add($(if ($next.Length -ge 10) { $next.Substring(10) } else { '' }))
                        } else {
                            break
                        }
                    }
                    $current.run = ($runLines -join "`n")
                } else {
                    $current.run = $val
                }
            }
            continue
        }

        if ($null -eq $current) { continue }
        $current.raw.Add($line)

        if ($line -cmatch '^        name:\s*(.+?)\s*$') {
            $current.name = $Matches[1].Trim('"', "'")
        } elseif ($line -cmatch '^        if:\s*(.+?)\s*$') {
            $current.if = $Matches[1].Trim()
        } elseif ($line -cmatch '^        timeout-minutes:\s*(.+?)\s*$') {
            $current.timeoutMinutes = $Matches[1].Trim()
        } elseif ($line -cmatch '^        shell:\s*(.+?)\s*$') {
            $current.shell = $Matches[1].Trim('"', "'")
        } elseif ($line -cmatch '^        run:\s*(.*)$') {
            $val = $Matches[1].Trim()
            if ($val -cmatch '^[|>][-+]?$') {
                $runLines = [System.Collections.Generic.List[string]]::new()
                while (($i + 1) -lt $securityLines.Count) {
                    $next = $securityLines[$i + 1]
                    if ($next -eq '' -or $next -cmatch '^          ') {
                        $i++
                        $current.raw.Add($next)
                        $runLines.Add($(if ($next.Length -ge 10) { $next.Substring(10) } else { '' }))
                    } else {
                        break
                    }
                }
                $current.run = ($runLines -join "`n")
            } else {
                $current.run = $val
            }
        }
    }

    if ($null -ne $current) {
        $steps.Add($current)
    }

    @{
        runsOn = $runsOn
        steps = $steps.ToArray()
    }
}

function Assert-PrebuiltCargoAuditContract {
    param([string] $WorkflowText)

    $normalized = $WorkflowText.Replace("`r`n", "`n").Replace("`r", "`n")

    if ($normalized -match '(?im)^[^#\n]*\bcargo\s+install\b[^\n]*\bcargo-audit\b') {
        throw 'Workflow still contains unpinned cargo install cargo-audit'
    }

    $job = Get-SecurityJobInfo -WorkflowText $normalized
    if ($job.runsOn -cne 'ubuntu-latest') {
        throw "security job must run on ubuntu-latest for musl x86_64 prebuilt binary (got '$($job.runsOn)')"
    }

    foreach ($step in $job.steps) {
        if ($step.run -match '(?im)\b(curl|wget)\b[^\n]*\|\s*(ba|da|z)?sh\b') {
            throw "Piped shell execution detected in step '$($step.name)'"
        }
    }

    $installIndex = -1
    $auditIndex = -1
    $cleanupIndex = -1

    for ($idx = 0; $idx -lt $job.steps.Count; $idx++) {
        $step = $job.steps[$idx]
        if ($step.run -match 'rustsec/rustsec/releases/download/cargo-audit/' -or $step.name -match '(?i)install\s+cargo-audit') {
            if ($installIndex -ne -1) {
                throw 'Multiple cargo-audit install steps found in security job'
            }
            $installIndex = $idx
        }
        if ($step.run -match 'check-security-audit\.ps1') {
            $auditIndex = $idx
        }
        if ($step.run -match 'CARGO_AUDIT_BIN_DIR' -and $step.if -match 'always\(\)') {
            $cleanupIndex = $idx
        }
    }

    if ($installIndex -lt 0) {
        throw 'Missing prebuilt cargo-audit install step in security job'
    }
    if ($auditIndex -lt 0) {
        throw 'Missing check-security-audit.ps1 step in security job'
    }
    if ($installIndex -ge $auditIndex) {
        throw 'Prebuilt cargo-audit install step must run before check-security-audit.ps1'
    }
    if ($cleanupIndex -lt 0) {
        throw 'Missing if: always() cleanup step for CARGO_AUDIT_BIN_DIR in security job'
    }
    if ($cleanupIndex -le $auditIndex) {
        throw 'CARGO_AUDIT_BIN_DIR cleanup step must run after check-security-audit.ps1'
    }

    $install = $job.steps[$installIndex]
    $run = $install.run

    $timeoutVal = 0
    if (-not [int]::TryParse($install.timeoutMinutes, [ref] $timeoutVal) -or $timeoutVal -lt 1 -or $timeoutVal -gt 15) {
        throw "Install step must declare timeout-minutes between 1 and 15 (got '$($install.timeoutMinutes)')"
    }

    if ($run -notmatch '(?m)^set -euo pipefail$') {
        throw 'Install step must enable strict bash mode (set -euo pipefail)'
    }
    if (-not $run.Contains($ExpectedUrl)) {
        throw 'Install step does not pin the exact cargo-audit v0.23.0 Linux x86_64 musl release URL'
    }
    if (-not $run.Contains($ExpectedSha256)) {
        throw 'Install step does not pin the exact SHA-256 digest for cargo-audit v0.23.0'
    }
    if ($run -notmatch "curl\s+--proto\s+'=https'\s+--tlsv1\.2\s+-fsSL") {
        throw 'Install step must fetch archive with TLS-enforced curl (--proto ''=https'' --tlsv1.2 -fsSL)'
    }
    if ($run -notmatch 'mktemp\s+-d\s+"\$\{RUNNER_TEMP:-/tmp\}/cargo-audit-bin\.XXXXXX"') {
        throw 'Install step must allocate a job-scoped bin directory under ${RUNNER_TEMP:-/tmp}/cargo-audit-bin.XXXXXX'
    }
    if ($run -match '(?i)(\$HOME|~)/\.cargo/bin|/usr/local/bin') {
        throw 'Install step must not write cargo-audit to shared host/user bin directories'
    }
    if ($run -notmatch '(?m)^trap\s+.+\s+EXIT$' -or $run -notmatch 'rm\s+-rf\s+--\s+"\$dl_dir"') {
        throw 'Install step must remove the downloaded archive directory via an EXIT trap'
    }
    if ($run -notmatch 'sha256sum\s+--check\s+--strict') {
        throw 'Install step must verify SHA-256 with sha256sum --check --strict'
    }
    if (-not $run.Contains("tar -xOzf `"`$archive`" `"$ExpectedArchiveMember`" > `"`$executable`"")) {
        throw 'Install step must extract only the exact cargo-audit binary via tar -xOzf'
    }
    if ($run -notmatch 'chmod\s+700\s+"\$executable"') {
        throw 'Install step must set chmod 700 on extracted cargo-audit executable'
    }
    if (-not $run.Contains("test `"`$(`"`$executable`" --version)`" = `"$ExpectedVersionString`"")) {
        throw 'Install step must assert exact cargo-audit 0.23.0 --version output'
    }
    $export = 'printf ''CARGO_AUDIT_BIN_DIR=%s\nCARGO_AUDIT_EXECUTABLE=%s\n'' "$bin_dir" "$executable" >> "$GITHUB_ENV"'
    if (-not $run.Contains($export) -or $run.Contains('$GITHUB_PATH')) {
        throw 'Install step must export the verified executable to $GITHUB_ENV for direct execution'
    }

    $curlPos = $run.IndexOf('curl ')
    $shaPos = $run.IndexOf('sha256sum --check --strict')
    $tarPos = $run.IndexOf('tar -xOzf')
    $chmodPos = $run.IndexOf('chmod 700')
    $verPos = $run.IndexOf('--version')
    $exportPos = $run.IndexOf($export)
    if (-not ($curlPos -ge 0 -and $curlPos -lt $shaPos -and $shaPos -lt $tarPos -and $tarPos -lt $chmodPos -and $chmodPos -lt $verPos -and $verPos -lt $exportPos)) {
        throw 'Install step must verify and check the version before exporting the executable'
    }

    $auditStep = $job.steps[$auditIndex]
    $contractCallPos = $auditStep.run.IndexOf('./scripts/test-prebuilt-cargo-audit.ps1 -TestRuntime')
    $selfTestCallPos = $auditStep.run.IndexOf('./scripts/check-security-audit.ps1 -SelfTest')
    $auditCall = '& ./scripts/check-security-audit.ps1 -CargoAuditExecutable $env:CARGO_AUDIT_EXECUTABLE'
    $auditCallPos = $auditStep.run.IndexOf($auditCall)
    if ($contractCallPos -lt 0 -or $contractCallPos -ge $selfTestCallPos -or $selfTestCallPos -ge $auditCallPos) {
        throw 'Cargo Audit step must run runtime controls and the audit self-test before calling the selected executable'
    }

    $cleanup = $job.steps[$cleanupIndex]
    if ($cleanup.if -notmatch '^\s*(\$\{\{\s*)?always\(\)(\s*\}\})?\s*$') {
        throw "Cleanup step must use if: always() (got '$($cleanup.if)')"
    }
    if (-not $cleanup.run.Contains($ExpectedBinPrefix)) {
        throw 'Cleanup step must guard removal against ${RUNNER_TEMP:-/tmp}/cargo-audit-bin. prefix'
    }
    if ($cleanup.run -notmatch '\*\.\.\*' -or $cleanup.run -notmatch 'rm\s+-rf\s+--\s+"\$bin_dir"') {
        throw 'Cleanup step must reject path traversal and remove only validated $bin_dir via rm -rf --'
    }

    [ordered]@{
        status = 'PASS'
        version = $ExpectedVersionString
        sha256 = $ExpectedSha256
    }
}

$validFixture = @'
name: CI
jobs:
  security:
    name: Security Scan
    runs-on: ubuntu-latest
    steps:
      - name: Install cargo-audit (prebuilt SHA-256 verified)
        timeout-minutes: 10
        shell: bash
        run: |
          set -euo pipefail
          url="https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz"
          sha256="4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811"
          dl_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/cargo-audit-dl.XXXXXX")"
          bin_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/cargo-audit-bin.XXXXXX")"
          cleanup() {
            local rc=$?
            rm -rf -- "$dl_dir"
            if [ "$rc" -ne 0 ]; then
              rm -rf -- "$bin_dir"
            fi
          }
          trap cleanup EXIT
          archive="${dl_dir}/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz"
          executable="${bin_dir}/cargo-audit"
          curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --retry-delay 2 -o "$archive" "$url"
          printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check --strict
          tar -xOzf "$archive" "cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit" > "$executable"
          chmod 700 "$executable"
          test "$("$executable" --version)" = "cargo-audit 0.23.0"
          printf 'CARGO_AUDIT_BIN_DIR=%s\nCARGO_AUDIT_EXECUTABLE=%s\n' "$bin_dir" "$executable" >> "$GITHUB_ENV"

      - name: Cargo Audit (CVE check)
        shell: pwsh
        run: |
          & ./scripts/test-prebuilt-cargo-audit.ps1 -TestRuntime
          if ($LASTEXITCODE -ne 0) { throw 'Prebuilt cargo-audit CI contract failed' }
          & ./scripts/check-security-audit.ps1 -SelfTest
          if ($LASTEXITCODE -ne 0) { throw 'Dependency audit gate controls failed' }
          & ./scripts/check-security-audit.ps1 -CargoAuditExecutable $env:CARGO_AUDIT_EXECUTABLE
          if ($LASTEXITCODE -ne 0) { throw 'Dependency vulnerabilities or invalid audit proof' }

      - name: Cleanup cargo-audit binary directory
        if: always()
        shell: bash
        run: |
          set -euo pipefail
          bin_dir="${CARGO_AUDIT_BIN_DIR:-}"
          expected_prefix="${RUNNER_TEMP:-/tmp}/cargo-audit-bin."
          if [ -n "$bin_dir" ]; then
            case "$bin_dir" in
              "${expected_prefix}"*)
                suffix="${bin_dir#"${expected_prefix}"}"
                case "$suffix" in
                  "" | */* | *..*)
                    echo "::error::Refusing to remove unexpected CARGO_AUDIT_BIN_DIR: $bin_dir"
                    exit 1
                    ;;
                esac
                rm -rf -- "$bin_dir"
                ;;
              *)
                echo "::error::Refusing to remove CARGO_AUDIT_BIN_DIR outside expected prefix: $bin_dir"
                exit 1
                ;;
            esac
          fi
'@

$controls = @(
    @{
        name = 'positive-valid-prebuilt-contract'
        expectPass = $true
        mutate = { param($y) $y }
    },
    @{
        name = 'negative-unpinned-cargo-install'
        expectPass = $false
        mutate = { param($y) $y -replace 'curl --proto[^\n]+', 'cargo install cargo-audit' }
    },
    @{
        name = 'negative-wrong-sha256'
        expectPass = $false
        mutate = { param($y) $y.Replace($ExpectedSha256, '0000000000000000000000000000000000000000000000000000000000000000') }
    },
    @{
        name = 'negative-missing-sha256'
        expectPass = $false
        mutate = { param($y) $y.Replace("sha256=`"$ExpectedSha256`"", 'sha256=""') }
    },
    @{
        name = 'negative-curl-pipe-sh'
        expectPass = $false
        mutate = { param($y) $y.Replace('curl --proto ''=https'' --tlsv1.2 -fsSL --retry 3 --retry-delay 2 -o "$archive" "$url"', 'curl -fsSL "$url" | sh') }
    },
    @{
        name = 'negative-missing-check-strict'
        expectPass = $false
        mutate = { param($y) $y.Replace('sha256sum --check --strict', 'sha256sum --check') }
    },
    @{
        name = 'negative-extract-before-digest'
        expectPass = $false
        mutate = {
            param($y)
            $shaLine = '          printf ''%s  %s\n'' "$sha256" "$archive" | sha256sum --check --strict'
            $tarLine = '          tar -xOzf "$archive" "cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit" > "$executable"'
            $y.Replace("$shaLine`n$tarLine", "$tarLine`n$shaLine")
        }
    },
    @{
        name = 'negative-missing-version-assertion'
        expectPass = $false
        mutate = { param($y) $y.Replace('          test "$("$executable" --version)" = "cargo-audit 0.23.0"' + "`n", '') }
    },
    @{
        name = 'negative-path-only-export'
        expectPass = $false
        mutate = {
            param($y)
            $y.Replace('CARGO_AUDIT_BIN_DIR=%s\nCARGO_AUDIT_EXECUTABLE=%s\n'' "$bin_dir" "$executable" >> "$GITHUB_ENV"',
                '%s\n'' "$bin_dir" >> "$GITHUB_PATH"')
        }
    },
    @{
        name = 'negative-implicit-audit-dispatch'
        expectPass = $false
        mutate = { param($y) $y.Replace(' -CargoAuditExecutable $env:CARGO_AUDIT_EXECUTABLE', '') }
    },
    @{
        name = 'negative-missing-runner-temp-scope'
        expectPass = $false
        mutate = { param($y) $y.Replace('bin_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/cargo-audit-bin.XXXXXX")"', 'bin_dir="$HOME/.cargo/bin"') }
    },
    @{
        name = 'negative-missing-always-cleanup'
        expectPass = $false
        mutate = { param($y) $y.Replace('        if: always()' + "`n", '') }
    },
    @{
        name = 'negative-cleanup-without-prefix-guard'
        expectPass = $false
        mutate = { param($y) $y.Replace('expected_prefix="${RUNNER_TEMP:-/tmp}/cargo-audit-bin."', 'expected_prefix="/tmp/"') }
    },
    @{
        name = 'negative-missing-install-timeout'
        expectPass = $false
        mutate = { param($y) $y.Replace('        timeout-minutes: 10' + "`n", '') }
    },
    @{
        name = 'negative-missing-archive-trap'
        expectPass = $false
        mutate = { param($y) $y.Replace('          trap cleanup EXIT' + "`n", '') }
    }
)

foreach ($control in $controls) {
    $mutated = & $control.mutate $validFixture.Replace("`r`n", "`n")
    $passed = $false
    $errMsg = ''
    try {
        $null = Assert-PrebuiltCargoAuditContract -WorkflowText $mutated
        $passed = $true
    } catch {
        $errMsg = $_.Exception.Message
    }
    if ($passed -ne $control.expectPass) {
        throw "Synthetic control failed: $($control.name) expectedPass=$($control.expectPass), got=$passed ($errMsg)"
    }
    Write-Host "[ok] control: $($control.name)"
}
Write-Host "Passed $($controls.Count) synthetic contract controls"

if ([string]::IsNullOrWhiteSpace($WorkflowPath)) {
    $repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    $WorkflowPath = Join-Path $repoRoot '.github/workflows/ci.yml'
}
$realWorkflow = [IO.File]::ReadAllText($WorkflowPath, [Text.UTF8Encoding]::new($false))
$result = Assert-PrebuiltCargoAuditContract -WorkflowText $realWorkflow
Write-Host "[ok] real workflow: $WorkflowPath ($($result.version), sha256=$($result.sha256))"
if ($TestRuntime) { Test-SelectedAuditExecutable }
exit 0
