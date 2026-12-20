# Pull request runner contract

The [fork contribution guide](../CONTRIBUTING.md) describes the supported hosts.
This check protects the [workspace test job](workflows/ci.yml) against an
implicit Apple Silicon requirement or a missing OS. It needs PowerShell 7 with
`powershell-yaml`. Run from the repository root.

```powershell
$job = (Get-Content -Raw .github/workflows/ci.yml | ConvertFrom-Yaml).jobs.test
if ($job.'runs-on' -cne '${{ matrix.os }}' -or
    ($job.strategy.matrix.os -join ',') -cne 'ubuntu-latest,windows-latest,macos-26-intel' -or
    $job.strategy.matrix.Count -ne 1 -or
    'cargo test --all' -cnotin $job.steps.run) {
    throw 'Expected the three-platform workspace test matrix with Intel macOS'
}
```

For a negative control, run the same check on the previous matrix containing
`macos-latest`. The check must fail. The explicit three-host matrix must pass.

On 2026-12-20, codex-gen9-lan independently reviewed both cases and recorded
KEEP for the fenced PowerShell selector with SHA-256
`fc96b604e0ce57187a90878a32ff1b773c18e7ad7bd2c6bcf5c6fd6ca181adb9`
(UTF-8, LF, no trailing newline).
