# run_validation.ps1 - PowerShell wrapper for automated lab validation
# Run from repo root: .\scripts\run_validation.ps1

$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Home SOC Lab - Automated Validation" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

$checks = @(
    @{ Label = "pytest test suite"; Command = "python"; Args = "-m pytest -q" },
    @{ Label = "secrets_check.py"; Command = "python"; Args = "scripts/secrets_check.py" },
    @{ Label = "beacon_detector.py demo"; Command = "python"; Args = "scripts/beacon_detector.py tests/sample_conn.log" },
    @{ Label = "Suricata rule syntax (optional)"; Command = "suricata"; Args = "-T -c /etc/suricata/suricata.yaml -S rules/suricata/local.rules" }
)

$allPassed = $true

foreach ($check in $checks) {
    Write-Host "`n------------------------------------------" -ForegroundColor Gray
    Write-Host "RUNNING: $($check.Label)" -ForegroundColor Yellow
    Write-Host "------------------------------------------" -ForegroundColor Gray

    try {
        $process = Start-Process -FilePath $check.Command -ArgumentList $check.Args -WorkingDirectory $repoRoot -NoNewWindow -Wait -PassThru -RedirectStandardOutput "$env:TEMP\validation_out.txt" -RedirectStandardError "$env:TEMP\validation_err.txt"
        $out = Get-Content "$env:TEMP\validation_out.txt" -Raw
        $err = Get-Content "$env:TEMP\validation_err.txt" -Raw -ErrorAction SilentlyContinue
        Write-Output $out
        if ($err) { Write-Warning $err }

        if ($process.ExitCode -eq 0) {
            Write-Host "✅ PASSED: $($check.Label)" -ForegroundColor Green
        } else {
            Write-Host "❌ FAILED: $($check.Label) (exit code $($process.ExitCode))" -ForegroundColor Red
            $allPassed = $false
        }
    } catch {
        Write-Host "⚠️  SKIPPED: $($check.Label) (`$_)" -ForegroundColor Yellow
        $allPassed = $false
    }
}

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host "VALIDATION SUMMARY" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

if ($allPassed) {
    Write-Host "🎉 All automated validation checks PASSED." -ForegroundColor Green
    exit 0
} else {
    Write-Host "⚠️  Some checks failed or were skipped. Review output above." -ForegroundColor Red
    exit 1
}
