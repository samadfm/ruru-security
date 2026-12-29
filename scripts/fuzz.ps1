# SPDX-License-Identifier: AGPL-3.0-only
#!/usr/bin/env pwsh
<#
.SYNOPSIS
Runs Go native fuzz tests for all parsers that read untrusted input.

.DESCRIPTION
This script runs each fuzz target for a configurable duration (default 10 seconds each)
and saves any new crashers to the testdata/fuzz directories.

.PARAMETER Duration
Duration in seconds to run each fuzz target (default: 10).

.PARAMETER Targets
Comma-separated list of fuzz targets to run. If not specified, runs all targets.

.PARAMETER Parallel
Run fuzz targets in parallel (default: false).

.EXAMPLE
.\scripts\fuzz.ps1 -Duration 10

.EXAMPLE
.\scripts\fuzz.ps1 -Duration 30 -Targets "FuzzCanonicalizeJSON,FuzzParseEnvelope"

.EXAMPLE
.\scripts\fuzz.ps1 -Duration 10 -Parallel
#>

param(
    [int]$Duration = 10,
    [string]$Targets = "",
    [switch]$Parallel = $false
)

$ErrorActionPreference = "Stop"

# Define all fuzz targets with their package paths.
$fuzzTargets = @(
    @{ Name = "FuzzCanonicalizeJSON"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzCanonicalizeValue"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzScriptRunParams"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzParseEnvelope"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzValidateEnvelope"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzEnvelopeWithSignatures"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzDelegationRecord"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzPolicyApplyParams"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzAllActionParams"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzSignature"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzVerifyWebAuthnAssertion"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzClientDataJSON"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzAuthenticatorData"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzDecodeBase64URL"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzParseSPKIPublicKey"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzWebAuthnPolicy"; Package = "./internal/signedcmd" },
    @{ Name = "FuzzParseManifest"; Package = "./internal/release" },
    @{ Name = "FuzzParseSoftwareManifest"; Package = "./internal/release" },
    @{ Name = "FuzzVerifyManifest"; Package = "./internal/release" },
    @{ Name = "FuzzVerifySoftwareManifest"; Package = "./internal/release" },
    @{ Name = "FuzzDecodeSignature"; Package = "./internal/release" },
    @{ Name = "FuzzVerifierState"; Package = "./internal/release" },
    @{ Name = "FuzzSoftwareManifestVerifierState"; Package = "./internal/release" },
    @{ Name = "FuzzIsSafeBundleFilename"; Package = "./internal/release" },
    @{ Name = "FuzzParseAndVerifyBundleZip"; Package = "./internal/release" },
    @{ Name = "FuzzDecodeRequest"; Package = "./internal/ipc" },
    @{ Name = "FuzzValidateArgs"; Package = "./internal/ipc" },
    @{ Name = "FuzzValidatePathSyntax"; Package = "./internal/ipc" },
    @{ Name = "FuzzParseBlockableIP"; Package = "./internal/ipc" },
    @{ Name = "FuzzTextValidators"; Package = "./internal/ipc" },
    @{ Name = "FuzzBuildServerStepUpTarget"; Package = "./internal/server/api" },
    @{ Name = "FuzzDecodeStrictRaw"; Package = "./internal/server/api" },
    @{ Name = "FuzzReport"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzHeartbeat"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzValidateReportLimits"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzNetworkAdapterSummary"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzDefenderSummary"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzPostureCheckSummary"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzDetectionSummary"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzReportAlert"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzFirewallStatus"; Package = "./internal/server/agentapi" },
    @{ Name = "FuzzDNSMessageParsing"; Package = "./internal/server/exposure" },
    @{ Name = "FuzzDNSRecordParsing"; Package = "./internal/server/exposure" },
    @{ Name = "FuzzParseSPFMechanisms"; Package = "./internal/server/exposure" },
    @{ Name = "FuzzExtractDMARCPolicy"; Package = "./internal/server/exposure" },
    @{ Name = "FuzzDNSResolver"; Package = "./internal/server/exposure" },
    @{ Name = "FuzzSPFResult"; Package = "./internal/server/exposure" },
    @{ Name = "FuzzLoadConfig"; Package = "./cmd/ruru-server" },
    @{ Name = "FuzzAgentMemoryLimitBytes"; Package = "./cmd/ruru-agent" },
    @{ Name = "FuzzParseBundleDeterminism"; Package = "./internal/agent/enroll" }
)

# Filter targets if specified.
if ($Targets) {
    $selected = $Targets.Split(',').ForEach({ $_.Trim() })
    $fuzzTargets = $fuzzTargets | Where-Object { $selected -contains $_.Name }
    if (-not $fuzzTargets) {
        Write-Error "No matching targets found for: $Targets"
        exit 1
    }
}

Write-Host "Running $($fuzzTargets.Count) fuzz targets for $Duration seconds each..." -ForegroundColor Cyan

$results = @()
$startTime = Get-Date

function Run-FuzzTarget {
    param($target)
    $name = $target.Name
    $pkg = $target.Package

    Write-Host "`n=== Running $name on $pkg ===" -ForegroundColor Yellow
    $targetStart = Get-Date

    try {
        # Run go test with fuzz flag. Seed-only runs happen in normal `go test`;
        # this runs actual mutation fuzzing for the given duration.
        $cmd = "go test -fuzz=$name -fuzztime=${Duration}s $pkg"
        Write-Host "Command: $cmd" -ForegroundColor Gray

        $result = Invoke-Expression $cmd
        $targetDuration = (Get-Date) - $targetStart

        Write-Host "Completed $name in $($targetDuration.TotalSeconds.ToString('F1'))s" -ForegroundColor Green
        return @{ Name = $name; Success = $true; Duration = $targetDuration; Output = $result }
    }
    catch {
        $targetDuration = (Get-Date) - $targetStart
        Write-Host "FAILED $name after $($targetDuration.TotalSeconds.ToString('F1'))s" -ForegroundColor Red
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
        return @{ Name = $name; Success = $false; Duration = $targetDuration; Error = $_.Exception.Message }
    }
}

if ($Parallel) {
    Write-Host "Running in parallel mode..." -ForegroundColor Cyan
    $jobs = @()
    foreach ($target in $fuzzTargets) {
        $jobs += Start-Job -ScriptBlock ${function:Run-FuzzTarget} -ArgumentList $target
    }

    foreach ($job in $jobs) {
        Wait-Job $job | Out-Null
        $results += Receive-Job $job
        Remove-Job $job
    }
}
else {
    foreach ($target in $fuzzTargets) {
        $results += Run-FuzzTarget $target
    }
}

$totalDuration = (Get-Date) - $startTime

# Summary
Write-Host "`n=== FUZZ TEST SUMMARY ===" -ForegroundColor Cyan
Write-Host "Total time: $($totalDuration.TotalSeconds.ToString('F1'))s" -ForegroundColor Cyan

$passed = $results | Where-Object { $_.Success }
$failed = $results | Where-Object { -not $_.Success }

Write-Host "Passed: $($passed.Count)" -ForegroundColor Green
Write-Host "Failed: $($failed.Count)" -ForegroundColor Red

if ($failed.Count -gt 0) {
    Write-Host "`nFailed targets:" -ForegroundColor Red
    foreach ($f in $failed) {
        Write-Host "  - $($f.Name): $($f.Error)" -ForegroundColor Red
    }
    exit 1
}
else {
    Write-Host "`nAll fuzz targets completed successfully!" -ForegroundColor Green
    exit 0
}
