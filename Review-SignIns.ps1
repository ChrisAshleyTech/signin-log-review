<#
.SYNOPSIS
    Reviews a sign-in log for repeated failures and failure-then-success patterns.

.DESCRIPTION
    Reads a CSV with Timestamp, Username, IPAddress, Result columns and prints:
      1. Failed sign-ins counted by user
      2. Failed sign-ins counted by source IP
      3. The full timeline for the user with the most failures
      4. Any user who succeeded right after N or more consecutive failures

    Built for SIMULATED data. The same logic applies to an Entra ID sign-in
    export once the columns are renamed to match.

.EXAMPLE
    .\Review-SignIns.ps1 -Path .\sample-signins.csv

.EXAMPLE
    .\Review-SignIns.ps1 -Path .\sample-signins.csv -Threshold 3
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Path,

    # Consecutive failures before a success that should be flagged
    [int]$Threshold = 5
)

if (-not (Test-Path -LiteralPath $Path)) {
    throw "File not found: $Path"
}

# Load and normalize: cast Timestamp to [datetime] so sorting is chronological, not alphabetical
$events = Import-Csv -LiteralPath $Path | ForEach-Object {
    [pscustomobject]@{
        Timestamp = [datetime]$_.Timestamp
        Username  = $_.Username
        IPAddress = $_.IPAddress
        Result    = $_.Result
    }
}

$failures = $events | Where-Object Result -eq 'Failure'

Write-Host "`nLoaded $($events.Count) events, $($failures.Count) failures`n" -ForegroundColor Cyan

# 1. Failures by user
Write-Host "== Failed sign-ins by user ==" -ForegroundColor Yellow
$byUser = $failures | Group-Object Username | Sort-Object Count -Descending
$byUser | Select-Object Count, @{ n = 'Username'; e = { $_.Name } } | Format-Table -AutoSize

# 2. Failures by source IP (one IP hitting many accounts suggests password spraying)
Write-Host "== Failed sign-ins by source IP ==" -ForegroundColor Yellow
$failures | Group-Object IPAddress | Sort-Object Count -Descending |
    Select-Object Count,
        @{ n = 'IPAddress';      e = { $_.Name } },
        @{ n = 'DistinctUsers';  e = { ($_.Group.Username | Sort-Object -Unique).Count } } |
    Format-Table -AutoSize

# 3. Timeline for the top user
if ($byUser) {
    $topUser = $byUser[0].Name
    Write-Host "== Timeline for $topUser ==" -ForegroundColor Yellow
    $events | Where-Object Username -eq $topUser | Sort-Object Timestamp |
        Format-Table Timestamp, IPAddress, Result -AutoSize
}

# 4. Success after N+ consecutive failures
Write-Host "== Success after $Threshold+ consecutive failures ==" -ForegroundColor Yellow
$flagged = foreach ($group in ($events | Group-Object Username)) {
    $streak = 0
    $firstFail = $null
    foreach ($e in ($group.Group | Sort-Object Timestamp)) {
        if ($e.Result -eq 'Failure') {
            if ($streak -eq 0) { $firstFail = $e.Timestamp }
            $streak++
        }
        else {
            if ($streak -ge $Threshold) {
                [pscustomobject]@{
                    Username     = $e.Username
                    Failures     = $streak
                    FirstFailure = $firstFail
                    SuccessAt    = $e.Timestamp
                    SuccessIP    = $e.IPAddress
                }
            }
            $streak = 0
        }
    }
}

if ($flagged) {
    $flagged | Format-Table -AutoSize
    Write-Host "Flagged accounts warrant review. A successful sign-in after repeated failures" -ForegroundColor Red
    Write-Host "can be a forgotten password or a guessed one; the log alone can't say which." -ForegroundColor Red
}
else {
    Write-Host "None found.`n"
}
