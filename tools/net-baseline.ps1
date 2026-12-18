# net-baseline.ps1 - flag NEW process -> destination pairs from Sysmon
# Usage:
#   .\net-baseline.ps1 -Update          # fold recent activity into the baseline
#   .\net-baseline.ps1                 # report anything not in the baseline
param(
    [int]$Minutes = 60,
    [switch]$Update
)

$log = 'Microsoft-Windows-Sysmon/Operational'
$since = (Get-Date).AddMinutes(-$Minutes)
$ev = Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$since; Id=3,22} -ErrorAction SilentlyContinue

$pairs = foreach ($e in $ev) {
    $x = [xml]$e.ToXml()
    $h = @{}
    $x.Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
    $proc = Split-Path $h.Image -Leaf
    if ($e.Id -eq 3) { "{0} -> {1}:{2}" -f $proc, $h.DestinationIp, $h.DestinationPort }
    else { "{0} -> dns:{1}" -f $proc, $h.QueryName }
}
$pairs = @($pairs | Sort-Object -Unique)
$basePath = Join-Path $PSScriptRoot 'sysmon-net-baseline.txt'
$baseline = @()
if (Test-Path $basePath) { $baseline = @(Get-Content $basePath | Where-Object { $_ }) }

if ($Update) {
    $merged = @($baseline + $pairs | Sort-Object -Unique)
    $merged | Set-Content $basePath
    Write-Output ("Baseline updated: {0} entries ({1} added)" -f $merged.Count, ($merged.Count - $baseline.Count))
    return
}

Write-Output ("Window: last {0} min   events: {1}   baseline entries: {2}" -f $Minutes, @($ev).Count, $baseline.Count)
$new = @($pairs | Where-Object { $baseline -notcontains $_ })
if (-not $new) { Write-Output 'No new network destinations.'; return }
Write-Output '--- NEW destinations (not in baseline) ---'
$new | ForEach-Object { Write-Output "  $_" }
