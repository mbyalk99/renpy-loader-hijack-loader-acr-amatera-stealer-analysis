# sysmon-watch.ps1 - quick triage view of recent Sysmon events
# Usage: .\sysmon-watch.ps1 [-Minutes 10] [-Max 20]
param(
    [int]$Minutes = 10,
    [int]$Max = 20
)

$since = (Get-Date).AddMinutes(-$Minutes)
$log = 'Microsoft-Windows-Sysmon/Operational'
$ev = Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$since; Id=1,3,8,10,11,22,23,25} -ErrorAction SilentlyContinue
if (-not $ev) { Write-Output "No Sysmon events in the last $Minutes minutes."; return }
Write-Output ("Window: {0} - {1}   events: {2}" -f $since.ToString('HH:mm:ss'), (Get-Date).ToString('HH:mm:ss'), @($ev).Count)
Write-Output ''

function Get-Data($e) {
    $x = [xml]$e.ToXml()
    $h = @{}
    $x.Event.EventData.Data | ForEach-Object { $h[$_.Name] = $_.'#text' }
    $h
}

function Show-Section($title, $events, $scriptblock) {
    if (-not $events) { return }
    Write-Output "=== $title ($(@($events).Count)) ==="
    $events | Select-Object -First $Max | ForEach-Object { $d = Get-Data $_; & $scriptblock $_ $d }
    if (@($events).Count -gt $Max) { Write-Output ("  ... {0} more" -f (@($events).Count - $Max)) }
    Write-Output ''
}

$t = { param($e, $d) $e.TimeCreated.ToString('HH:mm:ss') }

Show-Section 'ProcessCreate (1)' ($ev | Where-Object Id -eq 1) {
    param($e, $d)
    $cmd = $d.CommandLine
    if ($cmd -and $cmd.Length -gt 130) { $cmd = $cmd.Substring(0,130) + '...' }
    "{0} {1}  (parent: {2})" -f $e.TimeCreated.ToString('HH:mm:ss'), $d.Image, $d.ParentImage
    if ($cmd) { "        cmd: $cmd" }
}
Show-Section 'NetworkConnect (3)' ($ev | Where-Object Id -eq 3) {
    param($e, $d)
    "{0} {1,-40} -> {2}:{3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $d.Image, $d.DestinationIp, $d.DestinationPort
}
Show-Section 'DnsQuery (22)' ($ev | Where-Object Id -eq 22) {
    param($e, $d)
    "{0} {1,-24} {2}" -f $e.TimeCreated.ToString('HH:mm:ss'), $d.Image, $d.QueryName
}
Show-Section 'FileCreate (11)' ($ev | Where-Object Id -eq 11) {
    param($e, $d)
    "{0} {1,-18} {2}" -f $e.TimeCreated.ToString('HH:mm:ss'), $d.Image, $d.TargetFilename
}
Show-Section 'Suspicious (8/10/23/25)' ($ev | Where-Object { $_.Id -in 8,10,23,25 }) {
    param($e, $d)
    $extra = $d.TargetImage
    if (-not $extra) { $extra = $d.GrantedAccess }
    "{0} id={1} {2,-24} {3}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.Id, $d.SourceImage, $extra
}
