param([Parameter(Mandatory)][string]$Peer, [string]$Gateway = 'vpnguard', [switch]$Watch)
$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
do {
$processes = @{}
Get-Process | ForEach-Object { $processes[[int]$_.Id] = $_.ProcessName }
$rows = @{}
Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
    $app = $processes[[int]$_.OwningProcess]
    $ip = [ipaddress]$_.RemoteAddress
    if ($app -and $ip.AddressFamily -eq 'InterNetwork' -and ![ipaddress]::IsLoopback($ip) -and $rows.Count -lt 2048) {
        $key = "$($_.LocalPort)/$($ip):$($_.RemotePort)"
        if ($rows.ContainsKey($key) -and $rows[$key] -ne $app) { $rows[$key] = '' } else { $rows[$key] = $app }
    }
}
$snapshot = @{At=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();Peer=$Peer;TCP=$rows}
$snapshot | ConvertTo-Json -Compress | ssh -T -o BatchMode=yes -o ConnectTimeout=5 $Gateway 'umask 077; t=$(mktemp) || exit 1; trap ''rm -f "$t"'' EXIT; cat > "$t" && sudo -n install -m 600 "$t" /run/vpnguard-windows-sockets.new && sudo -n mv -f /run/vpnguard-windows-sockets.new /run/vpnguard-windows-sockets.json'
if ($Watch) { Start-Sleep -Seconds 15 }
} while ($Watch)
exit $LASTEXITCODE
