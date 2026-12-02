# Installs the Chaotic agent for the current Windows user. No admin rights needed.
#
#   pwsh agent/install.ps1 -Origin https://yoursite.frappe.cloud
#   pwsh agent/install.ps1 -Uninstall
#
# Requires Python 3.9+ on this PC.

param(
    [string]$Origin,
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$target = Join-Path $env:LOCALAPPDATA 'ChaoticAgent'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$name = 'ChaoticAgent'

function Stop-Agent {
    Get-CimInstance Win32_Process -Filter "Name = 'pythonw.exe'" |
        Where-Object { $_.CommandLine -like "*$target*server.py*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
}

if ($Uninstall) {
    Stop-Agent
    Remove-ItemProperty -Path $runKey -Name $name -ErrorAction SilentlyContinue
    foreach ($file in 'server.py', 'tpm2.py', 'config.json') {
        Remove-Item (Join-Path $target $file) -ErrorAction SilentlyContinue
    }
    Write-Host "Agent removed. The device key was kept in $target (delete key.json to discard it)."
    return
}

if ($Origin -notmatch '^(https://[^/\s]+|http://(localhost|127\.0\.0\.1|[^/\s]+\.localhost)(:\d+)?)/?$') {
    throw 'Pass -Origin with your Frappe site address, for example https://yoursite.frappe.cloud'
}

$pythonw = (Get-Command pythonw.exe -ErrorAction Stop).Source

Stop-Agent
New-Item -ItemType Directory -Force -Path $target | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'server.py'), (Join-Path $PSScriptRoot 'tpm2.py') -Destination $target -Force
@{ origin = $Origin.TrimEnd('/') } | ConvertTo-Json | Set-Content (Join-Path $target 'config.json') -Encoding utf8

$script = Join-Path $target 'server.py'
Set-ItemProperty -Path $runKey -Name $name -Value "`"$pythonw`" `"$script`""
Start-Process -FilePath $pythonw -ArgumentList "`"$script`""

Write-Host "Agent installed and running for $Origin. It starts again when you sign in to Windows."
