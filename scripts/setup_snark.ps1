# Compiles circuits/auth.circom, creates the Groth16 keys and copies the files
# the browser needs into the Frappe app.
#
#   npm install
#   pwsh scripts/setup_snark.ps1
#
# Needs circom 2, snarkjs (global), and the Perpetual Powers of Tau file
# build/ptau/ppot_0080_12.ptau from
# https://github.com/privacy-ethereum/perpetualpowersoftau
#
# Phase 1 comes from that public ceremony. Phase 2 below has ONE contributor
# (this machine): whoever runs it could forge proofs. Say so in any report.

param(
    [string]$PtauPath = "build/ptau/ppot_0080_12.ptau",
    [string]$SnarkjsPath = "snarkjs",
    [string]$CircomPath = "circom",
    # Only for rebuilding with a file you have already verified.
    [switch]$SkipPtauCheck
)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

function Invoke-Tool {
    param([string]$Tool, [string[]]$Arguments)
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool $($Arguments -join ' ') failed." }
}

$circomlib = 'node_modules/circomlib/circuits'
if (-not (Test-Path $circomlib)) { throw "circomlib is missing; run 'npm install'." }
if (-not (Test-Path $PtauPath)) { throw "Missing $PtauPath (see the header of this script)." }

New-Item -ItemType Directory -Force -Path build, keys | Out-Null
$initial = 'build/auth_0000.zkey'
$proving = 'keys/auth_proving_key.zkey'
$verification = 'keys/auth_verification_key.json'

if ($SkipPtauCheck) {
    Write-Host "[1/5] SKIPPED the Powers of Tau check"
} else {
    Write-Host "[1/5] Checking the Powers of Tau file (can take a long time)"
    Invoke-Tool $SnarkjsPath powersoftau, verify, $PtauPath
}

Write-Host "[2/5] Compiling the circuit"
Invoke-Tool $CircomPath circuits/auth.circom, --r1cs, --wasm, --sym, -l, $circomlib, -o, build

Write-Host "[3/5] Creating the proving key"
Invoke-Tool $SnarkjsPath groth16, setup, build/auth.r1cs, $PtauPath, $initial
$entropy = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(64))
Invoke-Tool $SnarkjsPath zkey, contribute, $initial, $proving, "--name=project-setup", "-e=$entropy"
Remove-Item $initial

Write-Host "[4/5] Verifying the key and exporting the verification key"
Invoke-Tool $SnarkjsPath zkey, verify, build/auth.r1cs, $PtauPath, $proving
Invoke-Tool $SnarkjsPath zkey, export, verificationkey, $proving, $verification

Write-Host "[5/5] Copying browser files into the Frappe app"
$public = 'frappe_addons/chaotic_erpnext/chaotic_erpnext/public/zk'
New-Item -ItemType Directory -Force -Path $public | Out-Null
Copy-Item build/auth_js/auth.wasm "$public/auth.wasm" -Force
Copy-Item $proving "$public/auth.zkey" -Force
$snarkjsRoot = Join-Path (npm root -g) 'snarkjs'
Copy-Item (Join-Path $snarkjsRoot 'build/snarkjs.min.js') "$public/snarkjs.min.js" -Force

Write-Host "Done. Restart the authority and redeploy the Frappe app together."
