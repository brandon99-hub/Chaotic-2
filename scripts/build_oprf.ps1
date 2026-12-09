# Bundles the browser's OPRF code (scripts/oprf/browser_entry.mjs and
# @noble/curves, versions pinned in package.json) into the Frappe app.
# Run from the repository root after `npm ci`.
$ErrorActionPreference = 'Stop'
$out = 'frappe_addons/chaotic_erpnext/chaotic_erpnext/public/js/oprf.min.js'
npx esbuild scripts/oprf/browser_entry.mjs --bundle --minify --format=iife `
    --target=es2020 --legal-comments=inline --outfile=$out
if ($LASTEXITCODE -ne 0) { throw 'esbuild failed' }
Write-Host "Wrote $out"
