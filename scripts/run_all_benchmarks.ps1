# Script PowerShell d'exécution du banc complet TLS 1.3 Post-Quantique
# Sujet 7 - ESIEA Cryptographie Appliquée

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  BANC DE MESURE TLS 1.3 POST-QUANTIQUE (OpenSSL 3.5+)   " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

$PythonExe = Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $PythonExe) {
    $PythonExe = "$env:LOCALAPPDATA\Python\bin\python.exe"
}

if (-not (Test-Path $PythonExe)) {
    Write-Error "Python introuvable. Veuillez vous assurer que Python 3 est installé."
    exit 1
}

Write-Host "[INFO] Exécution via : $PythonExe" -ForegroundColor Green
& $PythonExe "$PSScriptRoot\run_all_benchmarks.py"
