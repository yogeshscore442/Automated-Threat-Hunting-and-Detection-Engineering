<#
.SYNOPSIS
    Starts ThreatHunt-X backend (port 8001) and frontend dev server (port 5173).
#>
$Root = Split-Path -Parent $PSScriptRoot
$env:PYTHONPATH = Join-Path $Root "backend"
$PythonExe = Join-Path $Root ".venv\Scripts\python.exe"

Write-Host "Starting ThreatHunt-X Backend on http://127.0.0.1:8001 ..." -ForegroundColor Cyan
Start-Process -FilePath $PythonExe -ArgumentList "-m uvicorn app.main:app --host 127.0.0.1 --port 8001" -WorkingDirectory $Root

Write-Host "Starting ThreatHunt-X Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
Start-Process -FilePath "npm" -ArgumentList "run dev" -WorkingDirectory (Join-Path $Root "frontend")
