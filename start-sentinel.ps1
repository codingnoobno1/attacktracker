# Sentinel-Map Enterprise Launcher (Windows PowerShell)
# Starts:
#   1. Python FastAPI Telemetry & Detection Backend (http://localhost:8000)
#   2. CandyJar Live HTTP Decoy Honeypot (http://localhost:8080)
#   3. Next.js + Three.js Enterprise White-Theme UI (http://localhost:3000)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==================================================================" -ForegroundColor Blue
Write-Host "  SENTINEL-MAP ENTERPRISE // Live Honeypot & Threat Map Platform  " -ForegroundColor Blue
Write-Host "==================================================================" -ForegroundColor Blue

Write-Host "[1/3] Starting Python FastAPI Telemetry Engine (port 8000)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\backend'; .\.venv\Scripts\uvicorn main:app --host 0.0.0.0 --port 8000"

Write-Host "[2/3] Starting CandyJar Live HTTP Honeypot (port 8080)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\honeypot\candyjar'; `$env:BACKEND_INGEST_URL='http://localhost:8000/api/ingest'; '$root\backend\.venv\Scripts\uvicorn.exe' app:app --host 0.0.0.0 --port 8080"

Write-Host "[3/3] Starting Next.js + Three.js Enterprise Dashboard (port 3000)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$root\frontend'; npm run dev"

Start-Sleep -Seconds 3
Write-Host ""
Write-Host "Enterprise Dashboard:  http://localhost:3000" -ForegroundColor Cyan
Write-Host "Telemetry API Docs:    http://localhost:8000/docs" -ForegroundColor Cyan
Write-Host "CandyJar Honeypot:     http://localhost:8080" -ForegroundColor Cyan
