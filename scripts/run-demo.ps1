# One-command local demo startup (Windows PowerShell, zero-Docker fallback)
param(
    [switch]$ResetSeed
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "==> Applying Alembic database migrations..." -ForegroundColor Cyan
Push-Location "$Root\backend"
& ".\.venv\Scripts\alembic.exe" upgrade head

if ($ResetSeed) {
    Write-Host "==> Resetting and seeding synthetic demo data..." -ForegroundColor Cyan
    & ".\.venv\Scripts\python.exe" -m app.cli_seed --reset
} else {
    Write-Host "==> Ensuring synthetic demo data is seeded..." -ForegroundColor Cyan
    & ".\.venv\Scripts\python.exe" -m app.cli_seed
}

Write-Host "==> Starting FastAPI backend on http://127.0.0.1:8000 ..." -ForegroundColor Green
$BackendProc = Start-Process -FilePath "$Root\backend\.venv\Scripts\python.exe" -ArgumentList "-m uvicorn app.main:app --host 127.0.0.1 --port 8000" -WorkingDirectory "$Root\backend" -PassThru -NoNewWindow
Pop-Location

Write-Host "==> Starting Vite frontend on http://127.0.0.1:5173 ..." -ForegroundColor Green
Push-Location "$Root\frontend"
try {
    npm run dev
} finally {
    if ($BackendProc -and !$BackendProc.HasExited) {
        Stop-Process -Id $BackendProc.Id -Force
    }
    Pop-Location
}
