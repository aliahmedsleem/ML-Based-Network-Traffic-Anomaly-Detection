$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$backend = Join-Path $root 'backend'
$frontend = Join-Path $root 'frontend'
$python = Join-Path $backend '.venv\Scripts\python.exe'
if (!(Test-Path $python)) { throw 'Backend virtual environment missing. See docs/startup.md.' }
if (!(Test-Path (Join-Path $frontend 'node_modules\.bin\vite.cmd'))) { throw 'Frontend dependencies missing. Run npm install in frontend.' }
if (!$env:NETGUARD_PASSWORD_HASH) { throw 'Set NETGUARD_PASSWORD_HASH before starting.' }
if (!$env:NETGUARD_SESSION_SECRET) { throw 'Set NETGUARD_SESSION_SECRET before starting.' }
if ($env:NETGUARD_HTTPS -eq '1') { throw 'Local HTTP launcher requires NETGUARD_HTTPS unset.' }
$api = $null
$web = $null
try {
    $api = Start-Process -FilePath $python -ArgumentList '-m','app.main' -WorkingDirectory $backend -PassThru -NoNewWindow
    $ready = $false
    for ($i=0; $i -lt 30; $i++) {
        if ($api.HasExited) { throw 'Backend exited.' }
        try { $h = Invoke-RestMethod 'http://127.0.0.1:8000/api/health' -TimeoutSec 2; if ($h.status -eq 'ok') { $ready=$true; break } } catch {}
        Start-Sleep -Seconds 1
    }
    if (!$ready) { throw 'Backend readiness timeout.' }
    $web = Start-Process -FilePath (Join-Path $frontend 'node_modules\.bin\vite.cmd') -ArgumentList '--host','127.0.0.1','--port','5173','--strictPort' -WorkingDirectory $frontend -PassThru -NoNewWindow
    Write-Host 'NetGuard: http://127.0.0.1:5173'
    while (!$api.HasExited -and !$web.HasExited) { Start-Sleep -Seconds 1 }
    throw 'A service exited.'
} finally {
    if ($web -and !$web.HasExited) { taskkill.exe /PID $web.Id /T /F | Out-Null }
    if ($api -and !$api.HasExited) { Stop-Process -Id $api.Id }
}
