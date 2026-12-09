param([string]$PythonPath = "python", [int]$Pages = 5)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $projectRoot
$updateRoot = Join-Path $projectRoot '.local\cve-update'
$logRoot = Join-Path $updateRoot 'logs'
$temporaryRoot = Join-Path $updateRoot 'temp'
New-Item -ItemType Directory -Path $logRoot,$temporaryRoot -Force | Out-Null
$env:TMP = $temporaryRoot
$env:TEMP = $temporaryRoot
$env:PYTHONUNBUFFERED = '1'
$env:PYTHONIOENCODING = 'utf-8'
$logPath = Join-Path $logRoot ((Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
$scriptPath = Join-Path $projectRoot 'tools\scheduled_cve_refresh.py'
$pythonArguments = '"' + $scriptPath + '" --pages ' + $Pages
$process = Start-Process -FilePath $PythonPath -ArgumentList $pythonArguments -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $logPath -RedirectStandardError ($logPath + '.stderr')
if ($process.ExitCode -ne 0) {
    $statusPath = Join-Path $updateRoot 'status.json'
    $failure = @{state='FAILED'; exit_code=$process.ExitCode; failed_at=[DateTime]::UtcNow.ToString('o'); error='Refresh process exited unsuccessfully. See the stdout and stderr logs.'}
    $statePath = Join-Path $updateRoot 'state.json'
    if (Test-Path -LiteralPath $statePath) {
        $prior = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        $failure.last_success_utc = $prior.last_success_utc
    }
    [IO.File]::WriteAllText($statusPath, ($failure | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}
exit $process.ExitCode
