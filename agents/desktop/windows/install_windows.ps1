# EN-TAS Desktop Agent — Windows Diagnostic & Setup (Foundation 01)
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentMain = Join-Path $ScriptDir "..\src\main.py"

Write-Host "EN-TAS Desktop Agent — Windows Local Diagnostic"
python --version
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

python $AgentMain --diagnostic
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "Aucune tâche de fond n'a été installée sans consentement."
Write-Host "Pour activer le mode connecté local :"
Write-Host "  python $AgentMain --grant-consent --api-url http://localhost:8000/api/v1"
Write-Host "  python $AgentMain --connect-once"
