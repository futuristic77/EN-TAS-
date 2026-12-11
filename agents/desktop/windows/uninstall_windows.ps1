# EN-TAS Desktop Agent — Windows Clean Uninstall
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AgentMain = Join-Path $ScriptDir "..\src\main.py"
python $AgentMain --uninstall
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
