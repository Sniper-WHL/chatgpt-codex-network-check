$ErrorActionPreference = 'Stop'
$taskBuildRoot = $PSScriptRoot
$taskWorkspaceRoot = Split-Path $taskBuildRoot -Parent
$taskOutputRoot = Join-Path $taskWorkspaceRoot 'dist'
New-Item -ItemType Directory -Path $taskOutputRoot -Force | Out-Null

$taskIconPath = Join-Path $taskBuildRoot 'network.ico'

$taskCompiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$taskExePath = Join-Path $taskOutputRoot 'ChatGPT_Codex_网络检测.exe'
& $taskCompiler /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 /utf8output "/out:$taskExePath" "/win32manifest:$taskBuildRoot\app.manifest" "/win32icon:$taskIconPath" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll "$taskBuildRoot\NetworkCheck.cs"
if ($LASTEXITCODE -ne 0) { throw "Compiler failed: $LASTEXITCODE" }
Get-Item -LiteralPath $taskExePath | Select-Object FullName,Length
