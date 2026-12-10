# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
param([Parameter(Mandatory=$true)][string]$CMake)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../sdv_native_log.ps1')
$temp = Join-Path ([IO.Path]::GetTempPath()) ('sdv log ' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temp
$script = Join-Path $temp 'write messages.cmake'
$log = Join-Path $temp 'build output.log'
try {
    [IO.File]::WriteAllText($script, "message(WARNING native-warning)`nmessage(STATUS continued-after-warning)`n")
    $rc = Invoke-SdvBuildTool $log $CMake -P $script
    $output = Get-Content -LiteralPath $log -Raw
    if ($rc -ne 0 -or $output -notmatch 'native-warning' -or $output -notmatch 'continued-after-warning') {
        throw 'A warning interrupted a successful command, or the log lost its output.'
    }
    [IO.File]::WriteAllText($script, 'message(FATAL_ERROR native-error)')
    $rc = Invoke-SdvBuildTool $log $CMake -P $script
    if ($rc -eq 0 -or (Get-Content -LiteralPath $log -Raw) -notmatch 'native-error') {
        throw 'A failing command lost its exit status or diagnostic.'
    }
    Write-Output "PASS: native warning, stdout and failure (PowerShell $($PSVersionTable.PSVersion))"
} finally {
    foreach ($file in $script,$log) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
    }
    [IO.Directory]::Delete($temp)
}
