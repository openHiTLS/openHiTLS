# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
function Invoke-SdvBuildTool {
    # Positional only: forward flags such as cmake -P without PowerShell
    # binding them as abbreviations of the wrapper's own parameter names.
    $LogFile, $Program, $toolArgs = $args
    # Windows PowerShell 5.1 wraps redirected native stderr in ErrorRecord
    # objects, even when the program exits successfully. Keep the messages.
    $ErrorActionPreference = 'Continue'
    $tool = Get-Command -Name $Program -CommandType Application -ErrorAction Stop
    & $tool.Source @toolArgs 2>&1 | ForEach-Object { $_.ToString() } |
        Out-File -LiteralPath $LogFile -Encoding utf8 -ErrorAction Stop
    return $LASTEXITCODE
}
