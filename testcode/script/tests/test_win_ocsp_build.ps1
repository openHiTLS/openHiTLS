# This file is part of the openHiTLS project. Licensed under Mulan PSL v2.
param(
    [Parameter(Mandatory=$true)][string]$UcrtBin,
    [Parameter(Mandatory=$true)][string]$TestBuild,
    [int]$Jobs = 4,
    [switch]$VerifyDllStubs
)
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$suites = @(Get-ChildItem "$source/testcode/sdv/testcase/pki/ocsp" -File -Filter '*.data' |
    Select-Object -ExpandProperty BaseName)
foreach ($name in 'test_suite_sdv_ocsp','test_suite_sdv_ocsp_misc') {
    if ($name -notin $suites) { throw "Missing regression suite: $name" }
}
if ($VerifyDllStubs) {
    $suites += 'test_suite_sdv_obj','test_suite_sdv_x509_vfy','test_suite_sdv_frame_dtls13_handshake_record'
}
& "$source/testcode/script/run_sdv_ucrt64.ps1" -SourceRoot $source -UcrtBin $UcrtBin -TestBuild $TestBuild `
    -Suite $suites -Jobs $Jobs -BuildOnly:(!$VerifyDllStubs)
exit $LASTEXITCODE
