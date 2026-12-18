# This file is part of the openHiTLS project.
# Licensed under the Mulan PSL v2. See LICENSE in the project root.
#
# Run in a dedicated checkout. Upstream suites use paths relative to testcode/output.
# Example: ./run_sdv_ucrt64.ps1 -UcrtBin D:/msys64/ucrt64/bin -Suite test_suite_sdv_eal_md_sha2
param(
    [Parameter(Mandatory=$true)][string]$UcrtBin,
    [string[]]$Suite,
    [ValidateSet('bsl','crypto','codecs','pki','auth','tls')]
    [string[]]$Group = @('bsl','crypto','codecs','pki','auth','tls'),
    [switch]$BuildOnly,
    [switch]$Isolate,
    [switch]$FrameOnly,
    [int]$Jobs = 4,
    [string]$SourceRoot = (Join-Path $PSScriptRoot '../..'),
    [string]$TestBuild
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'sdv_native_log.ps1')
$root = (Resolve-Path $SourceRoot).Path
$cases = @($Group | Sort-Object -Unique | ForEach-Object {
    Get-ChildItem "$root/testcode/sdv/testcase/$_" -Filter '*.data' -File -Recurse
})
if ($Suite) {
    $unknown = @($Suite | Where-Object { $_ -notin $cases.BaseName })
    if ($unknown) { throw "Unknown suite(s): $unknown" }
    $cases = @($cases | Where-Object { $_.BaseName -in $Suite })
}
if ($FrameOnly) {
    $rules = @(Get-Content -LiteralPath "$root/testcode/sdv/hlt_required.txt" | Where-Object { $_ -match '^\^' })
    if (!$rules.Count) { throw 'Missing HLT dependency rules.' }
    $needsHlt = $rules -join '|'
    $excluded = @($cases.BaseName | Where-Object { $_ -match $needsHlt })
    if ($excluded.Count) {
        $reason = "Requires tls_hlt, unavailable with -FrameOnly: $($excluded -join ', ')"
        if ($Suite) { throw $reason }
        Write-Host $reason
        $cases = @($cases | Where-Object { $_.BaseName -notmatch $needsHlt })
    }
}
if (!$cases.Count) { throw 'No SDV suites selected.' }
$cases = @($cases | Sort-Object FullName)
Write-Host "Selected $($cases.Count) SDV suites (FrameOnly=$FrameOnly)."
$bin = (Resolve-Path $UcrtBin).Path
$env:PATH = "$bin;$env:PATH"
$cc = Join-Path $bin 'gcc.exe'
$cmake = Join-Path $bin 'cmake.exe'
$ninja = Join-Path $bin 'ninja.exe'
if ((& $cc -dumpmachine) -ne 'x86_64-w64-mingw32') { throw 'Expected the UCRT64 x64 toolchain.' }
$crt = '#include <_mingw.h>' | & $cc -dM -E -x c -
if ($LASTEXITCODE -ne 0 -or !($crt -match '^#define _UCRT(?:\s|$)')) { throw 'Expected the UCRT runtime.' }
if ($Jobs -lt 1) { throw 'Jobs must be positive.' }
$toolchain = @('-G','Ninja',"-DCMAKE_C_COMPILER=$cc","-DCMAKE_MAKE_PROGRAM=$ninja")
$testToolchain = $toolchain + "-DCMAKE_CXX_COMPILER=$bin/g++.exe"
$out = Join-Path $root 'testcode/output'
if (!$TestBuild) { $TestBuild = Join-Path $root 'testcode/build-ucrt64' }
$null = New-Item -ItemType Directory -Force $TestBuild
$TestBuild = (Resolve-Path $TestBuild).Path
$sdk = Join-Path $TestBuild 'sdk'
$env:PATH = "$sdk;$env:PATH"
$logs = Join-Path $TestBuild ('logs-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory $logs

# Keep the test features in sync with mingw_sdv.sh.
$features = @(
    '-DHITLS_CRYPTO_RAND_CB=ON','-DHITLS_CRYPTO_ACVP_TESTS=ON','-DHITLS_CRYPTO_DSA_GEN_PARA=ON',
    '-DHITLS_TLS_FEATURE_SM_TLS13=ON','-DHITLS_CRYPTO_DRBG_GM=ON','-DHITLS_BSL_PEM_ENCRYPTED=ON',
    '-DHITLS_CRYPTO_HSS_LMS=ON','-DHITLS_CRYPTO_ENTROPY_BCRYPT=ON','-DHITLS_EAL_INIT_OPTS=9',
    '-DHITLS_CRYPTO_ENTROPY_SYS=ON','-DHITLS_CRYPTO_ENTROPY_HARDWARE=ON',
    '-DHITLS_CRYPTO_ENTROPY_NS_CPUJITTER=ON','-DHITLS_CRYPTO_SP800_STRICT_CHECK=ON',
    '-DHITLS_TLS_MTC=ON'
)
$rc = Invoke-SdvBuildTool "$logs/sdk-config.log" $cmake --fresh -S $root -B $sdk @toolchain -DCMAKE_BUILD_TYPE=Release -DSDV_WINDOWS_TEST_DLL=ON -DHITLS_BUILD_PROFILE=full -DHITLS_BUILD_SHARED=ON -DHITLS_BUILD_STATIC=OFF @features
if ($rc) { throw "SDK configuration failed. See $logs/sdk-config.log" }
$rc = Invoke-SdvBuildTool "$logs/sdk-build.log" $cmake --build $sdk --parallel $Jobs
if ($rc) { throw "SDK build failed. See $logs/sdk-build.log" }

$paths = ($cases | ForEach-Object { $_.FullName.Substring(0,$_.FullName.Length-5).Replace('\','/') })
# Preserve numeric feature values, in particular the EAL initialization bitmask.
$macros = foreach ($line in [IO.File]::ReadLines("$sdk/config/hitls_build_config.h")) {
    if ($line -match '^#define (HITLS_\w+)(?:[ \t]+(\S+))?[ \t]*$') {
        if ($Matches[2]) { "-D$($Matches[1])=$($Matches[2])" } else { "-D$($Matches[1])" }
    }
}
$flags = (@('-D__FILENAME__=__FILE__','-DHITLS_BUILD_CONFIG_H') + $macros | Select-Object -Unique) -join ' '
$encoding = [Text.UTF8Encoding]::new($false)
$list = Join-Path $TestBuild 'suite-list.txt'
[IO.File]::WriteAllLines($list,[string[]]$paths,$encoding)
$seed = Join-Path $TestBuild 'sdv-settings.cmake'
[IO.File]::WriteAllText($seed,"set(CUSTOM_CFLAGS [==[$flags]==] CACHE STRING `"`" FORCE)`n",$encoding)

$rc = Invoke-SdvBuildTool "$logs/provider-config.log" $cmake -S "$root/testcode/testdata/provider" -B "$TestBuild/providers" @testToolchain "-DOPENHITLS_BUILD_DIR=$sdk"
if ($rc) { throw "Provider fixture configuration failed. See $logs" }
$rc = Invoke-SdvBuildTool "$logs/provider-build.log" $cmake --build "$TestBuild/providers" --parallel $Jobs
if ($rc) { throw "Provider fixture build failed. See $logs" }

# Simulation suites load this independent DLL at runtime; a clean checkout has no fixture.
if ($cases.BaseName -match '^test_suite_sdv_async_sim') {
    $rc = Invoke-SdvBuildTool "$logs/async-provider-config.log" $cmake -S "$root/testcode/framework/async/provider" -B "$TestBuild/async-provider" @toolchain "-DOPENHITLS_BUILD_DIR=$sdk"
    if ($rc) { throw "Async simulation provider configuration failed. See $logs" }
    $rc = Invoke-SdvBuildTool "$logs/async-provider-build.log" $cmake --build "$TestBuild/async-provider" --parallel $Jobs
    if ($rc -or !(Test-Path "$out/async_sim_provider/libasync_sim_provider.dll")) {
        throw "Async simulation provider was not built. See $logs"
    }
}

$frame = if ($FrameOnly) { 'ON' } else { 'OFF' }
$rc = Invoke-SdvBuildTool "$logs/config.log" $cmake -C $seed -S "$root/testcode" -B "$TestBuild/sdv" @testToolchain "-DOPENHITLS_BUILD_DIR=$sdk" "-DSDV_SUITE_LIST_FILE=$list" "-DSDV_TLS_FRAME_ONLY=$frame" -DENABLE_TLS=ON -DENABLE_CRYPTO=ON -DENABLE_AUTH=ON -DENABLE_PKI=ON -DPRINT_TO_TERMINAL=ON
if ($rc) { throw "SDV configuration failed. See $logs/config.log" }
# Keep building independent suites when one fails. A previous EXE is only used
# after a successful build of that same named target in this configuration.
$rc = Invoke-SdvBuildTool "$logs/build.log" $ninja -C "$TestBuild/sdv" -k 0 -j $Jobs @($cases.BaseName)
$buildStatus = $rc
if ($BuildOnly) {
    $missing = @($cases | Where-Object {
        !(Test-Path -LiteralPath "$out/$($_.BaseName).exe") -or !(Test-Path -LiteralPath "$out/$($_.BaseName).datax")
    })
    if ($buildStatus -ne 0 -or $missing.Count -or (@($cases | Where-Object { $_.FullName -match '[\\/]testcase[\\/]tls[\\/]' }).Count -gt 0 -and !$FrameOnly -and !(Test-Path "$out/process.exe"))) {
        throw "Build incomplete. Missing suite outputs: $($missing.BaseName -join ', '). See $logs/build.log"
    }
    Write-Host "Built $($cases.Count) suites. No cases were run. See $logs/build.log"
    exit 0
}
$runList = $list
$missing = @()
if ($buildStatus -ne 0) {
    $ready = @()
    foreach ($case in $cases) {
        $name = $case.BaseName
        $rc = Invoke-SdvBuildTool "$logs/$name.build.log" $ninja -C "$TestBuild/sdv" -j $Jobs $name
        if ($rc -eq 0 -and (Test-Path "$out/$name.exe") -and (Test-Path "$out/$name.datax")) {
            $ready += $name
        } else {
            $missing += [pscustomobject]@{suite=$name;status='not-built';exitCode=$null;vectors=$null;passed=$null;skipped=$null;failed=$null;seconds=$null}
        }
    }
    if (!$ready.Count) {
        $missing | Export-Csv -NoTypeInformation "$logs/results.csv"
        throw "No suites built. See $logs/results.csv"
    }
    $runList = Join-Path $logs 'runnable-suites.txt'
    [IO.File]::WriteAllLines($runList, [string[]]$ready, $encoding)
}

$pythonLine = Select-String '^_?Python3_EXECUTABLE:(FILEPATH|INTERNAL)=' -LiteralPath "$sdk/CMakeCache.txt" | Select-Object -First 1
if (!$pythonLine) { throw "Missing SDV SDK Python interpreter in $sdk/CMakeCache.txt" }
$python = ($pythonLine.Line -split '=',2)[1]
$verifyOptions = @()
if ($Isolate) { $verifyOptions += '--isolate' }
& $python "$root/testcode/script/verify_sdv_ucrt64.py" --source $root --sdk $sdk --ucrt-bin $bin --suite-list $runList --results "$logs/verified" @verifyOptions
$runStatus = $LASTEXITCODE
$report = @(Get-ChildItem -LiteralPath "$logs/verified" -Recurse -Filter 'results.csv' -File)
if ($report.Count -ne 1) { throw "Missing verification report. See $logs/verified" }
Copy-Item -LiteralPath $report[0].FullName -Destination "$logs/results.csv"
if ($missing.Count) { $missing | Export-Csv -NoTypeInformation -Append "$logs/results.csv" }
Write-Host "Results: $logs/results.csv"
if ($buildStatus -ne 0 -or $runStatus -ne 0) { exit 1 }
