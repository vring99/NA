param(
    [string]$NdkRoot = '',
    [ValidateSet('all', 'release', 'debug')][string]$Variant = 'all',
    [string]$Php = 'D:\phpstudy_pro\Extensions\php\php8.0.2nts\php.exe',
    [string]$Python = 'C:\Users\vring\AppData\Local\Programs\Python\Python314\python.exe',
    [string]$SigningKey = '',
    [string]$ConfigKey = '',
    [string]$RuntimeSourceDirectory = ''
)
$ErrorActionPreference = 'Stop'
# Pin the reviewed model/CPU runtime for direct builds and full package builds.
$nativeBaselineArguments = @()
if ($RuntimeSourceDirectory) { $nativeBaselineArguments += @('--runtime-source-directory', $RuntimeSourceDirectory) }
& $Python (Join-Path $PSScriptRoot 'runtime_baseline.py') @nativeBaselineArguments
if ($LASTEXITCODE -ne 0) { throw 'Reviewed runtime source baseline verification failed' }
# Select an explicit reviewed runtime without overwriting unrelated experiments in the working tree.
$nativeRuntimeSource = if ($RuntimeSourceDirectory) { (Resolve-Path -LiteralPath $RuntimeSourceDirectory).Path } elseif (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'runtime/BASELINE.json')) { Join-Path $PSScriptRoot 'runtime' } else { $PSScriptRoot }
foreach ($nativeRuntimeFile in @('runtime.cpp','runtime_tail.inc')) {
    if (!(Test-Path -LiteralPath (Join-Path $nativeRuntimeSource $nativeRuntimeFile) -PathType Leaf)) { throw "Missing reviewed runtime source: $nativeRuntimeFile" }
}
# Keep compiled identity and package metadata on the same source of truth.
$nativeMetadata = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'module/module.prop')).Replace("`r`n", "`n")
$nativeVersion = [regex]::Match($nativeMetadata, '(?m)^version=([^\r\n]+)$').Groups[1].Value
$nativeVersionCode = [regex]::Match($nativeMetadata, '(?m)^versionCode=([1-9][0-9]*)$').Groups[1].Value
if (!$nativeVersion -or $nativeVersion -notmatch '^[A-Za-z0-9._-]+$' -or !$nativeVersionCode) { throw 'Invalid module version metadata' }
if ([string]::IsNullOrWhiteSpace($NdkRoot)) {
    $NdkRoot = if ($env:ANDROID_NDK_HOME) { $env:ANDROID_NDK_HOME } else { Join-Path $PSScriptRoot 'build/toolchains/android-ndk-r27d' }
}
$nativeBin = Join-Path $NdkRoot 'toolchains/llvm/prebuilt/windows-x86_64/bin'
$nativeCompiler = Join-Path $nativeBin 'clang++.exe'
$nativeStrip = Join-Path $nativeBin 'llvm-strip.exe'
if (!(Test-Path -LiteralPath $nativeCompiler)) { throw 'Android NDK not found; pass -NdkRoot or set ANDROID_NDK_HOME.' }
# Build the bounded policy guard before signing any runtime or boot entry.
& $Python (Join-Path $PSScriptRoot 'policy-guard/build.py') --ndk $NdkRoot
if ($LASTEXITCODE -ne 0) { throw 'Policy guard build failed' }
# Build the loader with its shell exit-status protocol so an old errno-collapsing binary cannot ship.
$nativeKernelLoader = Join-Path $PSScriptRoot 'module/bin/na_insmod-arm64'
& (Join-Path $nativeBin 'clang.exe') --target=aarch64-linux-android26 -std=c11 -Oz -Wall -Wextra -Werror -fPIE -pie '-Wl,-z,max-page-size=16384' '-Wl,-z,relro,-z,now' -o $nativeKernelLoader (Join-Path $PSScriptRoot 'cpu-provider/na_insmod.c')
if ($LASTEXITCODE -ne 0) { throw 'Kernel loader build failed' }
& $nativeStrip --strip-all $nativeKernelLoader
if ($LASTEXITCODE -ne 0) { throw 'Kernel loader strip failed' }
if (!$SigningKey) { $SigningKey = Join-Path $PSScriptRoot '../../res/nativeprofile/auth-signing-key.json' }
$nativeKeyTool = Join-Path $PSScriptRoot '../../tools/nativeprofile/nativeprofile_auth_key.php'
$nativePublicJson = & $Php -d extension=sodium $nativeKeyTool create $SigningKey
if ($LASTEXITCODE -ne 0) { throw 'Signing-key initialization failed' }
$nativeTrust = $nativePublicJson | ConvertFrom-Json
& $Python (Join-Path $PSScriptRoot 'build-auth-deps.py') $NdkRoot
if ($LASTEXITCODE -ne 0) { throw 'Auth dependencies build failed' }
$nativeVariants = if ($Variant -eq 'all') { @('release', 'debug') } else { @($Variant) }
foreach ($nativeVariant in $nativeVariants) {
    $nativeOutput = Join-Path $PSScriptRoot "build/runtime/$nativeVariant/zygisk"
    New-Item -ItemType Directory -Force -Path $nativeOutput | Out-Null
    $nativeRootOutput = Split-Path -Parent $nativeOutput
    # Publish callbacks only from a separate authenticated PackageManager library.
    & $Python (Join-Path $PSScriptRoot 'tools/build-gpu-redaction.py') --root $PSScriptRoot --ndk $NdkRoot --binding (Join-Path $nativeRootOutput 'gpu-redaction-binding.hpp')
    if ($LASTEXITCODE -ne 0) { throw 'Independent GPU redaction runtime build failed' }
    $nativeDisplayVersion = if ($nativeVariant -eq 'debug') { "$nativeVersion-debug" } else { $nativeVersion }
    $nativeBuildHeader = "#pragma once`n#define NATIVEPROFILE_AUTH_PUBLIC `"$($nativeTrust.public)`"`n#define NATIVEPROFILE_AUTH_BUILD `"$nativeVersion-$nativeVariant`"`n#define NATIVEPROFILE_AUTH_VERSION `"$nativeDisplayVersion`"`n#define NATIVEPROFILE_AUTH_VARIANT `"$nativeVariant`"`n#define NATIVEPROFILE_AUTH_VERSION_CODE `"$nativeVersionCode`"`n"
    [IO.File]::WriteAllText((Join-Path $nativeRootOutput 'auth_build.hpp'), $nativeBuildHeader, [Text.UTF8Encoding]::new($false))
    $nativeConfigKey = if ($ConfigKey) { $ConfigKey } else { Join-Path $PSScriptRoot '../../res/nativeprofile/config-key.json' }
    & $Php (Join-Path $PSScriptRoot '../../tools/nativeprofile/nativeprofile_config_key.php') $nativeConfigKey (Join-Path $nativeRootOutput 'config_key.hpp')
    if ($LASTEXITCODE -ne 0) { throw 'Config key header generation failed' }
    $nativeCommonFlags = @('-std=c++17', '-O2', '-static-libstdc++', '-fno-exceptions', '-DJSON_NOEXCEPTION', '-fvisibility=hidden', '-ffunction-sections', '-fdata-sections', '-DMBEDTLS_CONFIG_FILE="auth_tls_config.h"',
        '-I', $nativeRootOutput, '-I', $nativeRuntimeSource, '-I', $PSScriptRoot, '-I', (Join-Path $PSScriptRoot 'third_party/mbedtls/include'), '-I', (Join-Path $PSScriptRoot 'third_party/monocypher'), '-Wl,--gc-sections', '-Wl,-z,relro,-z,now', '-Wl,--exclude-libs,ALL')
    if ($nativeVariant -eq 'release') { $nativeCommonFlags += '-flto=thin' }
    $nativeFlags = $nativeCommonFlags + @('-fPIC', '-shared', "-Wl,--version-script=$(Join-Path $PSScriptRoot 'auth_exports.map')")
    $nativeFlags += if ($nativeVariant -eq 'debug') { @('-g1', '-DNATIVEPROFILE_DEBUG=1') } else { @('-DNATIVEPROFILE_DEBUG=0') }
    foreach ($nativeAbi in @(@('aarch64-linux-android26','arm64-v8a'), @('armv7a-linux-androideabi26','armeabi-v7a'))) {
        $nativeLibrary = Join-Path $nativeOutput "$($nativeAbi[1]).so"
        $nativeAlign = @(if ($nativeAbi[1] -eq 'arm64-v8a') { '-Wl,-z,max-page-size=16384' })
        $nativeShortAbi = if ($nativeAbi[1] -eq 'arm64-v8a') { 'arm64' } else { 'armv7' }
        $nativeCrypto = Join-Path $PSScriptRoot "build/auth-deps/$nativeShortAbi/libauthcrypto.a"
        $nativeSources = @((Join-Path $nativeRuntimeSource 'runtime.cpp'))
        $nativeSources += @('auth.cpp','auth_device.cpp','auth_boot.cpp','cache_client.cpp','cache_daemon.cpp') | ForEach-Object {
            $nativeReviewedFile = Join-Path $nativeRuntimeSource $_
            if (Test-Path -LiteralPath $nativeReviewedFile) { $nativeReviewedFile } else { Join-Path $PSScriptRoot $_ }
        }
        & $nativeCompiler "--target=$($nativeAbi[0])" @nativeFlags @nativeAlign -o $nativeLibrary @nativeSources $nativeCrypto -llog -ldl
        if ($LASTEXITCODE -ne 0) { throw "$nativeVariant $($nativeAbi[1]) build failed" }
        if ($nativeVariant -eq 'release') {
            & $nativeStrip --strip-unneeded $nativeLibrary
            if ($LASTEXITCODE -ne 0) { throw "$nativeVariant $($nativeAbi[1]) strip failed" }
        }
        Write-Host "Built $nativeVariant $($nativeAbi[1])"
        $nativeBinaryOutput = Join-Path $nativeRootOutput 'bin'
        New-Item -ItemType Directory -Force -Path $nativeBinaryOutput | Out-Null
        # Android owns attachment and the lifetime of this callback-free notification compatibility agent.
        $nativeFrameworkAgent = Join-Path $nativeBinaryOutput "nativeprofile-framework-agent-$nativeShortAbi.so"
        & (Join-Path $nativeBin 'clang.exe') "--target=$($nativeAbi[0])" -std=c11 -Oz -fPIC -shared -fvisibility=hidden '-Wl,--no-undefined' '-Wl,-z,relro,-z,now' @nativeAlign -o $nativeFrameworkAgent (Join-Path $PSScriptRoot 'framework-compat/agent.c')
        if ($LASTEXITCODE -ne 0) { throw 'Framework compatibility agent build failed' }
        & $nativeStrip --strip-unneeded $nativeFrameworkAgent
        if ($LASTEXITCODE -ne 0) { throw 'Framework compatibility agent strip failed' }
        $nativeStatus = Join-Path $nativeBinaryOutput "nativeprofile-status-$nativeShortAbi"
        $nativeStatusSources = @('status.cpp','auth.cpp','auth_device.cpp','cache_client.cpp') | ForEach-Object {
            $nativeReviewedFile = Join-Path $nativeRuntimeSource $_
            if (Test-Path -LiteralPath $nativeReviewedFile) { $nativeReviewedFile } else { Join-Path $PSScriptRoot $_ }
        }
        & $nativeCompiler "--target=$($nativeAbi[0])" @nativeCommonFlags @nativeAlign -o $nativeStatus @nativeStatusSources $nativeCrypto
        if ($LASTEXITCODE -ne 0) { throw 'Protected status helper build failed' }
        $nativeLoader = Join-Path $nativeBinaryOutput "nativeprofile-boot-$nativeShortAbi"
        & $nativeCompiler "--target=$($nativeAbi[0])" @nativeCommonFlags @nativeAlign -o $nativeLoader (Join-Path $PSScriptRoot 'auth_loader.cpp') -ldl
        if ($LASTEXITCODE -ne 0) { throw 'Native boot loader build failed' }
        if ($nativeVariant -eq 'release') { & $nativeStrip --strip-unneeded $nativeStatus $nativeLoader }
    }
}
