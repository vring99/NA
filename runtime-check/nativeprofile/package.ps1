param(
    [string]$OutputName = '',
    [string]$OutputDirectory = '',
    [ValidateSet('all', 'release', 'debug')][string]$Variant = 'all',
    [ValidateSet('all', 'webui', 'no-webui')][string]$WebUi = 'all',
    [string]$NdkRoot = '',
    [string]$LkmArchive = '',
    [string]$Python = 'C:\Users\vring\AppData\Local\Programs\Python\Python314\python.exe',
    [string]$SigningKey = '',
    [string]$ConfigKey = '',
    [string]$Php = 'D:\phpstudy_pro\Extensions\php\php8.0.2nts\php.exe',
    [string]$RuntimeSourceDirectory = '',
    [ValidateSet('', 'android12-5.10')][string]$AcceptanceKmi = ''
)
$ErrorActionPreference = 'Stop'
if (($Variant -eq 'all' -or $WebUi -eq 'all') -and $OutputName) { throw 'Pass a single -Variant and -WebUi when using -OutputName.' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
# Reject stale model/CPU controller sources before preparing release artifacts.
$nativeBaselineArguments = @()
if ($RuntimeSourceDirectory) { $nativeBaselineArguments += @('--runtime-source-directory', $RuntimeSourceDirectory) }
& $Python (Join-Path $PSScriptRoot 'runtime_baseline.py') @nativeBaselineArguments
if ($LASTEXITCODE -ne 0) { throw 'Reviewed runtime source baseline verification failed' }
$nativeModule = Join-Path $PSScriptRoot 'module'
# Partial acceptance is explicit and signed; ordinary release packaging still requires the complete matrix.
if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'susfs-control/artifacts.json')) {
    $nativeScopeArguments = @('--module', $nativeModule)
    if ($AcceptanceKmi) { $nativeScopeArguments += @('--acceptance-kmi', $AcceptanceKmi) }
    & $Python (Join-Path $PSScriptRoot 'install_control_artifacts.py') @nativeScopeArguments
    if ($LASTEXITCODE -ne 0) { throw 'Kernel build scope or provenance verification failed' }
} elseif ($AcceptanceKmi) { throw 'Acceptance packages require installation-control compiler evidence' }
$nativeDirectoryArguments = @()
if ($AcceptanceKmi) { $nativeDirectoryArguments += @('--acceptance-kmi', $AcceptanceKmi) }
& $Python (Join-Path $PSScriptRoot 'cpu_directory_artifacts.py') @nativeDirectoryArguments
if ($LASTEXITCODE -ne 0) { throw 'CPU directory build scope or provenance verification failed' }
& $Python (Join-Path $PSScriptRoot 'policy_artifacts.py')
if ($LASTEXITCODE -ne 0) { throw 'Policy tool or corresponding source verification failed; run policy_artifacts.py --fetch if missing.' }
& $Python (Join-Path $PSScriptRoot 'file_view_artifacts.py') @nativeDirectoryArguments
if ($LASTEXITCODE -ne 0) { throw 'File-view backend provenance verification failed' }
$nativePackageDirectory = if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { Join-Path $PSScriptRoot 'build' } else { $OutputDirectory }
New-Item -ItemType Directory -Force -Path $nativePackageDirectory | Out-Null
$nativeMetadata = [IO.File]::ReadAllText((Join-Path $nativeModule 'module.prop')).Replace("`r`n", "`n")
$nativeVersion = [regex]::Match($nativeMetadata, '(?m)^version=([^\r\n]+)$').Groups[1].Value
if (!$nativeVersion -or $nativeVersion -notmatch '^[A-Za-z0-9._-]+$') { throw 'Invalid module version' }
$nativeVersionCode = [regex]::Match($nativeMetadata, '(?m)^versionCode=([1-9][0-9]*)$').Groups[1].Value
if (!$nativeVersionCode) { throw 'Invalid module versionCode' }
# Rebuild the app catalog and ownership scanner together; cleanup must never ship an older DEX.
& (Join-Path $PSScriptRoot 'build-apps.ps1') -Python $Python
if ($LASTEXITCODE -ne 0) { throw 'Installed-app catalog and legacy retirement helper build failed' }
foreach ($nativeRequired in @('bin/nativeprofile-status-arm64', 'bin/nativeprofile-status-armv7', 'bin/nativeprofile-apps.dex','bin/na_insmod-arm64','bin/magiskpolicy-arm64','bin/na-policy-guard-arm64','framework-compat.sh','bin/nativeprofile-framework-compiler.jar')) {
    if (!(Test-Path -LiteralPath (Join-Path $nativeModule $nativeRequired))) { throw "Missing $nativeRequired; run build.ps1 first." }
}
# Reject an incomplete CPU matrix before spending time compiling or signing any package.
& $Python (Join-Path $PSScriptRoot 'cpu_artifacts.py') --module $nativeModule
if ($LASTEXITCODE -ne 0) { throw 'CPU provider matrix verification failed' }
& $Python (Join-Path $PSScriptRoot 'namespace_artifacts.py')
if ($LASTEXITCODE -ne 0) { throw 'Optional namespace verifier verification failed' }
# Reuse the verified lifecycle matrix or pinned upstream archive; this packaging step never compiles SUSFS.
$nativeLkmArguments = @()
if ($LkmArchive) { $nativeLkmArguments += @('--archive', $LkmArchive) }
& $Python (Join-Path $PSScriptRoot 'stage-lkm.py') @nativeLkmArguments
if ($LASTEXITCODE -ne 0) { throw 'Prebuilt SUSFS LKM import failed' }
$nativeLkmDirectory = if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'susfs-control/artifacts.json')) { Join-Path $PSScriptRoot 'build/susfs-lkm/install-control-package/susfs-lkm' } else { Join-Path $PSScriptRoot 'build/susfs-lkm/package/susfs-lkm' }
# Keep every backend KO together and executable helpers in the existing shared bin directory.
$nativeRuntimeLayout = Join-Path $PSScriptRoot ('build/runtime-layout-' + [guid]::NewGuid().ToString('N'))
& $Python (Join-Path $PSScriptRoot 'runtime_layout.py') --output $nativeRuntimeLayout @nativeDirectoryArguments
if ($LASTEXITCODE -ne 0) { throw 'Unified backend runtime staging failed' }
# Build tools and their provenance before collecting the matching source companion.
if (!$SigningKey) { $SigningKey = Join-Path $PSScriptRoot '../../res/nativeprofile/auth-signing-key.json' }
$nativeRuntimeSourceRoot = if ($RuntimeSourceDirectory) { (Resolve-Path -LiteralPath $RuntimeSourceDirectory).Path } else { Join-Path $PSScriptRoot 'runtime' }
$nativeRuntimePublicInputs = @('build_identity.hpp','property_area.hpp','cpu_sysfs_config.hpp','cpu_sysfs_tree.hpp','runtime/cpu-sysfs-view.hpp','runtime/cpu-filesystem.hpp','runtime/cpu-source-access.hpp','runtime/cpu-filesystem-view.hpp','runtime/mount-isolation.hpp','runtime/file-view.hpp','runtime/sysfs-identity.hpp','runtime/runtime.cpp','runtime/runtime_tail.inc','runtime/status.cpp','runtime/initialization-channel.hpp','runtime/cache.hpp','runtime/cache_client.cpp','runtime/cache_daemon.cpp','runtime/auth_protocol.hpp','runtime/prepared-properties.hpp','runtime/RUNTIME_BASELINE.json','startup_wait.hpp','profile.hpp','vendor_identity.hpp','backend_plan.hpp','process_route.hpp','android_version_sync.hpp','auth_exports.map','build-runtime.ps1','runtime_baseline.py','build-apps.ps1','apps/src/io/nativeprofile/apps/AppCatalog.java','apps/src/io/nativeprofile/apps/RetiredRuntimePackages.java','module/retire-gpu.sh','tools/cloud-runtime-build.py','tools/cloud-runtime-link.yml','compact_json.hpp','runtime/cache_ipc.hpp','test-compact-json.py','probe/compact-json-host.cpp','test-initialization-channel.py','probe/initialization-channel.cpp','runtime/property-edit-plan-cache.hpp','module/sepolicy.rule','test-property-edit-plan-cache.py','probe/property-edit-plan-cache-host.cpp','runtime/cpu-directory-view.hpp','cpu-directory/client.hpp','cpu-directory/channel.hpp','runtime/install_names.hpp','runtime/install_names_schema.hpp','runtime/installation-status.hpp','module/cpu-directory.sh','module/kernel-modules.sh','module/identity.sh','module/post-fs-data.sh','cpu_directory_artifacts.py','runtime_layout.py','runtime/auth.cpp','tools/package-k60.py','file-view/na_file_view_protocol.h','file-view/cpu-path.h')
$nativeRuntimePublicInputs += @('runtime/framework-compat.hpp','third_party/jvmti/jvmti.h','third_party/jvmti/LICENSE','build-framework-compat.py','framework-compat/GenerateNotificationCompat.java','framework-compat/dependencies.json','framework-compat/agent.c','module/framework-compat.sh','module/service.sh','module/customize.sh')
$nativeRuntimePublicInputs += @('runtime/gpu-redaction.hpp','runtime/gpu-redaction-hooks.hpp','runtime/gpu-redaction-api.hpp','runtime/gpu-redaction-runtime.cpp','runtime/gpu-redaction-container.hpp','tools/gpu_redaction_package.py','tools/build-gpu-redaction.py','module/gpu-redaction.sh')
$nativeRuntimeSourceHashes = [ordered]@{}
$nativeRuntimeSourcePaths = @{}
foreach ($nativeRuntimeInput in $nativeRuntimePublicInputs) {
    $nativeRuntimeInputPath = if ($nativeRuntimeInput.StartsWith('runtime/')) { Join-Path $nativeRuntimeSourceRoot $nativeRuntimeInput.Substring(8) } else { Join-Path $PSScriptRoot $nativeRuntimeInput }
    $nativeRuntimeSourcePaths[$nativeRuntimeInput] = $nativeRuntimeInputPath
    $nativeRuntimeSourceHashes[$nativeRuntimeInput] = (Get-FileHash -Algorithm SHA256 -LiteralPath $nativeRuntimeInputPath).Hash.ToLowerInvariant()
}
& (Join-Path $PSScriptRoot 'build-runtime.ps1') -NdkRoot $NdkRoot -Variant $Variant -SigningKey $SigningKey -ConfigKey $ConfigKey -Php $Php -Python $Python -RuntimeSourceDirectory $RuntimeSourceDirectory
if ($LASTEXITCODE -ne 0) { throw 'Native runtime build failed' }
foreach ($nativeRuntimeInput in $nativeRuntimePublicInputs) {
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $nativeRuntimeSourcePaths[$nativeRuntimeInput]).Hash.ToLowerInvariant() -ne $nativeRuntimeSourceHashes[$nativeRuntimeInput]) { throw "Runtime source changed during compilation: $nativeRuntimeInput" }
}
# Deliver GPL sources and build notes beside the install ZIP, not into the Android module directory.
$nativeSourceName = "NativeProfile-$nativeVersion-kernel-sources.zip"
$nativeSourceZip = Join-Path $nativePackageDirectory $nativeSourceName
if (Test-Path -LiteralPath $nativeSourceZip) {
    $nativeSourceName = "NativeProfile-$nativeVersion-kernel-sources-$(Get-Date -Format 'yyyyMMdd-HHmmss').zip"
    $nativeSourceZip = Join-Path $nativePackageDirectory $nativeSourceName
}
$nativeSources = [IO.Compression.ZipFile]::Open($nativeSourceZip, 'Create')
try {
    foreach ($nativePolicySource in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'build/magiskpolicy-v31.1/sources') -File)) {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, $nativePolicySource.FullName, "magiskpolicy/source/$($nativePolicySource.Name)", 'Optimal') | Out-Null
    }
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, (Join-Path $PSScriptRoot 'third_party/magiskpolicy/artifacts.json'), 'magiskpolicy/provenance.json', 'Optimal') | Out-Null
    foreach ($nativePolicyGuardSource in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'policy-guard') -File)) {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, $nativePolicyGuardSource.FullName, "policy-guard/$($nativePolicyGuardSource.Name)", 'Optimal') | Out-Null
    }
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, (Join-Path $PSScriptRoot 'build/policy-guard/provenance.json'), 'policy-guard/provenance.json', 'Optimal') | Out-Null
    # Include reviewed model/CPU controller source and retirement logic; private key headers stay local.
    foreach ($nativeRuntimeInput in $nativeRuntimePublicInputs) {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, $nativeRuntimeSourcePaths[$nativeRuntimeInput], "runtime/source/$nativeRuntimeInput", 'Optimal') | Out-Null
    }
    $nativeRuntimeReceiptEntry = $nativeSources.CreateEntry('runtime/main-sources.json', [IO.Compression.CompressionLevel]::Optimal)
    $nativeRuntimeReceiptWriter = [IO.StreamWriter]::new($nativeRuntimeReceiptEntry.Open(), [Text.UTF8Encoding]::new($false))
    try { $nativeRuntimeReceiptWriter.Write(($nativeRuntimeSourceHashes | ConvertTo-Json -Depth 4 -Compress)) } finally { $nativeRuntimeReceiptWriter.Dispose() }
    $nativeFileViewSource = if ($AcceptanceKmi) { Join-Path $nativeModule 'file-view-k60' } else { Join-Path $nativeModule 'file-view' }
    foreach ($nativeSourceRoot in @(@('cpu-provider', (Join-Path $nativeModule 'cpu-provider')), @('susfs-lkm', $nativeLkmDirectory), @('namespace-verifier', (Join-Path $nativeModule 'namespace-verifier')), @('file-view', $nativeFileViewSource), @('cpu-directory', (Join-Path $nativeModule 'cpu-directory')))) {
        foreach ($nativeFile in (Get-ChildItem -LiteralPath $nativeSourceRoot[1] -Recurse -File)) {
            $nativeRelative = $nativeFile.FullName.Substring($nativeSourceRoot[1].Length + 1).Replace('\', '/')
            if ($nativeRelative -notmatch '^source/' -and $nativeRelative -notin @('README.md', 'provenance.json', 'LICENSE', 'SHA256SUMS')) { continue }
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, $nativeFile.FullName, "$($nativeSourceRoot[0])/$nativeRelative", 'Optimal') | Out-Null
        }
    }
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeSources, (Join-Path $PSScriptRoot 'build/framework-compat/nativeprofile-framework-compiler.json'), 'framework-compat/compiler-build.json', 'Optimal') | Out-Null
} finally { $nativeSources.Dispose() }
$nativeSourceDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath $nativeSourceZip).Hash.ToLowerInvariant()
$nativeVariants = if ($Variant -eq 'all') { @('release', 'debug') } else { @($Variant) }

<# Add UTF-8 text with Unix line endings; Android shell and property files must not inherit Windows CRLF. #>
function Add-NativePackageText($Archive, [string]$Name, [string]$Content) {
    $nativeEntry = $Archive.CreateEntry($Name, [IO.Compression.CompressionLevel]::Optimal)
    $nativeWriter = [IO.StreamWriter]::new($nativeEntry.Open(), [Text.UTF8Encoding]::new($false))
    try { $nativeWriter.Write($Content.Replace("`r`n", "`n")) } finally { $nativeWriter.Dispose() }
}

foreach ($nativeVariant in $nativeVariants) {
  foreach ($nativeWebUi in $(if ($WebUi -eq 'all') { @('webui','no-webui') } else { @($WebUi) })) {
    $nativeScopeSuffix = if ($AcceptanceKmi) { "-$AcceptanceKmi-acceptance" } else { '' }
    $nativeName = if ($OutputName) { $OutputName } else { "NativeProfile-$nativeVersion-$nativeWebUi-$nativeVariant$nativeScopeSuffix.zip" }
    if ([IO.Path]::GetFileName($nativeName) -ne $nativeName) { throw 'OutputName must be a filename; use OutputDirectory for its folder.' }
    $nativeZip = Join-Path $nativePackageDirectory $nativeName
    if (Test-Path -LiteralPath $nativeZip) {
        $nativeName = [IO.Path]::GetFileNameWithoutExtension($nativeName) + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.zip'
        $nativeZip = Join-Path $nativePackageDirectory $nativeName
    }
    $nativeStage = Join-Path $PSScriptRoot "build/package-stage/$nativeVariant"
    New-Item -ItemType Directory -Force -Path $nativeStage | Out-Null
    $nativeDisplayVersion = if ($nativeVariant -eq 'debug') { "$nativeVersion-debug" } else { $nativeVersion }
    $nativeVersionRecord = "$nativeDisplayVersion`nbuild=$nativeVersion-$nativeVariant`nbuildType=$nativeVariant`nversionCode=$nativeVersionCode`nconfigProtocol=server-install-v1`n"
    [IO.File]::WriteAllText((Join-Path $nativeStage '.version'), $nativeVersionRecord, [Text.UTF8Encoding]::new($false))
    # The main module removes module.prop and webroot. Neither belongs in the mandatory signed set.
    $nativeManifestFiles = [ordered]@{}
    # Module installers may remove customize.sh after installation; it is not a runtime file.
    $nativeSignedFiles = @('.version','service.sh','action.sh','webui.sh','post-fs-data.sh','file-view.sh','cpu-directory.sh','kernel-modules.sh','identity.sh','uninstall.sh','kernel-diagnostics.sh','omk-sync.sh','retire-gpu.sh','sepolicy.rule','bin/nativeprofile-apps.dex','bin/na_insmod-arm64','bin/magiskpolicy-arm64','bin/na-policy-guard-arm64','gpu-redaction.sh','bin/nativeprofile-gpu-redaction.apk','bin/nativeprofile-gpu-redaction.conf')
    $nativeSignedFiles += @('framework-compat.sh','bin/nativeprofile-framework-compiler.jar')
    foreach ($nativeSigned in $nativeSignedFiles) {
        $nativeSignedPath = if ($nativeSigned -eq '.version') { Join-Path $nativeStage $nativeSigned } else { Join-Path $nativeModule $nativeSigned }
        if ($nativeSigned -match '\.(sh|rule)$') {
            $nativeSourcePath = if ($nativeSigned -eq 'kernel-diagnostics.sh') { Join-Path $PSScriptRoot 'probe/collect-kernel-abi.sh' } else { Join-Path $nativeModule $nativeSigned }
            $nativeSignedPath = Join-Path $nativeStage $nativeSigned
            [IO.File]::WriteAllText($nativeSignedPath, [IO.File]::ReadAllText($nativeSourcePath).Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
        }
        $nativeManifestFiles[$nativeSigned] = (Get-FileHash -Algorithm SHA256 -LiteralPath $nativeSignedPath).Hash.ToLowerInvariant()
    }
    # Authenticate the checksum list on config reads; hash large KO bytes only before loading at boot.
    $nativeManifestFiles['ko/SHA256SUMS'] = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $nativeRuntimeLayout 'ko/SHA256SUMS')).Hash.ToLowerInvariant()
    foreach ($nativeAbi in @('arm64-v8a','armeabi-v7a')) {
        $nativeManifestFiles["zygisk/$nativeAbi.so"] = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot "build/runtime/$nativeVariant/zygisk/$nativeAbi.so")).Hash.ToLowerInvariant()
    }
    foreach ($nativeBinary in @('nativeprofile-status-arm64','nativeprofile-status-armv7','nativeprofile-boot-arm64','nativeprofile-boot-armv7','nativeprofile-framework-agent-arm64.so','nativeprofile-framework-agent-armv7.so')) {
        $nativeManifestFiles["bin/$nativeBinary"] = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot "build/runtime/$nativeVariant/bin/$nativeBinary")).Hash.ToLowerInvariant()
    }
    $nativePayloadPath = Join-Path $nativeStage 'manifest-payload.json'
    $nativeManifest = [ordered]@{protocol='nativeprofile.manifest.v1';module='native_profile';build="$nativeVersion-$nativeVariant";files=$nativeManifestFiles;
        features=[ordered]@{model=$true;cpu=$true;gpu=$false;gpu_metadata_redaction=$true};kernel_sources=[ordered]@{name=$nativeSourceName;sha256=$nativeSourceDigest}}
    if ($AcceptanceKmi) { $nativeManifest['acceptance_kmi'] = $AcceptanceKmi }
    [IO.File]::WriteAllText($nativePayloadPath, ($nativeManifest | ConvertTo-Json -Depth 5 -Compress), [Text.UTF8Encoding]::new($false))
    & $Php -d extension=sodium (Join-Path $PSScriptRoot '../../tools/nativeprofile/nativeprofile_auth_key.php') sign $SigningKey $nativePayloadPath (Join-Path $nativeStage '.manifest.json')
    if ($LASTEXITCODE -ne 0) { throw 'Manifest signing failed' }
    $nativeObfuscatedWebroot = Join-Path $nativeStage 'webroot'
    if ($nativeVariant -eq 'release') {
        & $Php (Join-Path $PSScriptRoot '../../tools/webroot/obfuscate_webroot.php') --source (Join-Path $nativeModule 'webroot') --output $nativeObfuscatedWebroot --engine builtin --mobile-safe
        if ($LASTEXITCODE -ne 0) { throw 'Release WebUI obfuscation failed' }
    }
    $nativeArchive = [IO.Compression.ZipFile]::Open($nativeZip, 'Create')
    try {
        foreach ($nativeFile in (Get-ChildItem -LiteralPath $nativeModule -Recurse -File)) {
            $nativeEntry = $nativeFile.FullName.Substring($nativeModule.Length + 1).Replace('\', '/')
            if ($nativeEntry -eq '.install-names.json') { continue }
            if ($nativeEntry -match '^bin/\.(gpu-runtime|gpu-redaction)-.*\.path$') { continue }
            # Refuse stale generated GPU payloads left in the build/module cache.
            if ($nativeEntry -in @('gpu-runtime.sh','bin/nativeprofile-gpu-runtime.apk','bin/nativeprofile-gpu-runtime.conf')) { continue }
            if ($nativeEntry -match '/source/' -or $nativeFile.Extension -in @('.c','.h','.cpp','.hpp','.md','.gz') -or
                $nativeFile.Name -in @('Makefile','provenance.json')) { continue }
            if ($nativeEntry -match '^zygisk/|^logs/|^cpu/|^(cpu-provider|file-view|file-view-k60|namespace-verifier|susfs-lkm|cpu-directory|ko)/|^bin/nativeprofile-(status|boot|framework-agent)-' -or $nativeEntry -in @('profiles.json', 'module.prop', '.version', '.manifest.json', '.auth_boot.json', '.auth_status.json', '.auth_worker.lock', '.config_integrity.json', 'profiles.lock', 'profiles.previous.json', 'disable', 'remove', 'update_desc.sh', 'collect-diagnostics.sh')) { continue }
            if ($nativeWebUi -eq 'no-webui' -and $nativeEntry -match '^webroot/') { continue }
            if ($nativeVariant -eq 'release' -and $nativeEntry -match '^webroot/') { continue }
            if ($nativeFile.Extension -in @('.sh', '.prop', '.rule')) {
                Add-NativePackageText $nativeArchive $nativeEntry ([IO.File]::ReadAllText($nativeFile.FullName))
            } else {
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeArchive, $nativeFile.FullName, $nativeEntry, 'Optimal') | Out-Null
            }
        }
        $nativeProp = [regex]::Replace($nativeMetadata, '(?m)^buildType=[^\n]*\n?', '')
        if ($nativeVariant -eq 'debug') {
            $nativeProp = [regex]::Replace($nativeProp, '(?m)^name=.*$', 'name=NativeProfile Debug')
            $nativeProp = [regex]::Replace($nativeProp, '(?m)^version=.*$', "version=$nativeVersion-debug")
            Add-NativePackageText $nativeArchive 'collect-diagnostics.sh' ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'collect-diagnostics.sh')))
        }
        if ($nativeWebUi -eq 'no-webui') { $nativeProp = [regex]::Replace($nativeProp, '(?m)^name=(.*)$', 'name=$1 (No WebUI)') }
        if ($AcceptanceKmi) {
            $nativeProp = [regex]::Replace($nativeProp, '(?m)^name=(.*)$', 'name=$1 (5.10 Acceptance)')
            $nativeProp = $nativeProp.TrimEnd() + "`nacceptanceKmi=$AcceptanceKmi`n"
        }
        Add-NativePackageText $nativeArchive 'module.prop' ($nativeProp.TrimEnd() + "`nbuildType=$nativeVariant`nconfigMode=server-install`nwebuiVariant=$nativeWebUi`n")
        Add-NativePackageText $nativeArchive '.version' $nativeVersionRecord
        Add-NativePackageText $nativeArchive '.manifest.json' ([IO.File]::ReadAllText((Join-Path $nativeStage '.manifest.json')))
        Add-NativePackageText $nativeArchive 'kernel-diagnostics.sh' ([IO.File]::ReadAllText((Join-Path $nativeStage 'kernel-diagnostics.sh')))
        foreach ($nativeFile in (Get-ChildItem -LiteralPath $nativeRuntimeLayout -Recurse -File)) {
            $nativeEntry = $nativeFile.FullName.Substring($nativeRuntimeLayout.Length + 1).Replace('\', '/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeArchive, $nativeFile.FullName, $nativeEntry, 'Optimal') | Out-Null
        }
        foreach ($nativeNotice in @(
            @('third_party/json/LICENSE', 'licenses/json.txt'),
            @('third_party/zygisk/LICENSE', 'licenses/zygisk.txt'),
            @('third_party/mbedtls/LICENSE', 'licenses/mbedtls.txt'),
            @('third_party/monocypher/LICENCE.md', 'licenses/monocypher.txt'),
            @('third_party/magiskpolicy/LICENSE', 'licenses/magiskpolicy.txt'),
            @('third_party/magiskpolicy/README.md', 'licenses/magiskpolicy-source.txt')
        )) {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeArchive, (Join-Path $PSScriptRoot $nativeNotice[0]), $nativeNotice[1], 'Optimal') | Out-Null
        }
        foreach ($nativeBinary in @('nativeprofile-status-arm64','nativeprofile-status-armv7','nativeprofile-boot-arm64','nativeprofile-boot-armv7','nativeprofile-framework-agent-arm64.so','nativeprofile-framework-agent-armv7.so')) {
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeArchive, (Join-Path $PSScriptRoot "build/runtime/$nativeVariant/bin/$nativeBinary"), "bin/$nativeBinary", 'Optimal') | Out-Null
        }
        if ($nativeVariant -eq 'release' -and $nativeWebUi -eq 'webui') {
            foreach ($nativeFile in (Get-ChildItem -LiteralPath $nativeObfuscatedWebroot -Recurse -File)) {
                $nativeEntry = 'webroot/' + $nativeFile.FullName.Substring($nativeObfuscatedWebroot.Length + 1).Replace('\','/')
                [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeArchive, $nativeFile.FullName, $nativeEntry, 'Optimal') | Out-Null
            }
        }
        foreach ($nativeAbi in @('arm64-v8a', 'armeabi-v7a')) {
            $nativeLibrary = Join-Path $PSScriptRoot "build/runtime/$nativeVariant/zygisk/$nativeAbi.so"
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($nativeArchive, $nativeLibrary, "zygisk/$nativeAbi.so", 'Optimal') | Out-Null
        }
    } finally { $nativeArchive.Dispose() }
    Get-FileHash -Algorithm SHA256 -LiteralPath $nativeZip
  }
}
