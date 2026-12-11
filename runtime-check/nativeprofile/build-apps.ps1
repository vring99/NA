param(
    [string]$SdkRoot = 'C:\Users\vring\AppData\Local\Android\Sdk',
    [string]$JdkRoot = 'C:\Program Files\Java\jdk-17',
    [string]$SdkPlatform = 'android-37.2',
    [string]$BuildToolsVersion = '36.0.0',
    [string]$Python = 'C:\Users\vring\AppData\Local\Programs\Python\Python314\python.exe'
)
$ErrorActionPreference = 'Stop'
# Fresh directories prevent retired classes from leaking into the rebuilt DEX.
$nativeAppStage = Join-Path $PSScriptRoot ('build/apps/' + [guid]::NewGuid().ToString('N'))
$nativeClasses = Join-Path $nativeAppStage 'classes'
$nativeDex = Join-Path $nativeAppStage 'dex'
New-Item -ItemType Directory -Force -Path $nativeClasses,$nativeDex,(Join-Path $PSScriptRoot 'module\bin') | Out-Null
$nativeJavaFiles = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'apps\src') -Recurse -Filter '*.java' | ForEach-Object { $_.FullName })
$nativeAndroidJar = Join-Path $SdkRoot "platforms\$SdkPlatform\android.jar"
& (Join-Path $JdkRoot 'bin\javac.exe') -encoding UTF-8 --release 8 -cp $nativeAndroidJar -d $nativeClasses @nativeJavaFiles
if ($LASTEXITCODE -ne 0) { throw 'installed-app catalog compilation failed' }
$nativeClassFiles = @(Get-ChildItem -LiteralPath $nativeClasses -Recurse -Filter '*.class' | ForEach-Object { $_.FullName })
& (Join-Path $JdkRoot 'bin\java.exe') -cp (Join-Path $SdkRoot "build-tools\$BuildToolsVersion\lib\d8.jar") com.android.tools.r8.D8 --min-api 26 --lib $nativeAndroidJar --output $nativeDex @nativeClassFiles
if ($LASTEXITCODE -ne 0) { throw 'installed-app catalog dex compilation failed' }
Copy-Item -LiteralPath (Join-Path $nativeDex 'classes.dex') -Destination (Join-Path $PSScriptRoot 'module\bin\nativeprofile-apps.dex')
Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'module\bin\nativeprofile-apps.dex') -Algorithm SHA256

# Build only the public device-local definition compiler; no phone framework is part of this payload.
$nativeFrameworkCompiler = Join-Path $PSScriptRoot 'build/framework-compat/nativeprofile-framework-compiler.jar'
& $Python (Join-Path $PSScriptRoot 'build-framework-compat.py') --sdk $SdkRoot --jdk $JdkRoot --platform $SdkPlatform --output $nativeFrameworkCompiler
if ($LASTEXITCODE -ne 0) { throw 'Framework definition compiler build failed' }
Copy-Item -LiteralPath $nativeFrameworkCompiler -Destination (Join-Path $PSScriptRoot 'module/bin/nativeprofile-framework-compiler.jar')
