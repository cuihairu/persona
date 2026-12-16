param(
    [string[]] $Abi = @("arm64-v8a", "x86_64"),
    [string] $NativeSdk = $env:OHOS_NATIVE_SDK
)

$ErrorActionPreference = "Stop"
$harmonyDir = (Resolve-Path $PSScriptRoot).Path
$repoDir = (Resolve-Path (Join-Path $harmonyDir "../..")).Path

if (-not $NativeSdk -and $env:DEVECO_SDK_HOME) {
    $NativeSdk = Join-Path $env:DEVECO_SDK_HOME "default/openharmony/native"
}
if (-not $NativeSdk -or -not (Test-Path (Join-Path $NativeSdk "build/cmake/ohos.toolchain.cmake"))) {
    throw "Set OHOS_NATIVE_SDK or DEVECO_SDK_HOME to a DevEco SDK installation."
}
$NativeSdk = (Resolve-Path $NativeSdk).Path

$clang = Join-Path $NativeSdk "llvm/bin/clang.exe"
$clangxx = Join-Path $NativeSdk "llvm/bin/clang++.exe"
$llvmAr = Join-Path $NativeSdk "llvm/bin/llvm-ar.exe"
$ninja = Join-Path $NativeSdk "build-tools/cmake/bin/ninja.exe"
$cmakeToolchain = Join-Path $NativeSdk "build/cmake/ohos.toolchain.cmake"
foreach ($tool in @($clang, $clangxx, $llvmAr, $ninja, $cmakeToolchain)) {
    if (-not (Test-Path $tool)) { throw "Missing HarmonyOS native tool: $tool" }
}

$env:PATH = "$(Join-Path $NativeSdk 'build-tools/cmake/bin');$(Join-Path $NativeSdk 'llvm/bin');$env:PATH"
$env:CMAKE_GENERATOR = "Ninja"
$targetRoot = Join-Path $repoDir "target/harmony-native-ninja"
$adapterRoot = Join-Path $repoDir "target/harmony-napi-ninja"
$cppDir = Join-Path $harmonyDir "entry/src/main/cpp"

Push-Location $repoDir
try {
    foreach ($abiName in $Abi) {
        switch ($abiName) {
            "arm64-v8a" { $triple = "aarch64-unknown-linux-ohos"; $ohosArch = "arm64-v8a" }
            "x86_64" { $triple = "x86_64-unknown-linux-ohos"; $ohosArch = "x86_64" }
            default { throw "Unsupported HarmonyOS ABI: $abiName" }
        }

        $targetEnv = $triple.Replace("-", "_")
        $targetVar = $targetEnv.ToUpperInvariant()
        [Environment]::SetEnvironmentVariable("CC_$targetEnv", $clang, "Process")
        [Environment]::SetEnvironmentVariable("CXX_$targetEnv", $clangxx, "Process")
        [Environment]::SetEnvironmentVariable("AR_$targetEnv", $llvmAr, "Process")
        [Environment]::SetEnvironmentVariable("CMAKE_TOOLCHAIN_FILE_$targetEnv", $cmakeToolchain, "Process")
        [Environment]::SetEnvironmentVariable("CMAKE_C_COMPILER_$targetEnv", $clang, "Process")
        [Environment]::SetEnvironmentVariable("CMAKE_CXX_COMPILER_$targetEnv", $clangxx, "Process")
        [Environment]::SetEnvironmentVariable("CARGO_TARGET_${targetVar}_LINKER", $clang, "Process")
        [Environment]::SetEnvironmentVariable("CARGO_TARGET_${targetVar}_RUSTFLAGS", "-C link-arg=--target=$triple", "Process")

        $env:OHOS_SDK_NATIVE = $NativeSdk
        $env:CARGO_TARGET_DIR = $targetRoot
        cargo build --locked -p persona-mobile --profile mobile-ffi --target $triple
        if ($LASTEXITCODE -ne 0) { throw "Rust build failed for $triple ($LASTEXITCODE)." }

        $rustLibrary = Join-Path $targetRoot "$triple/mobile-ffi/libpersona_mobile.so"
        $adapterDir = Join-Path $adapterRoot $ohosArch
        cmake -G Ninja -S $cppDir -B $adapterDir `
            "-DCMAKE_TOOLCHAIN_FILE=$cmakeToolchain" `
            "-DOHOS_ARCH=$ohosArch" -DOHOS_STL=c++_static -DCMAKE_BUILD_TYPE=Release `
            "-DPERSONA_MOBILE_LIBRARY=$rustLibrary" `
            "-DCMAKE_C_COMPILER=$clang" "-DCMAKE_CXX_COMPILER=$clangxx"
        if ($LASTEXITCODE -ne 0) { throw "N-API CMake configure failed for $abiName ($LASTEXITCODE)." }
        cmake --build $adapterDir --parallel
        if ($LASTEXITCODE -ne 0) { throw "N-API build failed for $abiName ($LASTEXITCODE)." }

        $destination = Join-Path $harmonyDir "entry/libs/$ohosArch"
        New-Item -ItemType Directory -Force $destination | Out-Null
        Copy-Item $rustLibrary (Join-Path $destination "libpersona_mobile.so") -Force
        Copy-Item (Join-Path $adapterDir "libpersona_bridge.so") (Join-Path $destination "libpersona_bridge.so") -Force
    }
}
finally {
    Pop-Location
}
