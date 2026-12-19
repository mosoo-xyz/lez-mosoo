@echo off
REM Mosoo Deterministic Guest Build Script for Windows
echo ==================================================
echo  Building Mosoo RISC0 zkVM Guest Binary
echo  Target: riscv32im-risc0-zkvm-elf
echo ==================================================

where docker >nul 2>nul
if %ERRORLEVEL% equ 0 (
    echo [+] Using Docker container build for 100%% byte-for-byte reproducibility...
    docker build -t mosoo-guest-builder -f docker/Dockerfile.guest .
    if errorlevel 1 exit /b 1
    if not exist target\riscv32im-risc0-zkvm-elf\release mkdir target\riscv32im-risc0-zkvm-elf\release
    for /f "delims=" %%I in ('docker create mosoo-guest-builder') do (
        docker cp "%%I:/out/mosoo-guest" target\riscv32im-risc0-zkvm-elf\release\mosoo-guest
        docker cp "%%I:/out/mosoo-guest.sha256" target\riscv32im-risc0-zkvm-elf\release\mosoo-guest.sha256
        docker rm "%%I" >nul
    )
    if not exist target\riscv32im-risc0-zkvm-elf\release\mosoo-guest (
        echo [-] Error: docker cp failed to export mosoo-guest binary
        exit /b 1
    )
    if not exist target\riscv32im-risc0-zkvm-elf\release\mosoo-guest.sha256 (
        echo [-] Error: docker cp failed to export mosoo-guest.sha256
        exit /b 1
    )
    type target\riscv32im-risc0-zkvm-elf\release\mosoo-guest.sha256
    goto done
)

where cargo-risczero >nul 2>nul
if %ERRORLEVEL% equ 0 (
    echo [+] Building locally with cargo-risczero...
    cargo risczero build --manifest-path methods/guest/Cargo.toml --release
    if errorlevel 1 exit /b 1
    goto done
)

echo [-] Error: Neither Docker nor cargo-risczero was found.
echo     Please install Docker or rzup (https://risczero.com/install)
exit /b 1

:done
echo ==================================================
echo  Deterministic Guest Build Completed Successfully
echo ==================================================
