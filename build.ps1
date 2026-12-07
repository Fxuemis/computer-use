#Requires -Version 5.1
<#
.SYNOPSIS
    Compiles the native C# helpers (uia_helper.exe, ocr_helper.exe, capture_helper.exe)
    for the Windows computer-use MCP plugin.
#>
[CmdletBinding()]
param(
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RootDir "bin"
}
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$FxDir = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319"
$Csc = Join-Path $FxDir "csc.exe"
if (-not (Test-Path $Csc)) {
    throw "csc.exe not found at $Csc (.NET Framework 4.x x64 required)."
}

$WpfDir = Join-Path $FxDir "WPF"
$WinMdDir = Join-Path $env:WINDIR "System32\WinMetadata"
$RefFacadeDir = Join-Path ${env:ProgramFiles(x86)} "Reference Assemblies\Microsoft\Framework\.NETFramework\v4.8\Facades"
if (-not (Test-Path $RefFacadeDir)) {
    $RefFacadeDir = $FxDir
}

function Invoke-Csc {
    param(
        [string]$SourceName,
        [string]$ExeName,
        [string[]]$References
    )
    $srcPath = Join-Path $RootDir (Join-Path "server" $SourceName)
    $outPath = Join-Path $OutDir $ExeName
    $tmpPath = "$outPath.tmp"
    $args = @(
        "/nologo",
        "/optimize+",
        "/platform:x64",
        "/target:exe",
        "/out:$tmpPath"
    )
    foreach ($ref in $References) {
        $args += "/r:$ref"
    }
    $args += $srcPath

    Write-Host "Building $ExeName..."
    & $Csc @args
    if ($LASTEXITCODE -ne 0) {
        throw "csc.exe failed building $SourceName (exit $LASTEXITCODE)"
    }
    if (Test-Path $outPath) {
        try {
            Remove-Item -Path $outPath -Force -ErrorAction Stop
        } catch {
            $oldPath = "$outPath.old.$(Get-Date -Format 'yyyyMMddHHmmss')"
            Rename-Item -Path $outPath -NewName (Split-Path -Leaf $oldPath) -Force
        }
    }
    Move-Item -Path $tmpPath -Destination $outPath -Force
    Write-Host "  -> $outPath"
}

function Resolve-Facade {
    param([string]$DllName)
    $p = Join-Path $RefFacadeDir $DllName
    if (Test-Path $p) { return $p }
    $p2 = Join-Path $FxDir $DllName
    if (Test-Path $p2) { return $p2 }
    return $DllName
}

$SysRuntime = Resolve-Facade "System.Runtime.dll"
$SysInterop = Resolve-Facade "System.Runtime.InteropServices.dll"
$SysRuntimeWinRt = Join-Path $FxDir "System.Runtime.WindowsRuntime.dll"
$SysInteropWinRt = Join-Path $FxDir "System.Runtime.InteropServices.WindowsRuntime.dll"

Invoke-Csc -SourceName "uia_helper.cs" -ExeName "uia_helper.exe" -References @(
    (Join-Path $WpfDir "UIAutomationClient.dll"),
    (Join-Path $WpfDir "UIAutomationTypes.dll"),
    (Join-Path $WpfDir "WindowsBase.dll"),
    "System.Web.Extensions.dll"
)

Invoke-Csc -SourceName "ocr_helper.cs" -ExeName "ocr_helper.exe" -References @(
    $SysRuntime,
    $SysRuntimeWinRt,
    $SysInteropWinRt,
    "System.Web.Extensions.dll",
    (Join-Path $WinMdDir "Windows.Foundation.winmd"),
    (Join-Path $WinMdDir "Windows.Globalization.winmd"),
    (Join-Path $WinMdDir "Windows.Graphics.winmd"),
    (Join-Path $WinMdDir "Windows.Media.winmd"),
    (Join-Path $WinMdDir "Windows.Storage.winmd")
)

Invoke-Csc -SourceName "capture_helper.cs" -ExeName "capture_helper.exe" -References @(
    $SysRuntime,
    $SysInterop,
    $SysRuntimeWinRt,
    $SysInteropWinRt,
    "System.Web.Extensions.dll",
    (Join-Path $WinMdDir "Windows.Foundation.winmd"),
    (Join-Path $WinMdDir "Windows.Graphics.winmd"),
    (Join-Path $WinMdDir "Windows.Storage.winmd")
)

Write-Host "Build completed successfully."
