<#
.SYNOPSIS
Check that a packaged helper's executable carries a valid Authenticode
signature by the expected signer, and is not a test build, before the package
ships.

.DESCRIPTION
On Windows the helper takes over the checks the application reports only
when their creator is signed by the helper's own signer
(`fim_support::adopt_reported_own_checks`, which compares the simple display
names of the two verified signers). An unsigned helper refuses every report.
This check fails the build when the helper executable inside the package, or
the given executable, is not signed, its signature does not verify, or its
signer's simple display name is not the expected one. For an MSI the
package's own signature is checked too.

The executable must also not carry the marker of a build with the
`caller-check-test-peers` feature (a helper that accepts any local peer on its
channel). `check_shipping_helper.sh` checks the build itself; this reads the
executable that is about to ship, so a package taken from an earlier build is
checked as well.

An MSI is read with an administrative image (`msiexec /a`): it writes the
package's files into a temporary directory, installs no service and changes
nothing on the machine.

.PARAMETER Package
The helper's MSI, or its executable.

.PARAMETER Signer
The expected signer's simple display name (the application's).

.PARAMETER Executable
The helper executable's file name inside an MSI.

.EXAMPLE
pwsh -File tools/check_signed_helper.ps1 -Package target/wix/edamame_helper-2.3.4-x86_64.msi

.NOTES
Prints one line per check and exits 1 when any fails.
#>
param(
    [Parameter(Mandatory = $true)][string] $Package,
    [string] $Signer = 'EDAMAME TECHNOLOGIES SAS',
    [string] $Executable = 'edamame_helper.exe'
)

$ErrorActionPreference = 'Stop'
$failed = $false

function Test-Signed([string] $Path, [string] $What) {
    $signature = Get-AuthenticodeSignature -FilePath $Path
    if ($signature.Status -ne 'Valid') {
        Write-Host "check_signed_helper: FAIL $What is not validly signed ($($signature.Status)): $Path"
        return $false
    }
    $name = $signature.SignerCertificate.GetNameInfo(
        [System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($name -ne $Signer) {
        Write-Host "check_signed_helper: FAIL $What is signed by '$name', not '$Signer': $Path"
        return $false
    }
    Write-Host "check_signed_helper: ok $What is signed by '$name' ($($signature.SignerCertificate.Thumbprint))"
    return $true
}

# The marker is compiled into a test build alone (`TEST_PEERS_BUILD_MARKER`).
$marker = 'edamame-helper-caller-check-test-peers-build'

function Test-NoTestBuild([string] $Path, [string] $What) {
    # One character per byte: the marker is found wherever it stands.
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($Path))
    if ($text.Contains($marker)) {
        Write-Host "check_signed_helper: FAIL $What carries the test build's marker: $Path"
        return $false
    }
    Write-Host "check_signed_helper: ok $What carries no test build marker"
    return $true
}

if (-not (Test-Path -LiteralPath $Package -PathType Leaf)) {
    Write-Host "check_signed_helper: FAIL no package at $Package"
    exit 1
}
$Package = (Resolve-Path -LiteralPath $Package).Path

if ($Package -match '\.msi$') {
    if (-not (Test-Signed $Package 'the MSI')) { $failed = $true }
    $image = Join-Path ([System.IO.Path]::GetTempPath()) ("check-signed-helper-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $image | Out-Null
    try {
        $extract = Start-Process -FilePath msiexec.exe -Wait -PassThru -NoNewWindow `
            -ArgumentList @('/a', "`"$Package`"", '/qn', "TARGETDIR=`"$image`"")
        if ($extract.ExitCode -ne 0) {
            Write-Host "check_signed_helper: FAIL the MSI's administrative image failed (msiexec exit $($extract.ExitCode))"
            exit 1
        }
        $found = @(Get-ChildItem -LiteralPath $image -Recurse -File -Filter $Executable)
        if ($found.Count -ne 1) {
            Write-Host "check_signed_helper: FAIL the MSI holds $($found.Count) file(s) named $Executable, not one"
            exit 1
        }
        if (-not (Test-Signed $found[0].FullName "the packaged $Executable")) { $failed = $true }
        if (-not (Test-NoTestBuild $found[0].FullName "the packaged $Executable")) { $failed = $true }
    } finally {
        Remove-Item -LiteralPath $image -Recurse -Force -ErrorAction SilentlyContinue
    }
} else {
    if (-not (Test-Signed $Package $Executable)) { $failed = $true }
    if (-not (Test-NoTestBuild $Package $Executable)) { $failed = $true }
}

if ($failed) { exit 1 }
exit 0
