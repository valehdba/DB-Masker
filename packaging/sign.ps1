<#
Sign the finished executables, so Windows shows the certificate's owner as publisher.

    $env:SIGN_PFX_BASE64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes("codesign.pfx"))
    $env:SIGN_PFX_PASSWORD = "..."
    packaging\sign.ps1 dist\DBMasker.exe dist\dbmasker-cli.exe

The displayed publisher comes from the certificate, never from this repository.
#>
param([Parameter(Mandatory, ValueFromRemainingArguments)][string[]]$Files)
$ErrorActionPreference = "Stop"
if (-not $env:SIGN_PFX_BASE64) { throw "SIGN_PFX_BASE64 is not set" }

$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    [Convert]::FromBase64String($env:SIGN_PFX_BASE64), $env:SIGN_PFX_PASSWORD)
if (-not $certificate.HasPrivateKey) { throw "the certificate has no private key" }
foreach ($file in $Files) {
    # the timestamp keeps the signature valid after the certificate expires
    Set-AuthenticodeSignature -FilePath $file -Certificate $certificate -HashAlgorithm SHA256 `
        -IncludeChain NotRoot -TimestampServer "http://timestamp.digicert.com" | Out-Null
    $result = Get-AuthenticodeSignature $file
    # an internal company certificate is not trusted on the build machine: that is not a signing error
    if ($result.SignerCertificate.Thumbprint -ne $certificate.Thumbprint -or $result.Status -in "NotSigned", "HashMismatch") {
        throw "signing $file failed: $($result.Status) $($result.StatusMessage)"
    }
    if (-not $result.TimeStamperCertificate) { throw "$file has no timestamp" }
    Write-Output "$file signed by $($certificate.Subject), status $($result.Status)"
}
