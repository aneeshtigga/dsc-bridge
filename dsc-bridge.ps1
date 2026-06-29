# DSC Bridge v1.0
# HTTP server on port 1620 implementing the nSign XML protocol used by Indian govt portals.
# Reads certificates from Windows Certificate Store (includes USB DSC tokens via CSP/PKCS11).
#
# Run as Administrator:  powershell -ExecutionPolicy Bypass -File dsc-bridge.ps1

param(
    [int]$Port = 1620,
    [switch]$VerboseLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Security

# ── PDF signing engine (iTextSharp 5 + BouncyCastle) ──────────────────────────
# Downloaded once at first sign and cached in .\lib next to this script.
# AGPL components are fetched at runtime, not redistributed with this script.
$script:SignReady = $false
$script:LibDir    = Join-Path $PSScriptRoot "lib"

function Initialize-Signing {
    if ($script:SignReady) { return }
    try {
        $itext = Join-Path $script:LibDir "itextsharp.dll"
        $bc    = Join-Path $script:LibDir "BouncyCastle.Crypto.dll"

        if (-not (Test-Path $itext) -or -not (Test-Path $bc)) {
            Write-Host "[sign] Downloading PDF signing libraries (first run only, ~6 MB)..." -ForegroundColor DarkGray
            New-Item -ItemType Directory -Force -Path $script:LibDir | Out-Null
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $tmp = Join-Path $env:TEMP ("dscbridge_" + [Guid]::NewGuid().ToString("N"))
            New-Item -ItemType Directory -Force -Path $tmp | Out-Null
            try {
                # iTextSharp 5.5.13.3 (single DLL)
                $z1 = Join-Path $tmp "it.zip"
                Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/itextsharp/5.5.13.3/itextsharp.5.5.13.3.nupkg" -OutFile $z1 -UseBasicParsing
                Expand-Archive $z1 (Join-Path $tmp "it") -Force
                Copy-Item (Join-Path $tmp "it\lib\itextsharp.dll") $itext -Force
                # Portable.BouncyCastle 1.8.9 — must match iTextSharp's strong-name reference (1.8.9.0)
                $z2 = Join-Path $tmp "bc.zip"
                Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/portable.bouncycastle/1.8.9/portable.bouncycastle.1.8.9.nupkg" -OutFile $z2 -UseBasicParsing
                Expand-Archive $z2 (Join-Path $tmp "bc") -Force
                Copy-Item (Join-Path $tmp "bc\lib\net40\BouncyCastle.Crypto.dll") $bc -Force
            } finally {
                Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        [Reflection.Assembly]::LoadFrom($bc)    | Out-Null
        [Reflection.Assembly]::LoadFrom($itext) | Out-Null

        if (-not ("WinCertSignature" -as [type])) {
            $csharp = @'
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using iTextSharp.text.pdf.security;
public class WinCertSignature : IExternalSignature {
    private readonly X509Certificate2 _cert;
    public WinCertSignature(X509Certificate2 cert){ _cert = cert; }
    public string GetHashAlgorithm(){ return "SHA256"; }
    public string GetEncryptionAlgorithm(){ return "RSA"; }
    public byte[] Sign(byte[] message){
        using (RSA rsa = _cert.GetRSAPrivateKey()){
            return rsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
    }
}
'@
            Add-Type -TypeDefinition $csharp -ReferencedAssemblies @($itext,$bc,"System.Security","System.Core")
        }

        $script:SignReady = $true
        Write-Host "[sign] PDF signing engine ready." -ForegroundColor DarkGreen
    } catch {
        Write-Host "[sign] WARNING: signing engine unavailable: $($_.Exception.Message)" -ForegroundColor Yellow
        $script:SignReady = $false
    }
}

# ── URL ACL ─────────────────────────────────────────────────────────────────
$urlPrefix = "http://127.0.0.1:$Port/"
$aclCheck  = (netsh http show urlacl url=$urlPrefix 2>&1) -join " "
if ($aclCheck -notmatch "Reserved URL") {
    $r = (netsh http add urlacl url=$urlPrefix user="Everyone" 2>&1) -join " "
    Write-Host "[ACL] $r" -ForegroundColor DarkGray
}

# ── Start listener ───────────────────────────────────────────────────────────
$listener = New-Object System.Net.HttpListener
$listener.Prefixes.Add($urlPrefix)
try   { $listener.Start() }
catch {
    Write-Host "FATAL: Cannot bind to $urlPrefix - run as Administrator." -ForegroundColor Red
    Read-Host "Press Enter to exit"; exit 1
}

Write-Host ""
Write-Host " DSC Bridge  |  $urlPrefix  |  Ctrl+C to stop" -ForegroundColor Green
Write-Host " Implements pkiNetworkCertExt + pkiNetworkSign (nSign XML protocol)" -ForegroundColor DarkGreen
Write-Host ""

# ── Helpers ──────────────────────────────────────────────────────────────────
function Get-MacAddr {
    try {
        $a = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
        if ($a) { return ($a.MacAddress -replace '-', ':') }
    } catch {}
    return "00:00:00:00:00:00"
}

function Get-CertField([System.Security.Cryptography.X509Certificates.X509Certificate2]$cert, [string]$f) {
    switch ($f) {
        "CN"  { return $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
        "SN"  { return $cert.SerialNumber }
        "O"   { if ($cert.Subject -match '(?<![A-Z])O=([^,]+)') { return $matches[1].Trim() } return "" }
        "OU"  { if ($cert.Subject -match 'OU=([^,]+)')          { return $matches[1].Trim() } return "" }
        "C"   { if ($cert.Subject -match '\bC=([A-Z]{2})')      { return $matches[1].Trim() } return "" }
        "email" {
            # Check SAN first — Subject often has a postal code in the emailAddress field on Indian DSCs
            foreach ($ext in $cert.Extensions) {
                if ($ext.Oid.Value -eq "2.5.29.17") {
                    $s = $ext.Format($false)
                    if ($s -match 'RFC822 Name=([^,\s]+)') { return $matches[1] }
                }
            }
            # Fall back to Subject E= only if it looks like a real email
            if ($cert.Subject -match '(?:E|emailAddress)=([^,]+)' -and $matches[1] -match '@') {
                return $matches[1].Trim()
            }
            return ""
        }
    }
    return ""
}

function Get-SigningCerts([string]$cnFilter, [string]$snFilter) {
    $result = [System.Collections.Generic.List[object]]::new()
    foreach ($storeScope in @("CurrentUser", "LocalMachine")) {
        try {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store(
                "MY",
                [System.Security.Cryptography.X509Certificates.StoreLocation]$storeScope
            )
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            foreach ($c in $store.Certificates) {
                if (-not $c.HasPrivateKey)       { continue }
                if ($c.NotAfter -lt (Get-Date))  { continue }
                # Skip self-signed certs (device/system certs)
                if ($c.Subject -eq $c.Issuer)    { continue }
                # Skip emBridge internal TLS cert
                if ($c.Issuer -match 'eMudhra Local CA') { continue }
                # Skip Windows GUID-style device certs
                $cn = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
                if ($cn -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { continue }
                if ($cn -match '^trust_')        { continue }
                if ($cnFilter -and $c.Subject -notlike "*$cnFilter*") { continue }
                if ($snFilter -and $c.SerialNumber -ne $snFilter.ToUpper()) { continue }
                $result.Add($c)
            }
            $store.Close()
        } catch {}
    }
    return $result
}

function New-ErrXml([string]$cmd, [string]$txn, [string]$mac, [string]$code, [string]$msg) {
    $ts  = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")
    $msg = $msg -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;'
    return "<response>`r`n<command>$cmd</command>`r`n<ts>$ts</ts>`r`n<mac>$mac</mac>`r`n<txn>$txn</txn>`r`n<status>failed</status>`r`n<error code=`"$code`">$msg</error>`r`n</response>`r`n"
}

# ── Command: pkiNetworkCertExt ────────────────────────────────────────────────
function Invoke-CertExt([string]$body, [string]$txn, [string]$mac) {
    $cnFilter = if ($body -match "name=[`"']CN[`"']>([^<]*)<")  { $matches[1] } else { "" }
    $snFilter = if ($body -match "name=[`"']SN[`"']>([^<]*)<")  { $matches[1] } else { "" }

    [array]$certs = @(Get-SigningCerts $cnFilter $snFilter)
    Write-Host "  certs found: $($certs.Count)" -ForegroundColor DarkGray

    if ($certs.Count -eq 0) {
        return New-ErrXml "pkiNetworkCertExt" $txn $mac "ER-01" `
            "No valid signing certificates found. Ensure your USB DSC token is inserted and recognised by Windows."
    }

    # Use the first (and typically only) valid DSC
    $c = $certs[0]

    # Issuer CN becomes the CA label expected by decodeCertificate()
    $issuerCN = if ($c.Issuer -match 'CN=([^,]+)') { $matches[1].Trim() } else { $c.Issuer }

    $cnVal     = [System.Security.SecurityElement]::Escape((Get-CertField $c 'CN'))
    $snVal     = $c.SerialNumber
    $expiryVal = $c.NotAfter.ToString("dd-MM-yyyy")
    $caVal     = [System.Security.SecurityElement]::Escape($issuerCN)
    $certB64   = [Convert]::ToBase64String($c.RawData)

    Write-Host "  [$snVal] $cnVal  exp=$expiryVal  CA=$caVal" -ForegroundColor Gray

    # Build inner XML — the page JS calls atob(<data>) then parses it,
    # reading <attribute name="CN/SN/Expiry Date/CA"> and <X509Certificate>.
    $innerXml = "<certInfo>" +
        "<attribute name=""CN"">$cnVal</attribute>" +
        "<attribute name=""SN"">$snVal</attribute>" +
        "<attribute name=""Expiry Date"">$expiryVal</attribute>" +
        "<attribute name=""CA"">$caVal</attribute>" +
        "<X509Certificate>$certB64</X509Certificate>" +
        "</certInfo>"

    $innerB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($innerXml))

    $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")
    return "<response>`r`n<command>pkiNetworkCertExt</command>`r`n<ts>$ts</ts>`r`n<mac>$mac</mac>`r`n<txn>$txn</txn>`r`n<status>ok</status>`r`n<data>$innerB64</data>`r`n</response>`r`n"
}

# ── Command: pkiNetworkSign — embeds a real PDF signature ─────────────────────
function Invoke-Sign([string]$body, [string]$txn, [string]$mac, [string]$cmd) {
    Initialize-Signing
    if (-not $script:SignReady) {
        return New-ErrXml $cmd $txn $mac "ER-20" `
            "PDF signing engine unavailable. First run needs internet to fetch iTextSharp; check your connection and retry."
    }

    # Signer is identified by serial number (SN attribute), not by an embedded cert.
    $snFilter = if ($body -match "name=[`"']SN[`"']>([^<]*)<") { $matches[1].Trim() } else { "" }

    # Visible-signature placement from the <pdf> block.
    $page = if ($body -match '<page>\s*([0-9]+)\s*</page>') { [int]$matches[1] } else { 1 }
    $cx = 10.0; $cy = 10.0; $cw = 200.0; $ch = 100.0
    if ($body -match '<cood>\s*([0-9]+)\s*,\s*([0-9]+)\s*</cood>') { $cx = [double]$matches[1]; $cy = [double]$matches[2] }
    if ($body -match '<size>\s*([0-9]+)\s*,\s*([0-9]+)\s*</size>') { $cw = [double]$matches[1]; $ch = [double]$matches[2] }
    $reason   = if ($body -match '<reason>([^<]*)</reason>')     { $matches[1].Trim() } else { "" }
    $location = if ($body -match '<location>([^<]*)</location>') { $matches[1].Trim() } else { "" }

    $dataB64 = if ($body -match '<data>\s*([A-Za-z0-9+/\s]+=*)\s*</data>') { $matches[1] -replace '\s','' } else { "" }
    if (-not $dataB64) { return New-ErrXml $cmd $txn $mac "ER-02" "No data (PDF) in request" }

    # Find the signing certificate by serial number; fall back to any valid DSC.
    [array]$certs = @(Get-SigningCerts "" $snFilter)
    if ($certs.Count -eq 0) { [array]$certs = @(Get-SigningCerts "" "") }
    if ($certs.Count -eq 0) {
        return New-ErrXml $cmd $txn $mac "ER-03" "Signing certificate (SN=$snFilter) not found. Is the USB token inserted?"
    }
    $signingCert = $certs[0]

    try {
        $pdfBytes = [Convert]::FromBase64String($dataB64)

        $reader  = New-Object iTextSharp.text.pdf.PdfReader(, $pdfBytes)
        $baos    = New-Object System.IO.MemoryStream
        $stamper = [iTextSharp.text.pdf.PdfStamper]::CreateSignature($reader, $baos, [char]0)

        $ap = $stamper.SignatureAppearance
        if ($reason)   { $ap.Reason   = $reason }
        if ($location) { $ap.Location = $location }
        $np = $reader.NumberOfPages
        if ($page -lt 1)   { $page = 1 }
        if ($page -gt $np) { $page = $np }
        $rect = New-Object iTextSharp.text.Rectangle([float]$cx, [float]$cy, [float]($cx + $cw), [float]($cy + $ch))
        $ap.SetVisibleSignature($rect, $page, "sig1")

        $signer = New-Object WinCertSignature($signingCert)

        # Build the full cert chain (leaf + intermediates + root) for the signature.
        $parser   = New-Object Org.BouncyCastle.X509.X509CertificateParser
        $chainObj = New-Object System.Security.Cryptography.X509Certificates.X509Chain
        $chainObj.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $null = $chainObj.Build($signingCert)
        $bcList = New-Object System.Collections.Generic.List[Org.BouncyCastle.X509.X509Certificate]
        if ($chainObj.ChainElements.Count -gt 0) {
            foreach ($el in $chainObj.ChainElements) { $bcList.Add($parser.ReadCertificate($el.Certificate.RawData)) }
        } else {
            $bcList.Add($parser.ReadCertificate($signingCert.RawData))
        }
        $chain = [Org.BouncyCastle.X509.X509Certificate[]]$bcList.ToArray()

        # Detached PKCS#7 signature, SHA-256. Triggers the token PIN prompt.
        [iTextSharp.text.pdf.security.MakeSignature]::SignDetached(
            $ap, $signer, $chain, $null, $null, $null, 0,
            [iTextSharp.text.pdf.security.CryptoStandard]::CMS)

        $signed = $baos.ToArray()
        $stamper.Close(); $reader.Close()

        Write-Host "  signed PDF: $($pdfBytes.Length) -> $($signed.Length) bytes  (SN=$($signingCert.SerialNumber), page $page)" -ForegroundColor Gray
        $signedB64 = [Convert]::ToBase64String($signed)
        $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")
        return "<response>`r`n<command>$cmd</command>`r`n<ts>$ts</ts>`r`n<mac>$mac</mac>`r`n<txn>$txn</txn>`r`n<status>ok</status>`r`n<data>$signedB64</data>`r`n</response>`r`n"

    } catch {
        $msg = $_.Exception.Message
        Write-Host "  SIGN ERROR: $msg" -ForegroundColor Red
        return New-ErrXml $cmd $txn $mac "ER-10" "Signing failed: $msg"
    }
}

# ── Request loop ──────────────────────────────────────────────────────────────
$mac = Get-MacAddr
Write-Host " MAC: $mac" -ForegroundColor DarkGray
Write-Host ""

try {
    while ($listener.IsListening) {
        $ctx = $null
        try { $ctx = $listener.GetContext() } catch { break }

        $req = $ctx.Request
        $res = $ctx.Response

        # CORS — only allow requests from Indian government portal origins.
        # Echoing arbitrary origins would let any website call the signing endpoint.
        $reqOrigin = $req.Headers["Origin"]
        $corsOrigin = if ($reqOrigin -and $reqOrigin -match '^https://[a-zA-Z0-9.-]+\.(gov\.in|nic\.in)$') {
            $reqOrigin
        } else {
            "null"
        }
        $res.AddHeader("Access-Control-Allow-Origin",          $corsOrigin)
        $res.AddHeader("Access-Control-Allow-Methods",         "GET, POST, OPTIONS")
        $res.AddHeader("Access-Control-Allow-Headers",         "*")
        $res.AddHeader("Access-Control-Allow-Private-Network", "true")
        $res.AddHeader("Vary",                                 "Origin")

        if ($req.HttpMethod -eq "OPTIONS") {
            $res.StatusCode       = 204
            $res.ContentLength64  = 0
            $res.Close()
            continue
        }

        $body    = (New-Object System.IO.StreamReader($req.InputStream)).ReadToEnd()
        $command = if ($body -match '<command>([^<]+)</command>') { $matches[1].Trim() } else { "unknown" }
        $txn     = if ($body -match '<txn>([^<]*)</txn>')         { $matches[1].Trim() } else { "" }

        Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $command  txn=$txn" -ForegroundColor Cyan
        if ($VerboseLog) { Write-Host "  REQ: $body" -ForegroundColor DarkGray }

        $out = switch ($command) {
            "pkiNetworkCertExt"  { Invoke-CertExt $body $txn $mac; break }
            "pkiNetworkSign"     { Invoke-Sign $body $txn $mac $command; break }
            "pkiNetworkCMS"      { Invoke-Sign $body $txn $mac $command; break }
            "pkiNetworkSignHash" { Invoke-Sign $body $txn $mac $command; break }
            "pkiNetworkHashSign" { Invoke-Sign $body $txn $mac $command; break }
            "pkiNetworkCertSign" { Invoke-Sign $body $txn $mac $command; break }
            default {
                Write-Host "  *** UNHANDLED: $command ***" -ForegroundColor Yellow
                Write-Host "  Body: $body"                  -ForegroundColor DarkYellow
                New-ErrXml $command $txn $mac "ER-99" "Unhandled command - logged. Please share the terminal output so the proxy can be updated."
            }
        }

        if ($VerboseLog) { Write-Host "  RES: $out" -ForegroundColor DarkGray }

        $bytes                = [System.Text.Encoding]::UTF8.GetBytes($out)
        $res.ContentType      = "text/plain; charset=utf-8"
        $res.ContentLength64  = $bytes.Length
        $res.OutputStream.Write($bytes, 0, $bytes.Length)
        $res.Close()
    }
} catch [System.Net.HttpListenerException] {
    # Ctrl+C / listener stopped — normal exit
} finally {
    if ($listener.IsListening) { $listener.Stop() }
    Write-Host "`n DSC Bridge stopped." -ForegroundColor Yellow
}
