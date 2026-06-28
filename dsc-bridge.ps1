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

# ── Command: pkiNetworkSign (and variants) ───────────────────────────────────
function Invoke-Sign([string]$body, [string]$txn, [string]$mac, [string]$cmd) {
    # Parse cert and data from request
    $certB64 = if ($body -match '<certdata>\s*([A-Za-z0-9+/\s]+=*)\s*</certdata>') { $matches[1] -replace '\s','' } else { "" }
    $dataB64 = if ($body -match '<data>\s*([A-Za-z0-9+/\s]+=*)\s*</data>')         { $matches[1] -replace '\s','' } else { "" }

    if (-not $certB64) { return New-ErrXml $cmd $txn $mac "ER-02" "No certdata in request" }

    try {
        $certBytes = [Convert]::FromBase64String($certB64)
        $reqCert   = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certBytes)

        # Locate the matching cert with private key in Windows store
        $signingCert = $null
        foreach ($scope in @("CurrentUser","LocalMachine")) {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store(
                "MY", [System.Security.Cryptography.X509Certificates.StoreLocation]$scope)
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
            $match = $store.Certificates |
                Where-Object { $_.HasPrivateKey -and ($_.Thumbprint -eq $reqCert.Thumbprint -or $_.SerialNumber -eq $reqCert.SerialNumber) } |
                Select-Object -First 1
            $store.Close()
            if ($match) { $signingCert = $match; break }
        }

        if (-not $signingCert) {
            return New-ErrXml $cmd $txn $mac "ER-03" "Certificate not found in Windows store or has no private key"
        }

        $dataBytes = if ($dataB64) { [Convert]::FromBase64String($dataB64) } else { [byte[]]@() }

        # PKCS#7 / CMS attached signature with SHA-256
        $content = New-Object System.Security.Cryptography.Pkcs.ContentInfo([byte[]]$dataBytes)
        $cms     = New-Object System.Security.Cryptography.Pkcs.SignedCms($content, $false)
        $signer  = New-Object System.Security.Cryptography.Pkcs.CmsSigner($signingCert)
        $signer.DigestAlgorithm  = New-Object System.Security.Cryptography.Oid("2.16.840.1.101.3.4.2.1")  # SHA-256
        $signer.IncludeOption    = [System.Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
        $cms.ComputeSignature($signer, $false)   # $false = silent PIN prompt if token needs it

        $signedB64 = [Convert]::ToBase64String($cms.Encode())
        $ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")
        return "<response>`r`n<command>$cmd</command>`r`n<ts>$ts</ts>`r`n<mac>$mac</mac>`r`n<txn>$txn</txn>`r`n<status>ok</status>`r`n<signdata>$signedB64</signdata>`r`n</response>`r`n"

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
