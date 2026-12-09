# X.509 Certificate Extension Inspection with Windows Built-in Tools

A reusable workflow for inspecting an X.509 certificate's extensions with only built-in Windows tooling (`certutil` + PowerShell), aimed at spotting data hidden in non-critical or legacy extensions such as the **Netscape Comment** (OID `2.16.840.1.113730.1.13`).

> All values below are placeholders. No certificates or private keys are included in this repository.

---

## 1. Why Extensions Matter

Certificates can carry arbitrary data in extensions that most clients ignore. That makes them useful for:

- **Data leakage:** internal hostnames, usernames, build info, or secrets left in comments by careless tooling.
- **Covert channels / staging:** attackers tucking Base64 data or configuration into a self-signed cert served by C2 infrastructure.
- **Fingerprinting:** odd or legacy extensions can tie certificates to the same toolkit or operator.

Extensions worth checking:

| Extension | OID | Notes |
|---|---|---|
| Netscape Comment | `2.16.840.1.113730.1.13` | Legacy free-text (IA5String). Accepts any data. |
| Netscape Cert Type | `2.16.840.1.113730.1.1` | Legacy usage flags |
| Subject Alternative Name | `2.5.29.17` | Hostnames/IPs; can expose internal names |
| Certificate Policies | `2.5.29.32` | Policy OIDs and user-notice text |
| Authority Info Access | `1.3.6.1.5.5.7.1.1` | OCSP/CA-issuer URLs, sometimes attacker-controlled |
| CRL Distribution Points | `2.5.29.31` | URLs that can be used for beaconing |
| Any private/unknown OID | `1.3.6.1.4.1.*` | Vendor-specific; always worth decoding |

---

## 2. Safe Handling

- Treat a private key that came with a cert (`key.pem`) as **sensitive**. Inspecting the certificate doesn't need it. Don't open, copy, or commit it.
- Work on copies inside an analysis folder; don't import untrusted certs into the Windows certificate store (`certutil -addstore`).

---

## 3. Dump the Certificate with `certutil`

`certutil -dump` parses PEM or DER files without installing them:

```cmd
certutil -dump cert.pem
```

What to look at in the output:

- **Subject / Issuer**: identical values mean a self-signed cert (common in C2 and lab infrastructure).
- **NotBefore / NotAfter**: very fresh or very long validity windows.
- **Public Key Algorithm**: e.g. ECC P-256 vs RSA.
- **Certificate Extensions**: each one is listed with its OID and a decoded value or hex dump.

Example (truncated, placeholder values):

```
Certificate Extensions: 1
    2.16.840.1.113730.1.13: Flags = 0, Length = 36
    Netscape Comment
        <BASE64_STRING_PLACEHOLDER>
```

Narrow the output down quickly:

```cmd
certutil -dump cert.pem | findstr /i /c:"2.16.840.1.113730" /c:"Comment" /c:"Extension"
```

Other useful `certutil` views:

```cmd
certutil -asn cert.pem        :: raw ASN.1 tree – shows extension bytes even when certutil can't name them
certutil -decode cert.pem cert.der   :: PEM ➜ DER for other tools
```

---

## 4. Decode the Extension Payload with PowerShell

If the extension value looks like Base64 (`A–Z a–z 0–9 + / =`, length a multiple of 4), decode it:

```powershell
powershell -c "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<BASE64_STRING>'))"
```

**Decode every layer.** Data is often wrapped more than once. If the output is Base64 again, run it through again:

```powershell
$s = '<BASE64_STRING>'
for ($i = 1; $i -le 5; $i++) {
    try { $s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)); "Layer ${i}: $s" }
    catch { break }   # stop when the output is no longer valid Base64
}
```

If the output is binary rather than text, look at it as hex instead:

```powershell
[BitConverter]::ToString([Convert]::FromBase64String('<BASE64_STRING>'))
```

---

## 5. Fully Scripted Inspection (PowerShell / .NET)

To list every extension without `certutil`:

```powershell
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path .\cert.pem))
$cert | Format-List Subject, Issuer, NotBefore, NotAfter, Thumbprint, SignatureAlgorithm

foreach ($ext in $cert.Extensions) {
    [pscustomobject]@{
        OID      = $ext.Oid.Value
        Name     = $ext.Oid.FriendlyName
        Critical = $ext.Critical
        Value    = $ext.Format($false)
    }
}
```

> `X509Certificate2` loads PEM files directly on .NET Core / PowerShell 7+. On Windows PowerShell 5.1, convert to DER first (`certutil -decode cert.pem cert.der`).

Pull the raw bytes of one OID:

```powershell
$raw = ($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.16.840.1.113730.1.13' }).RawData
# RawData is DER-encoded (e.g. IA5String: tag 0x16, length, then the bytes)
[Text.Encoding]::ASCII.GetString($raw, 2, $raw.Length - 2)
```

---

## 6. Cross-Platform Equivalent (OpenSSL)

```bash
openssl x509 -in cert.pem -noout -text            # full decode incl. "Netscape Comment"
openssl x509 -in cert.pem -noout -ext nsComment   # one extension (OpenSSL 1.1.1+)
echo '<BASE64_STRING>' | base64 -d
```

---

## 7. Findings Checklist

- [ ] Self-signed? (Subject == Issuer)
- [ ] Validity window reasonable?
- [ ] Every extension listed and identified by OID
- [ ] Legacy/free-text extensions (Netscape Comment, policy notices) checked for data
- [ ] Each encoded value decoded until plain text or binary is reached
- [ ] SAN / AIA / CDP URLs recorded as possible IOCs (defanged)
- [ ] Private key, if present, left untouched and reported as exposed

**Recommendation:** certificate-issuance pipelines should reject free-text extensions they don't need, and secrets should never be embedded in certificate fields. Certificates are public by design.
