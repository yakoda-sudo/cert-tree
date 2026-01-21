# cert-tree

Inspect and visualize the TLS certificate chain for a domain using `openssl s_client`,
with a tree-like display, expiry status, and SHA1 fingerprints.

## Requirements

- Python 3.8+
- `openssl` on your PATH

## Usage

```bash
./cert-tree.py <domain> [port]
```

Examples:

```bash
./cert-tree.py example.com
./cert-tree.py example.com 8443
```

## Example output

```text
Checking chain for example.com:443...
Global Verify Status: ok (0)
------------------------------------------------------------

 📁 *.example.com [Depth 0]
     Issuer: Example TLS RSA SHA256 2023 CA1
     Expiry: Mar 15 00:00:00 2026 GMT | Valid (431 days left)
     Fingerprint: 12:34:56:78:90:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78

     └─ Example TLS RSA SHA256 2023 CA1 [Depth 1]
         Issuer: Example Root CA
         Expiry: Dec 31 23:59:59 2030 GMT | Valid (2410 days left)
         Fingerprint: AB:CD:EF:12:34:56:78:90:AB:CD:EF:12:34:56:78:90:AB:CD:EF:12

         └─ Example Root CA [SELF-SIGNED]
             Issuer: Example Root CA
             Expiry: Dec 31 23:59:59 2037 GMT | Valid (4940 days left)
             Fingerprint: FE:DC:BA:09:87:65:43:21:FE:DC:BA:09:87:65:43:21:FE:DC:BA:09
```

## Notes

- Colors are shown only when stdout is a TTY.
- The script exits with usage help if no domain is provided.
