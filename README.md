# CertiTrust RSA v5

**Title:** Tamper-Localized Academic Credential Verification using RSA-2048, Revocation Registry & Audit Logs

## Key Features
1. **Core RSA-2048 Digital Signature** (Private Key signs SHA-256 hash; Public Key verifies)
2. **Auto-Generated Certificate ID** (`CERT-2026-0001`, `CERT-2026-0002`, ...)
3. **Standardized Department Dropdown**
4. **Downloadable Final Certificate** (PNG image with QR code, Print/PDF, and JSON)
5. **Instant Tamper Localization** — highlights the exact field altered (e.g., CGPA `8.20` -> `9.80`)
6. **Certificate Revocation Registry** — Admin can revoke/restore certificates
7. **Real-Time Verification Audit Log** — records every check in SQLite

## Run
```bash
pip install -r requirements.txt
python app.py
```
- **Admin Login & Issuer Portal:** `http://127.0.0.1:5000/` (`admin` / `admin123`)
- **Revocation & Audit Dashboard:** `http://127.0.0.1:5000/admin`
- **Public HR Verifier:** `http://127.0.0.1:5000/verify-page`
