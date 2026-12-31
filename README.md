# einvoiceguard-cli

![EinvoiceGuard EN 16931 / XRechnung 3.0 & ZUGFeRD 2.2 Validator](docs/preview.png)

Zero-dependency Python CLI validator for **EU EN 16931**, **German XRechnung 3.0.2 (UBL 2.1)**, **ZUGFeRD 2.2 / Factur-X (CII & FlateDecode Hybrid PDF)**, **Stripe Invoice JSON**, and **CSV billing tables**.

- **Try online free (0 bytes stored):** https://einvoiceguard.yuanshandai.com/?ref=github
- **Deutsch (E-Rechnung prüfen):** https://einvoiceguard.yuanshandai.com/de/?ref=github
- **Guides:** [ZUGFeRD 2.2 / Factur-X PDF Validator](https://einvoiceguard.yuanshandai.com/zugferd-validator.html?ref=github) · [DATEV Buchungsstapel CSV (DE)](https://einvoiceguard.yuanshandai.com/datev-buchungsstapel-erechnung.html?ref=github) · [Stripe JSON to XRechnung](https://einvoiceguard.yuanshandai.com/stripe-to-xrechnung.html?ref=github)
- **License:** MIT (open-core read-only validator — Python 3.11+ stdlib only, zero pip dependencies, zero OCR/LLM calls)

> **Honest Scope:** This is a deterministic **pre-flight validator** designed for fast local checks and CI pipelines. It does not replace a licensed *Steuerberater*, official KoSIT Schematron reference validation, or veraPDF PDF/A-3b certification.

## 5-Second Quickstart

```bash
git clone https://github.com/zhouqingyi1104/einvoiceguard-cli.git
cd einvoiceguard-cli

# Failing German XRechnung 3.0 example (exits 1)
python einvoiceguard_check.py examples/broken_xrechnung.xml

# Valid French Factur-X CII example (exits 0)
python einvoiceguard_check.py examples/valid_facturx.xml

# Machine-readable JSON output for CI/CD
python einvoiceguard_check.py examples/broken_xrechnung.xml --json
```

Or install as a local command:

```bash
pip install .
einvoiceguard-check invoice.xml --strict
```

## GitHub Actions CI Snippet

Drop-in composite Action (zero pip install, zero network calls):

```yaml
name: Validate E-Invoices
on: [push, pull_request]
jobs:
  check-invoices:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: zhouqingyi1104/einvoiceguard-cli@v1.1.0
        with:
          files: 'invoices/*.xml invoices/*.pdf'
          strict: 'true'
          json: 'false'
```

## What It Checks (22 Deterministic Rules)

- **Core EN 16931 (`BR-01`..`BR-16`, `BR-CO-04/09/10/13/14/15`, `BR-S-05`, `BR-E-05/10`)**: mandatory invoice metadata, seller/buyer identities, line/tax/gross `Decimal` arithmetic, rounding drift detection, § 19 UStG & Reverse Charge `BT-120` legal exemption checks.
- **German XRechnung (`BR-DE-01/02/15/17/21`)**: `BT-10` BuyerReference / Leitweg-ID, Seller Contact Point, `BT-34` Electronic Address (`EM`).
- **Payment & Tax IDs**: **ISO 13616 Mod-97 IBAN checksum** + EU VAT ID regex validation.
- **Multi-format input (0 OCR)**: UBL 2.1 XML, UN/CEFACT CII XML, FlateDecode embedded ZUGFeRD / Factur-X PDF streams, raw Stripe Invoice JSON, and CSV.

## Free CLI vs Paid Local Workbench

| Capability | `einvoiceguard-cli` (MIT, Free) | [Solo Local (€39 one-time)](https://einvoiceguard.yuanshandai.com/?ref=github-table) | [Stripe & API Bridge (€19/mo)](https://einvoiceguard.yuanshandai.com/stripe-to-xrechnung.html?ref=github-table) |
| :--- | :---: | :---: | :---: |
| 22 EN 16931 & `BR-DE-*` validation rules | Yes | Yes | Yes |
| Hybrid ZUGFeRD PDF & Stripe JSON parsing | Yes | Yes | Yes |
| **1-Click Auto-Repair (with field diff log)** | — | **Yes** | **Yes** |
| **Export XRechnung XML, ZUGFeRD XML & Hybrid PDF** | — | **Yes** | **Yes** |
| **DATEV Buchungsstapel CSV export** | — | **Yes** | **Yes** |
| **Local SQLite GoBD SHA-256 archive + Duplicate Guard** | — | **Yes** | **Yes** |
| **Self-hosted REST API for n8n / Zapier / batch Stripe** | — | — | **Yes** |

Need a German Lexoffice / sevDesk alternative without €360–€400/yr cloud lock-in?  
Compare options at https://einvoiceguard.yuanshandai.com/lexoffice-alternative.html?ref=github
