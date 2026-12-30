"""Command-line interface for EinvoiceGuard read-only EN 16931 validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .validator import (
    compute_sha256,
    extract_xml_from_pdf,
    parse_csv_invoice,
    parse_invoice_xml,
    parse_stripe_json,
    validate_invoice,
)


def inspect_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    suffix = path.suffix.lower()

    if raw.startswith(b"%PDF") or suffix == ".pdf":
        extracted_xml, note = extract_xml_from_pdf(raw)
        if not extracted_xml:
            raise ValueError(note or "No embedded ZUGFeRD / Factur-X XML found in PDF.")
        doc = parse_invoice_xml(extracted_xml)
        source_format = "ZUGFeRD-PDF"
    else:
        text = raw.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
        if not text:
            raise ValueError("Input file is empty.")
        if text.startswith("<") or suffix == ".xml":
            doc = parse_invoice_xml(text)
            source_format = str(doc.get("syntax") or "XML")
            note = f"Parsed structured {source_format} XML natively (0 OCR calls)."
        elif text.startswith("{") or suffix == ".json":
            doc = parse_stripe_json(text)
            source_format = "STRIPE-JSON"
            note = "Converted Stripe Invoice JSON to EN 16931 model for validation."
        elif suffix == ".csv" or ("," in text.splitlines()[0] or ";" in text.splitlines()[0]):
            doc = parse_csv_invoice(text)
            source_format = "CSV"
            note = "Parsed CSV billing table into EN 16931 model for validation."
        else:
            raise ValueError("Unsupported format. Use XML, Hybrid ZUGFeRD PDF, Stripe JSON, or CSV.")

    validation = validate_invoice(doc, existing_fingerprints=set())
    totals = doc.get("totals") or {}
    return {
        "file": str(path),
        "source_format": source_format,
        "note": note,
        "sha256": compute_sha256(raw),
        "invoice_number": doc.get("invoice_number") or "",
        "currency": doc.get("currency") or "EUR",
        "gross_amount": float(totals.get("payable_amount", 0.0)),
        **validation,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="einvoiceguard-check",
        description="Zero-dependency EU EN 16931 / XRechnung 3.0.2 / ZUGFeRD 2.2 read-only validator.",
    )
    parser.add_argument("files", nargs="+", help="Path(s) to XML, ZUGFeRD PDF, Stripe JSON, or CSV invoice file(s).")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors.")
    args = parser.parse_args(argv)

    results: list[dict[str, Any]] = []
    exit_code = 0

    for target in args.files:
        path = Path(target)
        if not path.is_file():
            err = {"file": str(path), "status": "ERROR", "error": "File not found."}
            results.append(err)
            exit_code = 1
            if not args.json:
                print(f"[ERROR] {path}: File not found.", file=sys.stderr)
            continue

        try:
            res = inspect_file(path)
        except Exception as exc:
            err = {"file": str(path), "status": "ERROR", "error": str(exc)}
            results.append(err)
            exit_code = 1
            if not args.json:
                print(f"[ERROR] {path}: {exc}", file=sys.stderr)
            continue

        results.append(res)
        failed = res["error_count"] > 0 or (args.strict and res["warning_count"] > 0)
        if failed:
            exit_code = 1

        if not args.json:
            print(
                f"[{res['status']}] {path.name} ({res['source_format']}) "
                f"score={res['score']}/100 errors={res['error_count']} warnings={res['warning_count']}"
            )
            for f in res["findings"]:
                sev = str(f.get("severity") or "warning").upper()
                rule = f.get("rule_id") or f.get("rule") or f.get("code") or "RULE"
                msg = f.get("message") or f.get("description") or ""
                print(f"  - [{sev}] {rule}: {msg}")
            if failed:
                print(
                    "  Tip: Try free web check or 1-click Auto-Repair + DATEV/PDF exports at "
                    "https://einvoiceguard.yuanshandai.com/?ref=github-cli"
                )

    if args.json:
        output = results[0] if len(results) == 1 else {"results": results, "count": len(results)}
        print(json.dumps(output, indent=2, ensure_ascii=False))

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
