"""Tests for EinvoiceGuard read-only CLI validator."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from einvoiceguard_cli import validator


class TestEinvoiceGuardCLI(unittest.TestCase):
    def test_no_paid_generators_in_open_core(self) -> None:
        for forbidden in (
            "auto_repair_invoice",
            "generate_ubl_xrechnung",
            "generate_cii_zugferd",
            "generate_hybrid_pdf",
            "generate_datev_csv",
        ):
            self.assertFalse(hasattr(validator, forbidden), f"Paid function leaked: {forbidden}")

    def test_broken_xrechnung_exits_1(self) -> None:
        fixture = ROOT / "examples" / "broken_xrechnung.xml"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "einvoiceguard_check.py"), str(fixture), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "FAIL")
        self.assertEqual(data["source_format"], "UBL-2.1")
        self.assertGreater(data["error_count"], 0)

    def test_valid_facturx_exits_0(self) -> None:
        fixture = ROOT / "examples" / "valid_facturx.xml"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "einvoiceguard_check.py"), str(fixture), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(data["score"], 100)

    def test_iban_mod97(self) -> None:
        self.assertTrue(validator.validate_iban_mod97("DE89370400440532013000"))
        self.assertFalse(validator.validate_iban_mod97("DE89370400440532013001"))

    def test_exact_one_cent_and_brco_rule_ids(self) -> None:
        # Base valid French Factur-X CII invoice
        base = validator.parse_invoice_xml((ROOT / "examples" / "valid_facturx.xml").read_text(encoding="utf-8"))
        self.assertEqual(validator.validate_invoice(base)["status"], "PASS")

        # 0.01 EUR mismatch on BT-112 -> must fail with BR-CO-15
        bad_gross = json.loads(json.dumps(base))
        bad_gross["totals"]["tax_inclusive"] = 2400.01
        bad_gross["totals"]["payable_amount"] = 2400.01
        v_gross = validator.validate_invoice(bad_gross)
        self.assertEqual(v_gross["status"], "FAIL")
        self.assertIn("BR-CO-15", {f["rule_id"] for f in v_gross["findings"]})

        # 0.01 EUR mismatch on BT-109 -> must fail with BR-CO-13
        bad_net = json.loads(json.dumps(base))
        bad_net["totals"]["tax_exclusive"] = 2400.01
        v_net = validator.validate_invoice(bad_net)
        self.assertIn("BR-CO-13", {f["rule_id"] for f in v_net["findings"]})

        # 0.01 EUR mismatch on BT-115 -> must fail with BR-CO-16
        bad_pay = json.loads(json.dumps(base))
        bad_pay["totals"]["payable_amount"] = 2399.99
        v_pay = validator.validate_invoice(bad_pay)
        self.assertIn("BR-CO-16", {f["rule_id"] for f in v_pay["findings"]})

        # Valid prepaid amount (BT-113) -> must pass
        prepaid = json.loads(json.dumps(base))
        prepaid["totals"]["prepaid_amount"] = 400.0
        prepaid["totals"]["payable_amount"] = 2000.0
        self.assertEqual(validator.validate_invoice(prepaid)["status"], "PASS")

        # Valid document-level allowance (BT-107) on 2400.00 EUR AE (0% VAT) -> must pass
        allowance = json.loads(json.dumps(base))
        allowance["totals"]["allowance_total"] = 100.0
        allowance["totals"]["tax_exclusive"] = 2300.0
        allowance["totals"]["tax_amount"] = 0.0
        allowance["totals"]["tax_inclusive"] = 2300.0
        allowance["totals"]["payable_amount"] = 2300.0
        self.assertEqual(validator.validate_invoice(allowance)["status"], "PASS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
