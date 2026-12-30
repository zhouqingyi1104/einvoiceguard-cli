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


if __name__ == "__main__":
    unittest.main(verbosity=2)
