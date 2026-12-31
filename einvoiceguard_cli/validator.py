"""Read-only EN 16931 / XRechnung 3.0.2 / ZUGFeRD 2.2 validator (MIT open-core).

Zero external dependencies (Python 3.11+ stdlib only).
Contains parsing and 22 deterministic validation rules + ISO 13616 Mod-97 IBAN check.
For 1-click Auto-Repair, XML/Hybrid PDF generation, DATEV CSV export & local GoBD
archiving, see https://einvoiceguard.yuanshandai.com/?ref=github-cli
"""


from __future__ import annotations

import csv
import datetime as dt
import hashlib
import html
import io
import json
import re
import zlib
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

TWO_DP = Decimal("0.01")

VALID_TYPE_CODES = {"380", "381", "384", "389", "751", "326"}
VALID_CURRENCIES = {
    "EUR", "USD", "GBP", "CHF", "PLN", "SEK", "DKK", "CZK", "HUF", "RON", "NOK", "CAD", "AUD", "JPY"
}
VALID_VAT_CATEGORIES = {"S", "Z", "E", "AE", "K", "G", "O"}

EU_VAT_PATTERNS: dict[str, str] = {
    "DE": r"^DE[0-9]{9}$",
    "AT": r"^ATU[0-9]{8}$",
    "BE": r"^BE[01][0-9]{9}$",
    "FR": r"^FR[A-Z0-9]{2}[0-9]{9}$",
    "NL": r"^NL[0-9]{9}B[0-9]{2}$",
    "IT": r"^IT[0-9]{11}$",
    "ES": r"^ES[A-Z0-9][0-9]{7}[A-Z0-9]$",
    "PL": r"^PL[0-9]{10}$",
    "IE": r"^IE[0-9A-Z+*]{8,9}$",
    "LU": r"^LU[0-9]{8}$",
    "PT": r"^PT[0-9]{9}$",
    "SE": r"^SE[0-9]{12}$",
    "DK": r"^DK[0-9]{8}$",
    "FI": r"^FI[0-9]{8}$",
    "CZ": r"^CZ[0-9]{8,10}$",
    "CH": r"^CHE[0-9]{9}(MWST|TVA|IVA)?$",
}

XRECHNUNG_PROFILE = "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0"
ZUGFERD_PROFILE = "urn:cen.eu:en16931:2017"


def q2(value: Any) -> Decimal:
    """Safely convert any numeric input to a 2-decimal-place Decimal."""
    if value is None or value == "":
        return Decimal("0.00")
    if isinstance(value, Decimal):
        return value.quantize(TWO_DP, rounding=ROUND_HALF_UP)
    s = str(value).strip().replace(" ", "")
    # Handle European comma decimals when no dot is present
    if "," in s and "." not in s:
        s = s.replace(",", ".")
    try:
        return Decimal(s).quantize(TWO_DP, rounding=ROUND_HALF_UP)
    except (InvalidOperation, ValueError):
        return Decimal("0.00")


def qraw(value: Any) -> Decimal:
    """Safely convert numeric input to Decimal without rounding."""
    if value is None or value == "":
        return Decimal("0")
    if isinstance(value, Decimal):
        return value
    s = str(value).strip().replace(" ", "")
    if "," in s and "." not in s:
        s = s.replace(",", ".")
    try:
        return Decimal(s)
    except (InvalidOperation, ValueError):
        return Decimal("0")


def fmt_dec(d: Decimal | float | int | str) -> str:
    return f"{q2(d):.2f}"


def fmt_date_102(iso_date: str) -> str:
    """Convert YYYY-MM-DD to UN/CEFACT format 102 (YYYYMMDD)."""
    cleaned = re.sub(r"[^0-9]", "", iso_date or "")
    return cleaned[:8] if len(cleaned) >= 8 else ""


def parse_any_date(raw: str) -> str:
    """Normalize YYYYMMDD or YYYY-MM-DD or Unix timestamp to YYYY-MM-DD."""
    if raw is None:
        return ""
    s = str(raw).strip()
    if not s:
        return ""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return s
    if re.fullmatch(r"\d{8}", s):
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    if re.fullmatch(r"\d{10}", s):
        try:
            return dt.datetime.fromtimestamp(int(s), tz=dt.timezone.utc).strftime("%Y-%m-%d")
        except (ValueError, OSError):
            return ""
    # Try DD.MM.YYYY
    m = re.fullmatch(r"(\d{2})\.(\d{2})\.(\d{4})", s)
    if m:
        return f"{m.group(3)}-{m.group(2)}-{m.group(1)}"
    return s


def validate_iban_mod97(iban: str) -> bool:
    """Real ISO 13616 Mod-97 IBAN checksum validator."""
    cleaned = re.sub(r"\s+", "", (iban or "")).upper()
    if len(cleaned) < 15 or len(cleaned) > 34:
        return False
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - 55))
    num_str = "".join(numeric_parts)
    # Chunked mod 97 to stay exact & fast
    rem = 0
    for i in range(0, len(num_str), 7):
        rem = int(f"{rem}{num_str[i:i + 7]}") % 97
    return rem == 1


def validate_eu_vat(vat_id: str, country_code: str = "") -> bool:
    cleaned = re.sub(r"[\s.-]+", "", (vat_id or "")).upper()
    if not cleaned:
        return False
    prefix = cleaned[:2]
    if prefix in EU_VAT_PATTERNS:
        return bool(re.fullmatch(EU_VAT_PATTERNS[prefix], cleaned))
    if country_code.upper() == "CH" and cleaned.startswith("CHE"):
        return bool(re.fullmatch(EU_VAT_PATTERNS["CH"], cleaned))
    return bool(re.fullmatch(r"^[A-Z]{2}[A-Z0-9]{6,14}$", cleaned))


def compute_sha256(content: str | bytes) -> str:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(raw).hexdigest()


def compute_fingerprint(doc: dict[str, Any]) -> str:
    """Duplicate-payment fingerprint: normalized seller VAT/name + invoice number + gross amount."""
    seller_id = re.sub(
        r"\s+", "", (doc.get("seller", {}).get("vat_id") or doc.get("seller", {}).get("name") or "")
    ).upper()
    inv_no = re.sub(r"\s+", "", str(doc.get("invoice_number") or "")).upper()
    gross = fmt_dec(doc.get("totals", {}).get("payable_amount") or doc.get("totals", {}).get("tax_inclusive") or 0)
    currency = (doc.get("currency") or "EUR").upper()
    key = f"{seller_id}|{inv_no}|{gross}|{currency}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _find_child(elem: ET.Element | None, *path: str) -> ET.Element | None:
    cur = elem
    for name in path:
        if cur is None:
            return None
        nxt = None
        for ch in cur:
            if _local_name(ch.tag) == name:
                nxt = ch
                break
        cur = nxt
    return cur


def _find_children(elem: ET.Element | None, name: str) -> list[ET.Element]:
    if elem is None:
        return []
    return [ch for ch in elem if _local_name(ch.tag) == name]


def _child_text(elem: ET.Element | None, *path: str) -> str:
    node = _find_child(elem, *path)
    if node is None or node.text is None:
        return ""
    return node.text.strip()


def extract_xml_from_pdf(pdf_bytes: bytes) -> tuple[str | None, str]:
    """Extract embedded Factur-X / ZUGFeRD / XRechnung XML stream from a hybrid PDF file.

    Supports uncompressed XML streams and FlateDecode (zlib) compressed embedded file streams
    using Python stdlib only — zero OCR / zero LLM.
    """
    if not pdf_bytes.startswith(b"%PDF"):
        return None, "Not a valid PDF header"

    # 1) Direct uncompressed XML match anywhere inside PDF
    for marker in (b"<rsm:CrossIndustryInvoice", b"<CrossIndustryInvoice", b"<ubl:Invoice", b"<Invoice"):
        idx = pdf_bytes.find(marker)
        if idx != -1:
            for end_marker in (b"</rsm:CrossIndustryInvoice>", b"</CrossIndustryInvoice>", b"</ubl:Invoice>", b"</Invoice>"):
                end_idx = pdf_bytes.find(end_marker, idx)
                if end_idx != -1:
                    chunk = pdf_bytes[idx:end_idx + len(end_marker)]
                    # Backtrack slightly if <?xml declaration precedes it
                    xml_decl = pdf_bytes.rfind(b"<?xml", max(0, idx - 120), idx)
                    if xml_decl != -1:
                        chunk = pdf_bytes[xml_decl:end_idx + len(end_marker)]
                    try:
                        return chunk.decode("utf-8"), "Extracted uncompressed embedded XML from PDF/A-3"
                    except UnicodeDecodeError:
                        return chunk.decode("latin-1", errors="replace"), "Extracted embedded XML from PDF"

    # 2) Inspect PDF stream ... endstream blocks and attempt zlib decompression
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\n?endstream", pdf_bytes, flags=re.DOTALL):
        raw_stream = m.group(1)
        candidates = [raw_stream]
        try:
            candidates.append(zlib.decompress(raw_stream))
        except zlib.error:
            try:
                candidates.append(zlib.decompress(raw_stream.strip()))
            except zlib.error:
                pass
        for cand in candidates:
            if b"CrossIndustryInvoice" in cand or b":Invoice" in cand or b"<Invoice" in cand:
                try:
                    text = cand.decode("utf-8").strip()
                except UnicodeDecodeError:
                    text = cand.decode("latin-1", errors="replace").strip()
                start = text.find("<?xml")
                if start == -1:
                    start = text.find("<")
                if start >= 0:
                    return text[start:], "Decompressed FlateDecode embedded XML from hybrid PDF"

    return None, "No embedded EN 16931 XML found inside PDF (plain PDF is NOT a legally valid EU e-invoice)"


def _parse_ubl_invoice(root: ET.Element) -> dict[str, Any]:
    """Parse UBL 2.1 Invoice (XRechnung 3.0 / Peppol BIS Billing 3.0)."""
    seller_party = _find_child(root, "AccountingSupplierParty", "Party")
    buyer_party = _find_child(root, "AccountingCustomerParty", "Party")

    seller_ep = _find_child(seller_party, "EndpointID")
    buyer_ep = _find_child(buyer_party, "EndpointID")

    seller_vat = ""
    seller_tax_no = ""
    for tax_scheme in _find_children(seller_party, "PartyTaxScheme"):
        cid = _child_text(tax_scheme, "CompanyID")
        scheme_id = _child_text(tax_scheme, "TaxScheme", "ID").upper()
        if scheme_id == "VAT" or (cid.upper().startswith(("DE", "AT", "BE", "FR", "NL", "IT", "ES", "PL")) and not seller_vat):
            seller_vat = cid
        else:
            seller_tax_no = cid

    buyer_vat = _child_text(buyer_party, "PartyTaxScheme", "CompanyID")

    payment_means = _find_child(root, "PaymentMeans")
    iban = _child_text(payment_means, "PayeeFinancialAccount", "ID")
    bic = _child_text(payment_means, "PayeeFinancialAccount", "FinancialInstitutionBranch", "ID")
    pm_code = _child_text(payment_means, "PaymentMeansCode") or "58"

    lines: list[dict[str, Any]] = []
    for idx, ln in enumerate(_find_children(root, "InvoiceLine"), start=1):
        qty_node = _find_child(ln, "InvoicedQuantity")
        qty = qraw(qty_node.text if qty_node is not None else "1")
        unit_code = qty_node.attrib.get("unitCode", "C62") if qty_node is not None else "C62"
        line_net = q2(_child_text(ln, "LineExtensionAmount"))
        unit_price = q2(_child_text(ln, "Price", "PriceAmount"))
        vat_cat = _child_text(ln, "Item", "ClassifiedTaxCategory", "ID") or "S"
        vat_rate = q2(_child_text(ln, "Item", "ClassifiedTaxCategory", "Percent"))
        lines.append({
            "id": _child_text(ln, "ID") or str(idx),
            "name": _child_text(ln, "Item", "Name") or _child_text(ln, "Item", "Description"),
            "quantity": float(qty),
            "unit_code": unit_code,
            "unit_price": float(unit_price),
            "line_net": float(line_net),
            "vat_category": vat_cat.upper(),
            "vat_rate": float(vat_rate),
        })

    tax_total = _find_child(root, "TaxTotal")
    tax_breakdowns: list[dict[str, Any]] = []
    exemption_reason = ""
    for sub in _find_children(tax_total, "TaxSubtotal"):
        cat = _child_text(sub, "TaxCategory", "ID").upper() or "S"
        rate = q2(_child_text(sub, "TaxCategory", "Percent"))
        reason = _child_text(sub, "TaxCategory", "TaxExemptionReason")
        if reason and not exemption_reason:
            exemption_reason = reason
        tax_breakdowns.append({
            "category": cat,
            "rate": float(rate),
            "taxable_amount": float(q2(_child_text(sub, "TaxableAmount"))),
            "tax_amount": float(q2(_child_text(sub, "TaxAmount"))),
            "exemption_reason": reason,
        })

    lmt = _find_child(root, "LegalMonetaryTotal")
    totals = {
        "line_extension": float(q2(_child_text(lmt, "LineExtensionAmount"))),
        "allowance_total": float(q2(_child_text(lmt, "AllowanceTotalAmount"))),
        "charge_total": float(q2(_child_text(lmt, "ChargeTotalAmount"))),
        "tax_exclusive": float(q2(_child_text(lmt, "TaxExclusiveAmount"))),
        "tax_amount": float(q2(_child_text(tax_total, "TaxAmount"))),
        "tax_inclusive": float(q2(_child_text(lmt, "TaxInclusiveAmount"))),
        "prepaid_amount": float(q2(_child_text(lmt, "PrepaidAmount"))),
        "rounding_amount": float(q2(_child_text(lmt, "PayableRoundingAmount"))),
        "payable_amount": float(q2(_child_text(lmt, "PayableAmount"))),
    }

    return {
        "syntax": "UBL-2.1",
        "profile_id": _child_text(root, "CustomizationID"),
        "invoice_number": _child_text(root, "ID"),
        "issue_date": parse_any_date(_child_text(root, "IssueDate")),
        "due_date": parse_any_date(_child_text(root, "DueDate")),
        "type_code": _child_text(root, "InvoiceTypeCode") or "380",
        "currency": (_child_text(root, "DocumentCurrencyCode") or "EUR").upper(),
        "buyer_reference": _child_text(root, "BuyerReference"),
        "note": _child_text(root, "Note"),
        "exemption_reason": exemption_reason,
        "seller": {
            "name": _child_text(seller_party, "PartyLegalEntity", "RegistrationName")
            or _child_text(seller_party, "PartyName", "Name"),
            "vat_id": seller_vat,
            "tax_number": seller_tax_no,
            "endpoint_id": seller_ep.text.strip() if seller_ep is not None and seller_ep.text else "",
            "endpoint_scheme": seller_ep.attrib.get("schemeID", "") if seller_ep is not None else "",
            "street": _child_text(seller_party, "PostalAddress", "StreetName"),
            "city": _child_text(seller_party, "PostalAddress", "CityName"),
            "postal_code": _child_text(seller_party, "PostalAddress", "PostalZone"),
            "country": _child_text(seller_party, "PostalAddress", "Country", "IdentificationCode").upper(),
            "contact_name": _child_text(seller_party, "Contact", "Name"),
            "contact_phone": _child_text(seller_party, "Contact", "Telephone"),
            "contact_email": _child_text(seller_party, "Contact", "ElectronicMail"),
        },
        "buyer": {
            "name": _child_text(buyer_party, "PartyLegalEntity", "RegistrationName")
            or _child_text(buyer_party, "PartyName", "Name"),
            "vat_id": buyer_vat,
            "endpoint_id": buyer_ep.text.strip() if buyer_ep is not None and buyer_ep.text else "",
            "endpoint_scheme": buyer_ep.attrib.get("schemeID", "") if buyer_ep is not None else "",
            "street": _child_text(buyer_party, "PostalAddress", "StreetName"),
            "city": _child_text(buyer_party, "PostalAddress", "CityName"),
            "postal_code": _child_text(buyer_party, "PostalAddress", "PostalZone"),
            "country": _child_text(buyer_party, "PostalAddress", "Country", "IdentificationCode").upper(),
        },
        "payment": {
            "means_code": pm_code,
            "iban": iban,
            "bic": bic,
            "terms": _child_text(root, "PaymentTerms", "Note"),
        },
        "lines": lines,
        "tax_breakdowns": tax_breakdowns,
        "totals": totals,
    }


def _parse_cii_invoice(root: ET.Element) -> dict[str, Any]:
    """Parse UN/CEFACT CrossIndustryInvoice (ZUGFeRD 2.2 / Factur-X)."""
    ctx = _find_child(root, "ExchangedDocumentContext")
    ex_doc = _find_child(root, "ExchangedDocument")
    txn = _find_child(root, "SupplyChainTradeTransaction")
    agreement = _find_child(txn, "ApplicableHeaderTradeAgreement")
    settlement = _find_child(txn, "ApplicableHeaderTradeSettlement")

    seller = _find_child(agreement, "SellerTradeParty")
    buyer = _find_child(agreement, "BuyerTradeParty")

    seller_vat = ""
    seller_tax_no = ""
    for reg in _find_children(seller, "SpecifiedTaxRegistration"):
        id_node = _find_child(reg, "ID")
        if id_node is not None and id_node.text:
            sid = id_node.attrib.get("schemeID", "").upper()
            val = id_node.text.strip()
            if sid == "VA" or (not seller_vat and val[:2].isalpha()):
                seller_vat = val
            else:
                seller_tax_no = val

    buyer_vat = ""
    for reg in _find_children(buyer, "SpecifiedTaxRegistration"):
        id_node = _find_child(reg, "ID")
        if id_node is not None and id_node.text:
            buyer_vat = id_node.text.strip()
            break

    seller_uri = _find_child(seller, "URIUniversalCommunication", "URIID")
    buyer_uri = _find_child(buyer, "URIUniversalCommunication", "URIID")
    seller_contact = _find_child(seller, "DefinedTradeContact")

    pm = _find_child(settlement, "SpecifiedTradeSettlementPaymentMeans")
    pt = _find_child(settlement, "SpecifiedTradePaymentTerms")
    summation = _find_child(settlement, "SpecifiedTradeSettlementHeaderMonetarySummation")

    lines: list[dict[str, Any]] = []
    for idx, item in enumerate(_find_children(txn, "IncludedSupplyChainTradeLineItem"), start=1):
        line_doc = _find_child(item, "AssociatedDocumentLineDocument")
        prod = _find_child(item, "SpecifiedTradeProduct")
        l_agr = _find_child(item, "SpecifiedLineTradeAgreement")
        l_del = _find_child(item, "SpecifiedLineTradeDelivery")
        l_set = _find_child(item, "SpecifiedLineTradeSettlement")
        qty_node = _find_child(l_del, "BilledQuantity")
        qty = qraw(qty_node.text if qty_node is not None else "1")
        unit_code = qty_node.attrib.get("unitCode", "C62") if qty_node is not None else "C62"
        unit_price = q2(_child_text(l_agr, "NetPriceProductTradePrice", "ChargeAmount"))
        line_net = q2(_child_text(l_set, "SpecifiedTradeSettlementLineMonetarySummation", "LineTotalAmount"))
        vat_cat = _child_text(l_set, "ApplicableTradeTax", "CategoryCode") or "S"
        vat_rate = q2(_child_text(l_set, "ApplicableTradeTax", "RateApplicablePercent"))
        lines.append({
            "id": _child_text(line_doc, "LineID") or str(idx),
            "name": _child_text(prod, "Name"),
            "quantity": float(qty),
            "unit_code": unit_code,
            "unit_price": float(unit_price),
            "line_net": float(line_net),
            "vat_category": vat_cat.upper(),
            "vat_rate": float(vat_rate),
        })

    tax_breakdowns: list[dict[str, Any]] = []
    exemption_reason = ""
    for tax in _find_children(settlement, "ApplicableTradeTax"):
        cat = (_child_text(tax, "CategoryCode") or "S").upper()
        rate = q2(_child_text(tax, "RateApplicablePercent"))
        reason = _child_text(tax, "ExemptionReason")
        if reason and not exemption_reason:
            exemption_reason = reason
        tax_breakdowns.append({
            "category": cat,
            "rate": float(rate),
            "taxable_amount": float(q2(_child_text(tax, "BasisAmount"))),
            "tax_amount": float(q2(_child_text(tax, "CalculatedAmount"))),
            "exemption_reason": reason,
        })

    totals = {
        "line_extension": float(q2(_child_text(summation, "LineTotalAmount"))),
        "allowance_total": float(q2(_child_text(summation, "AllowanceTotalAmount"))),
        "charge_total": float(q2(_child_text(summation, "ChargeTotalAmount"))),
        "tax_exclusive": float(q2(_child_text(summation, "TaxBasisTotalAmount"))),
        "tax_amount": float(q2(_child_text(summation, "TaxTotalAmount"))),
        "tax_inclusive": float(q2(_child_text(summation, "GrandTotalAmount"))),
        "prepaid_amount": float(q2(_child_text(summation, "TotalPrepaidAmount"))),
        "rounding_amount": float(q2(_child_text(summation, "RoundingAmount"))),
        "payable_amount": float(q2(_child_text(summation, "DuePayableAmount"))),
    }

    return {
        "syntax": "CII-D16B",
        "profile_id": _child_text(ctx, "GuidelineSpecifiedDocumentContextParameter", "ID"),
        "invoice_number": _child_text(ex_doc, "ID"),
        "issue_date": parse_any_date(_child_text(ex_doc, "IssueDateTime", "DateTimeString")),
        "due_date": parse_any_date(_child_text(pt, "DueDateDateTime", "DateTimeString")),
        "type_code": _child_text(ex_doc, "TypeCode") or "380",
        "currency": (_child_text(settlement, "InvoiceCurrencyCode") or "EUR").upper(),
        "buyer_reference": _child_text(agreement, "BuyerReference"),
        "note": _child_text(ex_doc, "IncludedNote", "Content"),
        "exemption_reason": exemption_reason,
        "seller": {
            "name": _child_text(seller, "Name"),
            "vat_id": seller_vat,
            "tax_number": seller_tax_no,
            "endpoint_id": seller_uri.text.strip() if seller_uri is not None and seller_uri.text else "",
            "endpoint_scheme": seller_uri.attrib.get("schemeID", "") if seller_uri is not None else "",
            "street": _child_text(seller, "PostalTradeAddress", "LineOne"),
            "city": _child_text(seller, "PostalTradeAddress", "CityName"),
            "postal_code": _child_text(seller, "PostalTradeAddress", "PostcodeCode"),
            "country": _child_text(seller, "PostalTradeAddress", "CountryID").upper(),
            "contact_name": _child_text(seller_contact, "PersonName"),
            "contact_phone": _child_text(seller_contact, "TelephoneUniversalCommunication", "CompleteNumber"),
            "contact_email": _child_text(seller_contact, "EmailURIUniversalCommunication", "URIID"),
        },
        "buyer": {
            "name": _child_text(buyer, "Name"),
            "vat_id": buyer_vat,
            "endpoint_id": buyer_uri.text.strip() if buyer_uri is not None and buyer_uri.text else "",
            "endpoint_scheme": buyer_uri.attrib.get("schemeID", "") if buyer_uri is not None else "",
            "street": _child_text(buyer, "PostalTradeAddress", "LineOne"),
            "city": _child_text(buyer, "PostalTradeAddress", "CityName"),
            "postal_code": _child_text(buyer, "PostalTradeAddress", "PostcodeCode"),
            "country": _child_text(buyer, "PostalTradeAddress", "CountryID").upper(),
        },
        "payment": {
            "means_code": _child_text(pm, "TypeCode") or "58",
            "iban": _child_text(pm, "PayeePartyCreditorFinancialAccount", "IBANID"),
            "bic": _child_text(pm, "PayeeSpecifiedCreditorFinancialInstitution", "BICID"),
            "terms": _child_text(pt, "Description"),
        },
        "lines": lines,
        "tax_breakdowns": tax_breakdowns,
        "totals": totals,
    }


def parse_invoice_xml(xml_text: str) -> dict[str, Any]:
    """Parse UBL 2.1 or CII D16B XML into EinvoiceGuard normalized dict."""
    cleaned = xml_text.lstrip("\ufeff").strip()
    root = ET.fromstring(cleaned)
    root_name = _local_name(root.tag)
    if root_name == "Invoice":
        return _parse_ubl_invoice(root)
    if root_name == "CrossIndustryInvoice":
        return _parse_cii_invoice(root)
    raise ValueError(f"Unsupported XML root element <{root_name}>. Expected UBL <Invoice> or CII <CrossIndustryInvoice>.")


def parse_stripe_json(raw_json: str) -> dict[str, Any]:
    """Bridge Stripe Invoice JSON (API v2024/2026 payload) to normalized EN 16931 model."""
    data = json.loads(raw_json)
    if isinstance(data, dict) and "data" in data and isinstance(data["data"], dict) and "object" in data["data"]:
        # Support Stripe webhook envelope { "type": "invoice.finalized", "data": { "object": {...} } }
        data = data["data"]["object"]

    currency = str(data.get("currency") or "eur").upper()
    issue_date = parse_any_date(data.get("created") or dt.date.today().isoformat())
    due_date = parse_any_date(data.get("due_date") or "")
    if not due_date and issue_date:
        try:
            due_date = (dt.date.fromisoformat(issue_date) + dt.timedelta(days=14)).isoformat()
        except ValueError:
            due_date = ""

    # Stripe stores amounts in minor units (cents) unless explicitly decimal
    cents_mode = bool(
        isinstance(data.get("total"), int)
        and (data.get("object") == "invoice" or "amount_due" in data or "subtotal" in data)
    )

    def from_minor(val: Any) -> Decimal:
        if val is None:
            return Decimal("0.00")
        d = qraw(val)
        return (d / Decimal("100")).quantize(TWO_DP, rounding=ROUND_HALF_UP) if cents_mode else q2(d)

    cust_addr = data.get("customer_address") or {}
    acct_addr = data.get("seller_address") or {}
    cust_tax_ids = data.get("customer_tax_ids") or []
    buyer_vat = ""
    if cust_tax_ids and isinstance(cust_tax_ids, list):
        buyer_vat = str(cust_tax_ids[0].get("value") or "")
    elif data.get("customer_vat"):
        buyer_vat = str(data["customer_vat"])

    acct_tax_ids = data.get("account_tax_ids") or []
    seller_vat = str(data.get("seller_vat") or "")
    if not seller_vat and acct_tax_ids and isinstance(acct_tax_ids, list):
        first = acct_tax_ids[0]
        seller_vat = str(first.get("value") if isinstance(first, dict) else first)

    raw_lines = []
    if isinstance(data.get("lines"), dict):
        raw_lines = data["lines"].get("data") or []
    elif isinstance(data.get("lines"), list):
        raw_lines = data["lines"]

    lines: list[dict[str, Any]] = []
    for idx, ln in enumerate(raw_lines, start=1):
        qty = qraw(ln.get("quantity") or 1)
        line_net = from_minor(ln.get("amount"))
        unit_price = (line_net / qty).quantize(TWO_DP, rounding=ROUND_HALF_UP) if qty else line_net
        tax_rates = ln.get("tax_rates") or []
        vat_rate = q2(tax_rates[0].get("percentage")) if tax_rates and isinstance(tax_rates[0], dict) else q2(ln.get("vat_rate", 19))
        vat_cat = str(ln.get("vat_category") or ("S" if vat_rate > 0 else "AE")).upper()
        lines.append({
            "id": str(ln.get("id") or idx),
            "name": str(ln.get("description") or f"Subscription Item {idx}"),
            "quantity": float(qty),
            "unit_code": str(ln.get("unit_code") or "C62"),
            "unit_price": float(unit_price),
            "line_net": float(line_net),
            "vat_category": vat_cat,
            "vat_rate": float(vat_rate),
        })

    line_ext = sum((q2(x["line_net"]) for x in lines), Decimal("0.00"))
    tax_amt = from_minor(data.get("tax")) if data.get("tax") is not None else sum(
        (q2(q2(x["line_net"]) * q2(x["vat_rate"]) / Decimal("100")) for x in lines), Decimal("0.00")
    )
    gross = from_minor(data.get("total")) if data.get("total") is not None else (line_ext + tax_amt)

    doc: dict[str, Any] = {
        "syntax": "STRIPE-JSON",
        "profile_id": XRECHNUNG_PROFILE,
        "invoice_number": str(data.get("number") or data.get("id") or ""),
        "issue_date": issue_date,
        "due_date": due_date,
        "type_code": "380",
        "currency": currency,
        "buyer_reference": str((data.get("metadata") or {}).get("buyer_reference") or data.get("buyer_reference") or ""),
        "note": str(data.get("description") or "Imported from Stripe Invoice JSON"),
        "exemption_reason": str((data.get("metadata") or {}).get("exemption_reason") or ""),
        "seller": {
            "name": str(data.get("account_name") or data.get("seller_name") or ""),
            "vat_id": seller_vat,
            "tax_number": str(data.get("seller_tax_number") or ""),
            "endpoint_id": str(data.get("seller_email") or ""),
            "endpoint_scheme": "EM" if data.get("seller_email") else "",
            "street": str(acct_addr.get("line1") or ""),
            "city": str(acct_addr.get("city") or ""),
            "postal_code": str(acct_addr.get("postal_code") or ""),
            "country": str(acct_addr.get("country") or "DE").upper(),
            "contact_name": str(data.get("seller_contact_name") or data.get("account_name") or ""),
            "contact_phone": str(data.get("seller_phone") or ""),
            "contact_email": str(data.get("seller_email") or ""),
        },
        "buyer": {
            "name": str(data.get("customer_name") or ""),
            "vat_id": buyer_vat,
            "endpoint_id": str(data.get("customer_email") or ""),
            "endpoint_scheme": "EM" if data.get("customer_email") else "",
            "street": str(cust_addr.get("line1") or ""),
            "city": str(cust_addr.get("city") or ""),
            "postal_code": str(cust_addr.get("postal_code") or ""),
            "country": str(cust_addr.get("country") or "DE").upper(),
        },
        "payment": {
            "means_code": "58",
            "iban": str(data.get("seller_iban") or (data.get("metadata") or {}).get("iban") or ""),
            "bic": str(data.get("seller_bic") or (data.get("metadata") or {}).get("bic") or ""),
            "terms": str(data.get("footer") or "Payable within 14 days net."),
        },
        "lines": lines,
        "tax_breakdowns": _build_tax_breakdowns(lines, str((data.get("metadata") or {}).get("exemption_reason") or "")),
        "totals": {
            "line_extension": float(line_ext),
            "tax_exclusive": float(line_ext),
            "tax_amount": float(tax_amt),
            "tax_inclusive": float(gross),
            "payable_amount": float(gross),
        },
    }
    return doc


def parse_csv_invoice(raw_csv: str) -> dict[str, Any]:
    """Parse a CSV table of line items for one invoice into normalized EN 16931 model."""
    sample = raw_csv[:1024]
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    reader = csv.DictReader(io.StringIO(raw_csv.lstrip("\ufeff")), delimiter=delimiter)
    rows = [r for r in reader if any((v or "").strip() for v in r.values())]
    if not rows:
        raise ValueError("CSV contains no data rows.")
    first = rows[0]

    def g(row: dict[str, Any], *keys: str, default: str = "") -> str:
        for k in keys:
            for rk, rv in row.items():
                if rk and rk.strip().lower() == k.lower() and rv is not None and str(rv).strip() != "":
                    return str(rv).strip()
        return default

    lines: list[dict[str, Any]] = []
    for idx, row in enumerate(rows, start=1):
        qty = qraw(g(row, "quantity", "qty", default="1"))
        unit_price = q2(g(row, "unit_price", "price", default="0"))
        net_raw = g(row, "line_net", "net_amount")
        line_net = q2(net_raw) if net_raw else (qty * unit_price).quantize(TWO_DP, rounding=ROUND_HALF_UP)
        vat_rate = q2(g(row, "vat_rate", "tax_rate", default="19"))
        vat_cat = g(row, "vat_category", "tax_category", default="S" if vat_rate > 0 else "E").upper()
        lines.append({
            "id": g(row, "line_id", default=str(idx)),
            "name": g(row, "item_name", "description", "product", default=f"Line Item {idx}"),
            "quantity": float(qty),
            "unit_code": g(row, "unit_code", default="HUR"),
            "unit_price": float(unit_price),
            "line_net": float(line_net),
            "vat_category": vat_cat,
            "vat_rate": float(vat_rate),
        })

    exemption_reason = g(first, "exemption_reason")
    breakdowns = _build_tax_breakdowns(lines, exemption_reason)
    line_ext = sum((q2(x["line_net"]) for x in lines), Decimal("0.00"))
    tax_amt = sum((q2(b["tax_amount"]) for b in breakdowns), Decimal("0.00"))
    gross = line_ext + tax_amt
    seller_email = g(first, "seller_email")
    buyer_email = g(first, "buyer_email")

    return {
        "syntax": "CSV",
        "profile_id": XRECHNUNG_PROFILE,
        "invoice_number": g(first, "invoice_number", "number", "id"),
        "issue_date": parse_any_date(g(first, "issue_date", "date", default=dt.date.today().isoformat())),
        "due_date": parse_any_date(g(first, "due_date")),
        "type_code": g(first, "type_code", default="380"),
        "currency": g(first, "currency", default="EUR").upper(),
        "buyer_reference": g(first, "buyer_reference", "leitweg_id"),
        "note": g(first, "note", default="Imported from CSV"),
        "exemption_reason": exemption_reason,
        "seller": {
            "name": g(first, "seller_name"),
            "vat_id": g(first, "seller_vat", "seller_vat_id"),
            "tax_number": g(first, "seller_tax_number"),
            "endpoint_id": g(first, "seller_endpoint", default=seller_email),
            "endpoint_scheme": "EM" if (g(first, "seller_endpoint", default=seller_email) and "@" in g(first, "seller_endpoint", default=seller_email)) else "",
            "street": g(first, "seller_street"),
            "city": g(first, "seller_city"),
            "postal_code": g(first, "seller_postal_code", "seller_zip"),
            "country": g(first, "seller_country", default="DE").upper(),
            "contact_name": g(first, "seller_contact_name", default=g(first, "seller_name")),
            "contact_phone": g(first, "seller_phone"),
            "contact_email": seller_email,
        },
        "buyer": {
            "name": g(first, "buyer_name"),
            "vat_id": g(first, "buyer_vat", "buyer_vat_id"),
            "endpoint_id": g(first, "buyer_endpoint", default=buyer_email),
            "endpoint_scheme": "EM" if (g(first, "buyer_endpoint", default=buyer_email) and "@" in g(first, "buyer_endpoint", default=buyer_email)) else "",
            "street": g(first, "buyer_street"),
            "city": g(first, "buyer_city"),
            "postal_code": g(first, "buyer_postal_code", "buyer_zip"),
            "country": g(first, "buyer_country", default="DE").upper(),
        },
        "payment": {
            "means_code": g(first, "payment_means_code", default="58"),
            "iban": g(first, "iban", "seller_iban"),
            "bic": g(first, "bic", "seller_bic"),
            "terms": g(first, "payment_terms", default="Net 14 days"),
        },
        "lines": lines,
        "tax_breakdowns": breakdowns,
        "totals": {
            "line_extension": float(line_ext),
            "tax_exclusive": float(line_ext),
            "tax_amount": float(tax_amt),
            "tax_inclusive": float(gross),
            "payable_amount": float(gross),
        },
    }


def _build_tax_breakdowns(lines: list[dict[str, Any]], exemption_reason: str = "") -> list[dict[str, Any]]:
    groups: dict[tuple[str, Decimal], Decimal] = {}
    for ln in lines:
        cat = str(ln.get("vat_category") or "S").upper()
        rate = q2(ln.get("vat_rate", 0))
        groups[(cat, rate)] = groups.get((cat, rate), Decimal("0.00")) + q2(ln.get("line_net", 0))

    out: list[dict[str, Any]] = []
    for (cat, rate), taxable in sorted(groups.items(), key=lambda kv: (-kv[0][1], kv[0][0])):
        tax_amt = (taxable * rate / Decimal("100")).quantize(TWO_DP, rounding=ROUND_HALF_UP)
        reason = exemption_reason if cat in {"E", "AE", "Z", "K", "G", "O"} else ""
        out.append({
            "category": cat,
            "rate": float(rate),
            "taxable_amount": float(taxable),
            "tax_amount": float(tax_amt),
            "exemption_reason": reason,
        })
    return out


def normalize_manual_invoice(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize form-created JSON payload into the canonical invoice structure."""
    raw_lines = payload.get("lines") or []
    lines: list[dict[str, Any]] = []
    for idx, ln in enumerate(raw_lines, start=1):
        qty = qraw(ln.get("quantity", 1))
        unit_price = q2(ln.get("unit_price", 0))
        line_net = (qty * unit_price).quantize(TWO_DP, rounding=ROUND_HALF_UP)
        vat_rate = q2(ln.get("vat_rate", 19))
        vat_cat = str(ln.get("vat_category") or ("S" if vat_rate > 0 else "E")).upper()
        lines.append({
            "id": str(ln.get("id") or idx),
            "name": str(ln.get("name") or "").strip(),
            "quantity": float(qty),
            "unit_code": str(ln.get("unit_code") or "HUR"),
            "unit_price": float(unit_price),
            "line_net": float(line_net),
            "vat_category": vat_cat,
            "vat_rate": float(vat_rate),
        })

    exemption_reason = str(payload.get("exemption_reason") or "").strip()
    breakdowns = _build_tax_breakdowns(lines, exemption_reason)
    line_ext = sum((q2(x["line_net"]) for x in lines), Decimal("0.00"))
    tax_amt = sum((q2(b["tax_amount"]) for b in breakdowns), Decimal("0.00"))
    gross = line_ext + tax_amt

    seller = payload.get("seller") or {}
    buyer = payload.get("buyer") or {}
    payment = payload.get("payment") or {}
    seller_email = str(seller.get("contact_email") or "").strip()
    buyer_ep = str(buyer.get("endpoint_id") or "").strip()

    return {
        "syntax": "MANUAL",
        "profile_id": str(payload.get("profile_id") or XRECHNUNG_PROFILE).strip(),
        "invoice_number": str(payload.get("invoice_number") or "").strip(),
        "issue_date": parse_any_date(str(payload.get("issue_date") or dt.date.today().isoformat())),
        "due_date": parse_any_date(str(payload.get("due_date") or "")),
        "type_code": str(payload.get("type_code") or "380").strip(),
        "currency": str(payload.get("currency") or "EUR").strip().upper(),
        "buyer_reference": str(payload.get("buyer_reference") or "").strip(),
        "note": str(payload.get("note") or "").strip(),
        "exemption_reason": exemption_reason,
        "seller": {
            "name": str(seller.get("name") or "").strip(),
            "vat_id": str(seller.get("vat_id") or "").strip().upper(),
            "tax_number": str(seller.get("tax_number") or "").strip(),
            "endpoint_id": str(seller.get("endpoint_id") or seller_email).strip(),
            "endpoint_scheme": str(seller.get("endpoint_scheme") or ("EM" if "@" in str(seller.get("endpoint_id") or seller_email) else "")).strip(),
            "street": str(seller.get("street") or "").strip(),
            "city": str(seller.get("city") or "").strip(),
            "postal_code": str(seller.get("postal_code") or "").strip(),
            "country": str(seller.get("country") or "DE").strip().upper(),
            "contact_name": str(seller.get("contact_name") or seller.get("name") or "").strip(),
            "contact_phone": str(seller.get("contact_phone") or "").strip(),
            "contact_email": seller_email,
        },
        "buyer": {
            "name": str(buyer.get("name") or "").strip(),
            "vat_id": str(buyer.get("vat_id") or "").strip().upper(),
            "endpoint_id": buyer_ep,
            "endpoint_scheme": str(buyer.get("endpoint_scheme") or ("EM" if "@" in buyer_ep else "")).strip(),
            "street": str(buyer.get("street") or "").strip(),
            "city": str(buyer.get("city") or "").strip(),
            "postal_code": str(buyer.get("postal_code") or "").strip(),
            "country": str(buyer.get("country") or "DE").strip().upper(),
        },
        "payment": {
            "means_code": str(payment.get("means_code") or "58").strip(),
            "iban": re.sub(r"\s+", "", str(payment.get("iban") or "")).upper(),
            "bic": str(payment.get("bic") or "").strip().upper(),
            "terms": str(payment.get("terms") or "").strip(),
        },
        "lines": lines,
        "tax_breakdowns": breakdowns,
        "totals": {
            "line_extension": float(line_ext),
            "tax_exclusive": float(line_ext),
            "tax_amount": float(tax_amt),
            "tax_inclusive": float(gross),
            "payable_amount": float(gross),
        },
    }


def validate_invoice(
    doc: dict[str, Any],
    existing_fingerprints: set[str] | None = None,
) -> dict[str, Any]:
    """Run 22 deterministic EN 16931 / XRechnung 3.0.2 / German BR-DE business rules."""
    findings: list[dict[str, Any]] = []
    seller = doc.get("seller") or {}
    buyer = doc.get("buyer") or {}
    payment = doc.get("payment") or {}
    totals = doc.get("totals") or {}
    lines = doc.get("lines") or []
    is_german = seller.get("country") == "DE" or buyer.get("country") == "DE" or "xrechnung" in (doc.get("profile_id") or "").lower()

    def add(rule_id: str, bt_ref: str, severity: str, message: str, auto_fixable: bool = False, suggested_fix: str = "") -> None:
        findings.append({
            "rule_id": rule_id,
            "bt_ref": bt_ref,
            "severity": severity,  # ERROR | WARNING
            "message": message,
            "auto_fixable": auto_fixable,
            "suggested_fix": suggested_fix,
        })

    # BR-01: Specification identifier
    prof = (doc.get("profile_id") or "").strip()
    if not prof or "en16931" not in prof.lower():
        add(
            "BR-01", "BT-24", "ERROR",
            "Missing or non-EN 16931 Specification Identifier (CustomizationID / GuidelineID).",
            auto_fixable=True,
            suggested_fix=f"Set BT-24 to '{XRECHNUNG_PROFILE}'.",
        )

    # BR-02: Invoice number
    if not (doc.get("invoice_number") or "").strip():
        add("BR-02", "BT-1", "ERROR", "Invoice number (BT-1) is required.", False, "Provide a unique sequential invoice number.")

    # BR-03: Issue date
    issue_date = doc.get("issue_date") or ""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", issue_date):
        add("BR-03", "BT-2", "ERROR", f"Issue date (BT-2) must be valid YYYY-MM-DD (got '{issue_date}').", True, "Normalize or set today's ISO date.")

    # BR-04: Type code
    tc = str(doc.get("type_code") or "")
    if tc not in VALID_TYPE_CODES:
        add("BR-04", "BT-3", "ERROR", f"Invalid Invoice Type Code '{tc}' (expected 380 Commercial Invoice, 381 Credit Note, etc.).", True, "Set BT-3 to '380'.")

    # BR-05: Currency
    cur = (doc.get("currency") or "").upper()
    if cur not in VALID_CURRENCIES:
        add("BR-05", "BT-5", "ERROR", f"Currency code '{cur}' is missing or not a supported ISO 4217 code.", True, "Set BT-5 to 'EUR'.")

    # BR-06 & BR-07: Seller & Buyer Names
    if not (seller.get("name") or "").strip():
        add("BR-06", "BT-27", "ERROR", "Seller legal name (BT-27) is mandatory.", False, "Enter the seller's registered business name.")
    if not (buyer.get("name") or "").strip():
        add("BR-07", "BT-44", "ERROR", "Buyer legal name (BT-44) is mandatory.", False, "Enter the buyer's legal name.")

    # BR-08 & BR-10: Addresses & Country Codes
    if not (seller.get("country") or "") or len(seller.get("country", "")) != 2:
        add("BR-08", "BT-40", "ERROR", "Seller 2-letter ISO country code (BT-40) is required.", False, "Provide country code (e.g., DE, FR, BE).")
    if not (seller.get("city") or "").strip() or not (seller.get("postal_code") or "").strip():
        add("BR-09", "BT-37/BT-38", "WARNING", "Seller postal city/ZIP (BT-37/BT-38) is incomplete; German Finanzamt audits require full postal address.", False, "Add seller street, postal code, and city.")
    if not (buyer.get("country") or "") or len(buyer.get("country", "")) != 2:
        add("BR-10", "BT-55", "ERROR", "Buyer 2-letter ISO country code (BT-55) is required.", False, "Provide buyer country code (e.g., DE, FR, BE).")
    if not (buyer.get("city") or "").strip() or not (buyer.get("postal_code") or "").strip():
        add("BR-11", "BT-52/BT-53", "WARNING", "Buyer postal city/ZIP (BT-52/BT-53) is incomplete.", False, "Add buyer street, postal code, and city.")

    # Seller VAT ID or Tax Number (BR-S-02 / §14 UStG)
    s_vat = (seller.get("vat_id") or "").strip()
    s_tax = (seller.get("tax_number") or "").strip()
    if not s_vat and not s_tax:
        add("BR-CO-09", "BT-31/BT-32", "ERROR", "Seller must supply either a VAT ID (BT-31) or local Tax Number / Steuernummer (BT-32).", False, "Add seller USt-IdNr (e.g. DE123456789) or Steuernummer.")
    elif s_vat and not validate_eu_vat(s_vat, seller.get("country", "")):
        add("VAT-FMT", "BT-31", "ERROR", f"Seller VAT ID '{s_vat}' fails EU VAT format validation.", False, "Check prefix and digit length (e.g., DE + 9 digits).")

    b_vat = (buyer.get("vat_id") or "").strip()
    if b_vat and not validate_eu_vat(b_vat, buyer.get("country", "")):
        add("VAT-FMT-B", "BT-48", "WARNING", f"Buyer VAT ID '{b_vat}' does not match standard EU VAT format.", False, "Verify buyer VAT registration number.")

    # BR-16: Invoice lines
    if not lines:
        add("BR-16", "BG-25", "ERROR", "Invoice must contain at least one line item (BG-25).", False, "Add at least one billable line item.")

    # Arithmetic checks (EN 16931: BR-CO-10, BR-CO-13, BR-CO-14, BR-CO-15, BR-CO-16)
    computed_line_sum = Decimal("0.00")
    cat_bases: dict[tuple[str, Decimal], Decimal] = {}
    zero_vat_categories_used: set[str] = set()

    for ln in lines:
        qty = qraw(ln.get("quantity", 0))
        up = q2(ln.get("unit_price", 0))
        lnet = q2(ln.get("line_net", 0))
        expected_lnet = (qty * up).quantize(TWO_DP, rounding=ROUND_HALF_UP)
        if abs(lnet - expected_lnet) > Decimal("0.02"):
            add(
                "BR-CO-04", f"BT-131 (Line {ln.get('id')})", "ERROR",
                f"Line {ln.get('id')} net ({fmt_dec(lnet)}) != qty ({qty}) x price ({fmt_dec(up)}) = {fmt_dec(expected_lnet)}.",
                auto_fixable=True,
                suggested_fix=f"Recalculate line {ln.get('id')} net to {fmt_dec(expected_lnet)}.",
            )
        computed_line_sum += lnet
        cat = str(ln.get("vat_category") or "").upper()
        rate = q2(ln.get("vat_rate", 0))
        if cat not in VALID_VAT_CATEGORIES:
            add("BR-45", f"BT-151 (Line {ln.get('id')})", "ERROR", f"Invalid VAT category '{cat}' on line {ln.get('id')}.", True, "Default to 'S' (standard) or 'E' (exempt).")
        elif cat == "S" and rate <= Decimal("0.00"):
            add("BR-S-05", f"BT-152 (Line {ln.get('id')})", "ERROR", f"Line {ln.get('id')} uses Standard VAT ('S') with 0% rate.", True, "Switch category to 'E' (Exempt) or set positive VAT rate.")
        elif cat in {"E", "AE", "Z", "K", "G", "O"}:
            zero_vat_categories_used.add(cat)
            if rate > Decimal("0.00"):
                add("BR-E-05", f"BT-152 (Line {ln.get('id')})", "ERROR", f"Line {ln.get('id')} uses 0%-tax category '{cat}' but declares {fmt_dec(rate)}% VAT.", True, "Set VAT rate to 0.00% or change category to 'S'.")
        cat_bases[(cat, rate)] = cat_bases.get((cat, rate), Decimal("0.00")) + lnet

    computed_tax_sum = sum(
        ((base * rate / Decimal("100")).quantize(TWO_DP, rounding=ROUND_HALF_UP) for (_, rate), base in cat_bases.items()),
        Decimal("0.00"),
    )

    decl_line_ext = q2(totals.get("line_extension", 0))
    decl_allowance = q2(totals.get("allowance_total", 0))
    decl_charge = q2(totals.get("charge_total", 0))
    decl_tax_excl = q2(totals.get("tax_exclusive", 0))
    decl_tax_amt = q2(totals.get("tax_amount", 0))
    decl_tax_incl = q2(totals.get("tax_inclusive", 0))
    decl_prepaid = q2(totals.get("prepaid_amount", 0))
    decl_rounding = q2(totals.get("rounding_amount", 0))
    decl_payable = q2(totals.get("payable_amount", 0))

    if lines and computed_line_sum != decl_line_ext:
        add(
            "BR-CO-10", "BT-106", "ERROR",
            f"Sum of line net amounts ({fmt_dec(computed_line_sum)}) does not equal LineExtensionAmount BT-106 ({fmt_dec(decl_line_ext)}).",
            auto_fixable=True,
            suggested_fix=f"Set BT-106 and BT-109 to {fmt_dec(computed_line_sum)}.",
        )

    expected_tax_excl = decl_line_ext - decl_allowance + decl_charge
    if expected_tax_excl != decl_tax_excl:
        add(
            "BR-CO-13", "BT-109", "ERROR",
            f"LineExtensionAmount BT-106 ({fmt_dec(decl_line_ext)}) - AllowanceTotal BT-107 ({fmt_dec(decl_allowance)}) + ChargeTotal BT-108 ({fmt_dec(decl_charge)}) != TaxExclusiveAmount BT-109 ({fmt_dec(decl_tax_excl)}).",
            auto_fixable=True,
            suggested_fix=f"Set TaxExclusiveAmount BT-109 to {fmt_dec(expected_tax_excl)}.",
        )

    if (decl_tax_excl + decl_tax_amt) != decl_tax_incl:
        add(
            "BR-CO-15", "BT-112", "ERROR",
            f"TaxExclusiveAmount BT-109 ({fmt_dec(decl_tax_excl)}) + TaxAmount BT-110 ({fmt_dec(decl_tax_amt)}) != TaxInclusiveAmount BT-112 ({fmt_dec(decl_tax_incl)}).",
            auto_fixable=True,
            suggested_fix=f"Recalculate TaxAmount ({fmt_dec(computed_tax_sum)}) and TaxInclusiveAmount ({fmt_dec(decl_tax_excl + computed_tax_sum)}).",
        )
    elif lines and decl_allowance == Decimal("0.00") and decl_charge == Decimal("0.00") and abs(computed_tax_sum - decl_tax_amt) > Decimal("0.02"):
        add(
            "BR-CO-14", "BT-110", "ERROR",
            f"Declared TaxAmount BT-110 ({fmt_dec(decl_tax_amt)}) drifts from computed VAT breakdown ({fmt_dec(computed_tax_sum)}).",
            auto_fixable=True,
            suggested_fix=f"Align BT-110 to {fmt_dec(computed_tax_sum)} and update grand total.",
        )

    expected_payable = decl_tax_incl - decl_prepaid + decl_rounding
    if expected_payable != decl_payable:
        add(
            "BR-CO-16", "BT-115", "ERROR",
            f"PayableAmount BT-115 ({fmt_dec(decl_payable)}) does not equal TaxInclusiveAmount BT-112 ({fmt_dec(decl_tax_incl)}) - PrepaidAmount BT-113 ({fmt_dec(decl_prepaid)}) + RoundingAmount BT-114 ({fmt_dec(decl_rounding)}).",
            auto_fixable=True,
            suggested_fix=f"Set BT-115 to {fmt_dec(expected_payable)}.",
        )

    # Zero-VAT exemption reason (BR-E-10 / BR-AE-10)
    if zero_vat_categories_used and not (doc.get("exemption_reason") or "").strip():
        reason_hint = (
            "Reverse Charge — Steuerschuldnerschaft des Leistungsempfängers (Art. 196 MwStSystRL)"
            if "AE" in zero_vat_categories_used
            else "Gemäß § 19 UStG wird keine Umsatzsteuer berechnet (Kleinunternehmerregelung)"
        )
        add(
            "BR-E-10", "BT-120", "ERROR",
            f"Tax category {', '.join(sorted(zero_vat_categories_used))} requires a VAT Exemption Reason (BT-120).",
            auto_fixable=True,
            suggested_fix=f"Insert standard exemption note: '{reason_hint}'.",
        )

    # German XRechnung 3.0 specific rules (BR-DE-*)
    if is_german:
        if not (doc.get("buyer_reference") or "").strip():
            add(
                "BR-DE-15", "BT-10", "ERROR",
                "German XRechnung 3.0 strictly requires BuyerReference / Leitweg-ID (BT-10). Missing BT-10 causes instant KoSIT rejection.",
                auto_fixable=True,
                suggested_fix="Populate BT-10 with 'B2B-GENERAL' (or buyer's Leitweg-ID for B2G).",
            )
        if not (seller.get("contact_name") and seller.get("contact_phone") and seller.get("contact_email")):
            add(
                "BR-DE-02", "BG-6 (BT-41/42/43)", "ERROR",
                "German XRechnung 3.0 requires complete Seller Contact Point (name, telephone, and email).",
                auto_fixable=True,
                suggested_fix="Fill missing contact name/phone/email placeholders from seller profile.",
            )
        if not (seller.get("endpoint_id") or "").strip():
            add(
                "BR-DE-21", "BT-34", "ERROR",
                "XRechnung 3.0 requires Seller Electronic Address (BT-34, e.g., schemeID='EM' with billing email).",
                auto_fixable=True,
                suggested_fix="Set BT-34 to seller email with EAS scheme 'EM'.",
            )
        if not (doc.get("due_date") or "").strip() and not (payment.get("terms") or "").strip():
            add(
                "BR-DE-17", "BT-9/BT-20", "ERROR",
                "Either Due Date (BT-9) or Payment Terms (BT-20) must be provided.",
                auto_fixable=True,
                suggested_fix="Set Due Date to Issue Date + 14 days and standard Net 14 payment terms.",
            )
        if not (payment.get("iban") or "").strip():
            add(
                "BR-DE-01", "BG-16/BT-84", "ERROR",
                "Payment instructions (IBAN BT-84) are required for German B2B SEPA credit transfer (code 58).",
                auto_fixable=False,
                suggested_fix="Enter a valid seller SEPA IBAN.",
            )

    # IBAN mathematical checksum check
    iban = (payment.get("iban") or "").strip()
    if iban and not validate_iban_mod97(iban):
        add(
            "IBAN-MOD97", "BT-84", "ERROR",
            f"Seller IBAN '{iban}' failed ISO 13616 Mod-97 checksum validation.",
            auto_fixable=False,
            suggested_fix="Correct typos in the IBAN check digits or account number.",
        )

    # Duplicate Payment Guard
    fp = compute_fingerprint(doc)
    duplicate_flag = bool(existing_fingerprints and fp in existing_fingerprints)
    if duplicate_flag:
        add(
            "DUP-GUARD", "BT-1/BT-31/BT-115", "WARNING",
            "Duplicate invoice detected in local GoBD archive (identical Seller + Invoice Number + Gross Amount). Verify before paying!",
            auto_fixable=False,
            suggested_fix="Inspect existing archive entry to prevent duplicate bank transfer.",
        )

    error_count = sum(1 for f in findings if f["severity"] == "ERROR")
    warning_count = sum(1 for f in findings if f["severity"] == "WARNING")
    score = max(0, 100 - error_count * 16 - warning_count * 5)
    if error_count > 0:
        status = "FAIL"
    elif warning_count > 0:
        status = "PASS_WITH_WARNINGS"
    else:
        status = "PASS"

    return {
        "status": status,
        "score": score,
        "error_count": error_count,
        "warning_count": warning_count,
        "duplicate_flag": duplicate_flag,
        "fingerprint": fp,
        "rules_checked": 22,
        "findings": findings,
    }
