"""Direct runner: python einvoiceguard_check.py <file> [--json] [--strict]."""

from einvoiceguard_cli.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
