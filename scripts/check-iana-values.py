#!/usr/bin/env python3
"""Analyze IANA TLS parameter coverage with multiple output modes."""

import argparse
import csv
import sys
from pathlib import Path

EXCLUDED_PATTERNS = ("Unassigned", "Reserved")


def find_csv_files():
    """Auto-detect CSV files in iana/ directory."""
    script_dir = Path(__file__).parent.parent
    iana_dir = script_dir / "iana"

    files = {
        "extensions": iana_dir / "tls-extensions.csv",
        "sigschemes": iana_dir / "tls-signaturescheme.csv",
        "ciphers": iana_dir / "tls-cipher-suites.csv",
    }

    missing = [name for name, path in files.items() if not path.exists()]
    if missing:
        print(f"Error: Missing CSV files: {', '.join(missing)}", file=sys.stderr)
        print("Run 'just iana-update' to download them.", file=sys.stderr)
        sys.exit(1)

    return files


def get_categories(csv_files):
    """Return category definitions for iteration."""
    return [
        (
            "Extensions",
            csv_files["extensions"],
            parse_extension_value,
            "Extension Name",
        ),
        (
            "Signature Schemes",
            csv_files["sigschemes"],
            parse_sigscheme_value,
            "Description",
        ),
        ("Cipher Suites", csv_files["ciphers"], parse_cipher_value, "Description"),
    ]


def parse_extension_value(val):
    """Parse extension value (plain integer or range)."""
    val = val.strip()
    if "-" in val:
        return None
    try:
        return int(val)
    except ValueError:
        return None


def parse_sigscheme_value(val):
    """Parse signature scheme value (hex like 0x0201 or range)."""
    val = val.strip()
    if "-" in val:
        return None
    try:
        return int(val, 16)
    except ValueError:
        return None


def parse_cipher_value(val):
    """Parse cipher suite value (like '0x00,0x01' or range)."""
    val = val.strip().strip('"')
    if "-" in val:
        return None
    try:
        parts = val.split(",")
        if len(parts) == 2:
            return (int(parts[0], 16) << 8) | int(parts[1], 16)
    except ValueError:
        pass
    return None


def is_excluded(row, name_field):
    """Check if row matches any excluded pattern."""
    desc = row.get("Description", "") or row.get(name_field, "")
    return any(pattern in desc for pattern in EXCLUDED_PATTERNS)


def load_csv(path, value_parser, name_field):
    """Load CSV and return (assigned_values, excluded_rows)."""
    assigned = []
    excluded = []

    with open(path) as f:
        for row in csv.DictReader(f):
            val = value_parser(row.get("Value", ""))
            name = row.get(name_field, "unknown")

            if is_excluded(row, name_field):
                excluded.append((row.get("Value", ""), name))
            elif val is not None:
                assigned.append((val, name))

    return sorted(assigned), excluded


def cmd_list_extensions(_):
    """Print all assigned extension values."""
    csv_files = find_csv_files()
    assigned, _ = load_csv(csv_files["extensions"], parse_extension_value, "Extension Name")
    for val, name in assigned:
        print(f"0x{val:04x}  {val:5d}  {name}")


def cmd_list_sigschemes(_):
    """Print all assigned signature scheme values."""
    csv_files = find_csv_files()
    assigned, _ = load_csv(csv_files["sigschemes"], parse_sigscheme_value, "Description")
    for val, name in assigned:
        print(f"0x{val:04x}  {val:5d}  {name}")


def cmd_list_ciphers(_):
    """Print all assigned cipher suite values."""
    csv_files = find_csv_files()
    assigned, _ = load_csv(csv_files["ciphers"], parse_cipher_value, "Description")
    for val, name in assigned:
        print(f"0x{val:04x}  {val:5d}  {name}")


def cmd_excluded_extensions(_):
    """Show excluded extension lines."""
    csv_files = find_csv_files()
    _, excluded = load_csv(
        csv_files["extensions"], parse_extension_value, "Extension Name"
    )
    for value, name in excluded:
        print(f"{value},{name}")


def cmd_excluded_sigschemes(_):
    """Show excluded signature scheme lines."""
    csv_files = find_csv_files()
    _, excluded = load_csv(
        csv_files["sigschemes"], parse_sigscheme_value, "Description"
    )
    for value, name in excluded:
        print(f"{value},{name}")


def cmd_excluded_ciphers(_):
    """Show excluded cipher suite lines."""
    csv_files = find_csv_files()
    _, excluded = load_csv(csv_files["ciphers"], parse_cipher_value, "Description")
    for value, name in excluded:
        print(f"{value},{name}")


def find_contiguous_blocks(values, threshold):
    """Find contiguous blocks of values above threshold.

    Returns list of (start_val, end_val, count, start_name, end_name).
    """
    above = [(v, name) for v, name in values if v > threshold]
    if not above:
        return []

    blocks = []
    block_start, block_start_name = above[0]
    prev_val, prev_name = above[0]

    for val, name in above[1:]:
        if val == prev_val + 1:
            prev_val, prev_name = val, name
        else:
            blocks.append(
                (
                    block_start,
                    prev_val,
                    prev_val - block_start + 1,
                    block_start_name,
                    prev_name,
                )
            )
            block_start, block_start_name = val, name
            prev_val, prev_name = val, name

    blocks.append(
        (block_start, prev_val, prev_val - block_start + 1, block_start_name, prev_name)
    )
    return blocks


def cmd_blocks(args):
    """Find contiguous blocks above threshold."""
    csv_files = find_csv_files()
    threshold = args.threshold

    for cat_name, path, value_parser, name_field in get_categories(csv_files):
        assigned, _ = load_csv(path, value_parser, name_field)
        blocks = find_contiguous_blocks(assigned, threshold)

        if blocks:
            print(f"{cat_name}:")
            for start, end, count, start_name, end_name in blocks:
                if count == 1:
                    print(
                        f"  0x{start:04x}         {start:<11}  {count:3d}  {start_name}"
                    )
                else:
                    range_hex = f"0x{start:04x}-0x{end:04x}"
                    range_dec = f"{start}-{end}"
                    names = f"{start_name} ... {end_name}"
                    print(f"  {range_hex}  {range_dec:<11}  {count:3d}  {names}")
            print()


def main():
    parser = argparse.ArgumentParser(description="Analyze IANA TLS parameter coverage")
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_ext_parser = subparsers.add_parser(
        "list-extensions", help="Print all assigned extension values"
    )
    list_ext_parser.set_defaults(func=cmd_list_extensions)

    list_sig_parser = subparsers.add_parser(
        "list-sigschemes", help="Print all assigned signature scheme values"
    )
    list_sig_parser.set_defaults(func=cmd_list_sigschemes)

    list_cipher_parser = subparsers.add_parser(
        "list-ciphers", help="Print all assigned cipher suite values"
    )
    list_cipher_parser.set_defaults(func=cmd_list_ciphers)

    ext_parser = subparsers.add_parser(
        "excluded-extensions", help="Show excluded extension lines"
    )
    ext_parser.set_defaults(func=cmd_excluded_extensions)

    sig_parser = subparsers.add_parser(
        "excluded-sigschemes", help="Show excluded signature scheme lines"
    )
    sig_parser.set_defaults(func=cmd_excluded_sigschemes)

    cipher_parser = subparsers.add_parser(
        "excluded-ciphers", help="Show excluded cipher suite lines"
    )
    cipher_parser.set_defaults(func=cmd_excluded_ciphers)

    blocks_parser = subparsers.add_parser(
        "blocks", help="Find contiguous blocks above threshold"
    )
    blocks_parser.add_argument(
        "--threshold",
        type=int,
        default=2560,
        help="Values above this threshold (default: 2560)",
    )
    blocks_parser.set_defaults(func=cmd_blocks)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
