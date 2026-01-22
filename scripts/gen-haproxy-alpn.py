#!/usr/bin/env python3
"""Generate haproxy-alpn.cfg and haproxy-alpn-tcp.cfg with binary ALPN values."""

import re
from pathlib import Path

ALPN_VALUES = [
    # 0x78 (single char 'x')
    bytes.fromhex("78"),
    # 0xAB
    bytes.fromhex("ab"),
    # 0xAB 0xCD
    bytes.fromhex("abcd"),
    # 0x30 0xAB
    bytes.fromhex("30ab"),
    # 0x30 0xAB 0xCD 0x31
    bytes.fromhex("30abcd31"),
    # 0x30 0x31 0xAB 0xCD
    bytes.fromhex("3031abcd"),
    b"h2",
    b"http/1.1",
]


def add_alpn_to_config(src_path: Path, dst_path: Path) -> None:
    """Read a haproxy config and write a version with ALPN values on bind lines."""
    config = src_path.read_bytes()
    alpn = b" alpn " + b",".join(ALPN_VALUES)
    config = re.sub(
        rb"^(\s*bind\s+.*ssl.*)\n", rb"\1" + alpn + b"\n", config, flags=re.MULTILINE
    )
    dst_path.write_bytes(config)


fixtures_dir = Path(__file__).parent.parent / "tests/integration/fixtures"

# Generate HTTP mode ALPN config
add_alpn_to_config(fixtures_dir / "haproxy-http.cfg", fixtures_dir / "haproxy-http-alpn.cfg")

# Generate TCP mode ALPN config
add_alpn_to_config(fixtures_dir / "haproxy-tcp.cfg", fixtures_dir / "haproxy-tcp-alpn.cfg")
