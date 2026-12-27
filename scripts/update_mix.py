#!/usr/bin/env python3
"""Download the public subscription and write a URI-only mix.txt."""

from __future__ import annotations

import base64
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

SOURCE_URL = "https://pozor.bond/sub/200a704d3e594c1ab2ef"
OUTPUT = Path("mix.txt")
MAX_BYTES = 10 * 1024 * 1024

# Accepted import schemes. Metadata/header lines are intentionally excluded.
SCHEMES = (
    "vless", "vmess", "trojan", "ss", "ssr",
    "hysteria", "hysteria2", "tuic", "wg", "wireguard",
    "socks", "socks5", "http", "https", "happ", "qwdtt", "wdtt",
)
URI_LINE = re.compile(
    r"^(?P<uri>(?:" + "|".join(map(re.escape, SCHEMES)) + r")://\S.*)$",
    re.IGNORECASE,
)


def extract_uris(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        # Also accept URI entries represented as YAML list items.
        if line.startswith("- "):
            line = line[2:].strip()

        match = URI_LINE.match(line)
        if not match:
            continue

        uri = match.group("uri").strip()
        if uri not in seen:
            seen.add(uri)
            found.append(uri)

    return found


def decoded_candidates(source: str) -> list[str]:
    candidates = [source]
    current = source

    # Subscription providers commonly return a base64-encoded URI list.
    for _ in range(2):
        compact = re.sub(r"\s+", "", current)
        if not compact or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
            break

        try:
            padded = compact + "=" * (-len(compact) % 4)
            decoded_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
            decoded = decoded_bytes.decode("utf-8-sig").strip()
        except (ValueError, UnicodeDecodeError):
            break

        if not decoded or decoded == current:
            break

        candidates.append(decoded)
        current = decoded

    return candidates


def main() -> int:
    request = urllib.request.Request(
        SOURCE_URL,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; mix-sync/1.0)",
            "Accept": "*/*",
        },
    )

    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            payload = response.read(MAX_BYTES + 1)
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"Subscription download failed: {exc}", file=sys.stderr)
        return 1

    if len(payload) > MAX_BYTES:
        print("Subscription response is larger than 10 MiB; refusing to write.", file=sys.stderr)
        return 1

    source = payload.decode("utf-8-sig", errors="replace").strip()
    candidates = decoded_candidates(source)
    parsed = [extract_uris(candidate) for candidate in candidates]
    uris = max(parsed, key=len, default=[])

    if not uris:
        print("No supported URI lines found; mix.txt was not changed.", file=sys.stderr)
        return 1

    OUTPUT.write_text("\n".join(uris) + "\n", encoding="utf-8")
    print(f"Updated {OUTPUT}: {len(uris)} unique URI(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
