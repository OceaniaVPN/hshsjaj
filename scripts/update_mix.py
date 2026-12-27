#!/usr/bin/env python3
"""Sync subscription URIs and apply the profile headers from CHS.txt."""

from __future__ import annotations

import base64
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

SOURCE_URL = "https://pozor.bond/sub/200a704d3e594c1ab2ef"
OUTPUT = Path("mix.txt")
HEADER_TEMPLATE = Path("CHS.txt")
PROFILE_TITLE = "Steklo VPN Mix 💎"
# Non-connectable VLESS placeholders used only as visual section separators in Happ.
BLACKLIST_MARKER = (
    "vless://00000000-0000-0000-0000-000000000000@example.invalid:1"
    "?encryption=none#Черные списки ⬇️ (ВСЕГДА!!!)"
)
WHITELIST_MARKER = (
    "vless://00000000-0000-0000-0000-000000000000@example.invalid:1"
    "?encryption=none#Белые списки ⬇️"
)
MAX_BYTES = 10 * 1024 * 1024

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
        if line.startswith("- "):
            line = line[2:].strip()
        match = URI_LINE.match(line)
        if match:
            uri = match.group("uri").strip()
            if uri not in seen:
                seen.add(uri)
                found.append(uri)
    return found


def decoded_candidates(source: str) -> list[str]:
    candidates = [source]
    current = source
    for _ in range(2):
        compact = re.sub(r"\s+", "", current)
        if not compact or not re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
            break
        try:
            padded = compact + "=" * (-len(compact) % 4)
            decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8-sig").strip()
        except (ValueError, UnicodeDecodeError):
            break
        if not decoded or decoded == current:
            break
        candidates.append(decoded)
        current = decoded
    return candidates


def profile_headers() -> list[str]:
    if not HEADER_TEMPLATE.exists():
        raise FileNotFoundError("CHS.txt is missing; cannot build profile headers.")
    headers = [
        line.strip()
        for line in HEADER_TEMPLATE.read_text(encoding="utf-8-sig").splitlines()
        if line.strip().startswith("#")
    ]
    if not headers:
        raise ValueError("CHS.txt contains no profile headers.")

    title_line = f"#profile-title: {PROFILE_TITLE}"
    replaced = False
    result = []
    for line in headers:
        if line.lower().startswith("#profile-title:"):
            result.append(title_line)
            replaced = True
        else:
            result.append(line)
    if not replaced:
        result.insert(0, title_line)
    return result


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
    parsed = [extract_uris(candidate) for candidate in decoded_candidates(source)]
    uris = max(parsed, key=len, default=[])
    if not uris:
        print("No supported URI lines found; mix.txt was not changed.", file=sys.stderr)
        return 1

    lines = profile_headers() + ["", BLACKLIST_MARKER, ""] + uris + ["", WHITELIST_MARKER]
    content = "\n".join(lines) + "\n"
    OUTPUT.write_text(content, encoding="utf-8")
    print(f"Updated {OUTPUT}: {len(uris)} unique URI(s) and profile headers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
