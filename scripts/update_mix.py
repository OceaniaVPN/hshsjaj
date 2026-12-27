#!/usr/bin/env python3
"""Build Steklo VPN Mix from the main, blacklist and whitelist subscriptions."""

from __future__ import annotations

import base64
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import unquote

MAIN_SOURCE_URL = "https://pozor.bond/sub/200a704d3e594c1ab2ef"
WHITELIST_SOURCE_URL = "https://hub.mos.ru/rkp/subs/-/raw/main/wl"
BLACKLIST_SOURCE_URLS = (
    "https://hub.mos.ru/rkp/subs/-/raw/main/bl",
    "https://raw.githubusercontent.com/PizdukMod/PizdukVPN/refs/heads/main/sub",
)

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
    "hysteria", "hysteria2", "tuic", "wg", "wireguard", "amneziawg",
    "socks", "socks5", "http", "https", "happ", "qwdtt", "wdtt",
)
URI_LINE = re.compile(
    r"^(?P<uri>(?:" + "|".join(map(re.escape, SCHEMES)) + r")://\S.*)$",
    re.IGNORECASE,
)

FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")

# ISO country codes used to turn a flag-only label into a readable country name.
FLAG_COUNTRIES = {
    "RU": "Россия", "DE": "Германия", "NL": "Нидерланды", "AT": "Австрия",
    "FR": "Франция", "FI": "Финляндия", "SE": "Швеция", "NO": "Норвегия",
    "DK": "Дания", "CH": "Швейцария", "PL": "Польша", "EE": "Эстония",
    "LV": "Латвия", "LT": "Литва", "GB": "Великобритания", "UK": "Великобритания",
    "US": "США", "CA": "Канада", "UA": "Украина", "KZ": "Казахстан",
    "TR": "Турция", "JP": "Япония", "SG": "Сингапур", "HK": "Гонконг",
    "TW": "Тайвань", "KR": "Южная Корея", "AU": "Австралия", "NZ": "Новая Зеландия",
    "IT": "Италия", "ES": "Испания", "PT": "Португалия", "BE": "Бельгия",
    "CZ": "Чехия", "SK": "Словакия", "HU": "Венгрия", "RO": "Румыния",
    "BG": "Болгария", "GR": "Греция", "IE": "Ирландия", "IS": "Исландия",
    "LU": "Люксембург", "RS": "Сербия", "HR": "Хорватия", "SI": "Словения",
    "BA": "Босния и Герцеговина", "ME": "Черногория", "MK": "Северная Македония",
    "GE": "Грузия", "AM": "Армения", "AZ": "Азербайджан", "MD": "Молдова",
    "BY": "Беларусь", "UZ": "Узбекистан", "IN": "Индия", "ID": "Индонезия",
    "MY": "Малайзия", "TH": "Таиланд", "VN": "Вьетнам", "PH": "Филиппины",
    "BR": "Бразилия", "AR": "Аргентина", "MX": "Мексика", "CL": "Чили",
    "CO": "Колумбия", "ZA": "ЮАР", "IL": "Израиль", "AE": "ОАЭ",
    "IR": "Иран", "PK": "Пакистан", "EG": "Египет", "CY": "Кипр",
    "CN": "Китай", "NG": "Нигерия", "PE": "Перу", "SA": "Саудовская Аравия",
    "BH": "Бахрейн", "OM": "Оман",
    "MT": "Мальта", "EU": "Евросоюз",
}

COUNTRY_ALIASES = {
    "россия": "Россия", "russia": "Россия", "russian federation": "Россия",
    "германия": "Германия", "germany": "Германия",
    "нидерланды": "Нидерланды", "голландия": "Нидерланды", "netherlands": "Нидерланды",
    "австрия": "Австрия", "austria": "Австрия",
    "франция": "Франция", "france": "Франция",
    "финляндия": "Финляндия", "finland": "Финляндия",
    "швеция": "Швеция", "sweden": "Швеция",
    "норвегия": "Норвегия", "norway": "Норвегия",
    "дания": "Дания", "denmark": "Дания",
    "швейцария": "Швейцария", "switzerland": "Швейцария",
    "польша": "Польша", "poland": "Польша",
    "эстония": "Эстония", "estonia": "Эстония",
    "латвия": "Латвия", "latvia": "Латвия",
    "литва": "Литва", "lithuania": "Литва",
    "великобритания": "Великобритания", "united kingdom": "Великобритания",
    "great britain": "Великобритания", "англия": "Великобритания",
    "uk": "Великобритания", "usa": "США", "u.s.a.": "США",
    "сша": "США", "united states": "США", "united states of america": "США",
    "канада": "Канада", "canada": "Канада",
    "украина": "Украина", "ukraine": "Украина",
    "казахстан": "Казахстан", "kazakhstan": "Казахстан",
    "турция": "Турция", "turkey": "Турция", "türkiye": "Турция",
    "япония": "Япония", "japan": "Япония",
    "сингапур": "Сингапур", "singapore": "Сингапур",
    "гонконг": "Гонконг", "hong kong": "Гонконг",
    "тайвань": "Тайвань", "taiwan": "Тайвань",
    "южная корея": "Южная Корея", "south korea": "Южная Корея",
    "австралия": "Австралия", "australia": "Австралия",
    "новая зеландия": "Новая Зеландия", "new zealand": "Новая Зеландия",
    "италия": "Италия", "italy": "Италия",
    "испания": "Испания", "spain": "Испания",
    "португалия": "Португалия", "portugal": "Португалия",
    "бельгия": "Бельгия", "belgium": "Бельгия",
    "чехия": "Чехия", "czechia": "Чехия", "czech republic": "Чехия",
    "словакия": "Словакия", "slovakia": "Словакия",
    "венгрия": "Венгрия", "hungary": "Венгрия",
    "румыния": "Румыния", "romania": "Румыния",
    "болгария": "Болгария", "bulgaria": "Болгария",
    "греция": "Греция", "greece": "Греция",
    "ирландия": "Ирландия", "ireland": "Ирландия",
    "исландия": "Исландия", "iceland": "Исландия",
    "сербия": "Сербия", "serbia": "Сербия",
    "хорватия": "Хорватия", "croatia": "Хорватия",
    "словения": "Словения", "slovenia": "Словения",
    "грузия": "Грузия", "georgia": "Грузия",
    "армения": "Армения", "armenia": "Армения",
    "азербайджан": "Азербайджан", "azerbaijan": "Азербайджан",
    "молдова": "Молдова", "moldova": "Молдова",
    "беларусь": "Беларусь", "belarus": "Беларусь",
    "узбекистан": "Узбекистан", "uzbekistan": "Узбекистан",
    "индия": "Индия", "india": "Индия",
    "индонезия": "Индонезия", "indonesia": "Индонезия",
    "малайзия": "Малайзия", "malaysia": "Малайзия",
    "таиланд": "Таиланд", "thailand": "Таиланд",
    "вьетнам": "Вьетнам", "vietnam": "Вьетнам",
    "филиппины": "Филиппины", "philippines": "Филиппины",
    "бразилия": "Бразилия", "brazil": "Бразилия",
    "аргентина": "Аргентина", "argentina": "Аргентина",
    "мексика": "Мексика", "mexico": "Мексика",
    "израиль": "Израиль", "israel": "Израиль",
    "оаэ": "ОАЭ", "uae": "ОАЭ", "united arab emirates": "ОАЭ",
    "иран": "Иран", "iran": "Иран",
    "пакистан": "Пакистан", "pakistan": "Пакистан",
    "египет": "Египет", "egypt": "Египет",
    "кипр": "Кипр", "cyprus": "Кипр",
    "юар": "ЮАР", "south africa": "ЮАР",
}


def country_from_flag(flag: str) -> str | None:
    code = "".join(chr(ord(char) - 0x1F1E6 + ord("A")) for char in flag)
    return FLAG_COUNTRIES.get(code)


def clean_server_name(name: str) -> str:
    decoded = unquote(name).strip()
    if not decoded:
        return ""

    flag_match = FLAG_RE.search(decoded)
    flag = flag_match.group(0) if flag_match else ""

    country = None
    for alias in sorted(COUNTRY_ALIASES, key=len, reverse=True):
        pattern = re.compile(
            r"(?<![A-Za-zА-Яа-яЁё])" + re.escape(alias) +
            r"(?![A-Za-zА-Яа-яЁё])",
            re.IGNORECASE,
        )
        if pattern.search(decoded):
            country = COUNTRY_ALIASES[alias]
            break

    if country is None and flag:
        country = country_from_flag(flag)

    if flag and country:
        return f"{flag} {country}"
    if country:
        return country
    # Keep an unrecognized flag rather than retaining provider labels or marketing text.
    return flag


def normalize_uri_name(uri: str) -> str:
    if "#" not in uri:
        return uri
    base, _, raw_name = uri.partition("#")
    cleaned = clean_server_name(raw_name)
    return f"{base}#{cleaned}" if cleaned else base


def extract_uris(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if line.startswith("- "):
            line = line[2:].strip()
        match = URI_LINE.match(line)
        if match:
            uri = normalize_uri_name(match.group("uri").strip())
            if uri and uri not in seen:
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


def fetch_source_uris(url: str) -> list[str]:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; mix-sync/1.1)",
            "Accept": "*/*",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            payload = response.read(MAX_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Subscription download failed ({url}): {exc}") from exc

    if len(payload) > MAX_BYTES:
        raise RuntimeError(f"Subscription response is larger than 10 MiB: {url}")

    source = payload.decode("utf-8-sig", errors="replace").strip()
    candidates = decoded_candidates(source)
    parsed = [extract_uris(candidate) for candidate in candidates]
    uris = max(parsed, key=len, default=[])
    if not uris:
        raise RuntimeError(f"No supported URI lines found in source: {url}")
    return uris


def merge_unique(groups: list[list[str]]) -> list[str]:
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        for uri in group:
            if uri not in seen:
                seen.add(uri)
                merged.append(uri)
    return merged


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
    try:
        main_uris = fetch_source_uris(MAIN_SOURCE_URL)
        blacklist_uris = merge_unique([
            fetch_source_uris(url) for url in BLACKLIST_SOURCE_URLS
        ])
        whitelist_uris = fetch_source_uris(WHITELIST_SOURCE_URL)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    # The main subscription and blacklist sources remain between the two markers.
    middle_uris = merge_unique([blacklist_uris, main_uris])
    lines = (
        profile_headers()
        + ["", BLACKLIST_MARKER, ""]
        + middle_uris
        + ["", WHITELIST_MARKER, ""]
        + whitelist_uris
    )
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        f"Updated {OUTPUT}: {len(main_uris)} main, "
        f"{len(blacklist_uris)} blacklist and {len(whitelist_uris)} whitelist URI(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
