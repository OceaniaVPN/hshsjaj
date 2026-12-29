#!/usr/bin/env python3
"""Build Steklo VPN Mix from the main, blacklist and whitelist subscriptions."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

# Основной ЧС-источник Pozor Bond.
MAIN_SOURCE_URL = "https://pozor.bond/sub/0kwb61i8c9md"

# БС: MOS HUB + PizdukVPN.
WHITELIST_SOURCE_URLS = (
    (
        "MOS HUB wl",
        "https://hub.mos.ru/rkp/subs/-/raw/main/wl",
    ),
    (
        "PizdukVPN wl",
        "https://github.com/PizdukMod/PizdukVPN/raw/refs/heads/main/wl",
    ),
)

# Дополнительные ЧС: MOS HUB + PizdukVPN + Mifa Frog. Pozor Bond загружается отдельно
# через MAIN_SOURCE_URL, поэтому все шесть источников обрабатываются независимо.
BLACKLIST_SOURCE_URLS: tuple[tuple[str, str], ...] = (
    (
        "MOS HUB bl",
        "https://hub.mos.ru/rkp/subs/-/raw/main/bl",
    ),
    (
        "PizdukVPN sub",
        "https://raw.githubusercontent.com/PizdukMod/PizdukVPN/refs/heads/main/sub",
    ),
    (
        "Mifa Frog",
        "https://mifa.world/frog",
    ),
)

OUTPUT = Path("mix.txt")
HEADER_TEMPLATE = Path("CHS.txt")
PROFILE_TITLE = "Steklo VPN Mix 💎"
PINNED_WDTT_URI = "wdtt://212.102.102.175:56000:56001:9000:whf82tbs:0NNVc3UzDukgMe_gFaOUrWSKshWLRpFcddc2bglhjZ8#Германия 🇩🇪 (5GB)"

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

# Only these URI protocols are allowed in the generated subscription.
SCHEMES = ("vless", "hysteria2", "qwdtt")
PROXY_GET_URL = "https://www.gstatic.com/generate_204"
PROXY_GET_TIMEOUT_SECONDS = 6.0
PROXY_START_TIMEOUT_SECONDS = 5.0
PROXY_GET_BATCH_SIZE = 48
PROXY_GET_MAX_WORKERS = 48
QWDTT_CONNECT_TIMEOUT_SECONDS = 18.0
QWDTT_SOCKS_PORT = 1080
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


def duplicate_ip_key(uri: str) -> tuple:
    """Deduplicate nodes by server IP, regardless of protocol, port or credentials."""
    try:
        host = (urlsplit(uri).hostname or "").strip().lower().rstrip(".")
        if not host:
            return ("raw", uri.strip())
        try:
            # Canonicalize IPv4/IPv6 so equivalent textual forms share one key.
            return ("ip", ipaddress.ip_address(host).compressed)
        except ValueError:
            # Keep hostnames distinct without resolving DNS during each sync.
            return ("hostname", host)
    except ValueError:
        return ("raw", uri.strip())


def extract_uris(text: str) -> list[str]:
    found: list[str] = []
    seen: set[tuple] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip().lstrip("\ufeff")
        if line.startswith("- "):
            line = line[2:].strip()
        match = URI_LINE.match(line)
        if match:
            uri = normalize_uri_name(match.group("uri").strip())
            key = duplicate_ip_key(uri)
            if uri and key not in seen:
                seen.add(key)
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
    payload = None
    last_error: Exception | None = None
    for attempt in range(1, 4):
        try:
            with urllib.request.urlopen(request, timeout=40) as response:
                payload = response.read(MAX_BYTES + 1)
            break
        except urllib.error.HTTPError as exc:
            # Do not retry permanent HTTP errors such as 404 or 403.
            raise RuntimeError(f"Subscription download failed ({url}): {exc}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = exc
            if attempt == 3:
                break
            delay = attempt * 3
            print(
                f"Temporary download error for {url}; retry {attempt + 1}/3 "
                f"in {delay}s: {exc}",
                file=sys.stderr,
            )
            time.sleep(delay)

    if payload is None:
        raise RuntimeError(f"Subscription download failed after 3 attempts ({url}): {last_error}") from last_error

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
    seen: set[tuple] = set()
    for group in groups:
        for uri in group:
            key = duplicate_ip_key(uri)
            if key not in seen:
                seen.add(key)
                merged.append(uri)
    return merged


def query_params(uri: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(uri).query, keep_blank_values=True))


def truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def split_csv(value: str | None) -> list[str]:
    return [part.strip() for part in (value or "").split(",") if part.strip()]


def tls_settings(params: dict[str, str], server_name: str, reality: bool = False) -> dict:
    tls: dict = {"enabled": True}
    sni = params.get("sni") or params.get("serverName") or server_name
    if sni:
        tls["server_name"] = sni
    if truthy(params.get("allowInsecure") or params.get("insecure")):
        tls["insecure"] = True
    alpn = split_csv(params.get("alpn"))
    if alpn:
        tls["alpn"] = alpn
    fingerprint = params.get("fp") or params.get("fingerprint")
    if fingerprint:
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if reality:
        public_key = params.get("pbk") or params.get("publicKey")
        if not public_key:
            raise ValueError("Reality VLESS URI has no public key")
        tls["reality"] = {
            "enabled": True,
            "public_key": public_key,
            "short_id": params.get("sid") or params.get("shortId") or "",
        }
    return tls


def sing_box_outbound(uri: str, tag: str) -> dict:
    """Convert supported VLESS/Hysteria2 share links to a sing-box outbound."""
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port
    params = query_params(uri)

    if not host:
        raise ValueError("Missing server host")

    if scheme == "vless":
        user_id = unquote(parsed.username or "")
        if not user_id or not port:
            raise ValueError("VLESS URI is missing UUID or port")
        outbound: dict = {
            "type": "vless",
            "tag": tag,
            "server": host,
            "server_port": port,
            "uuid": user_id,
        }
        flow = params.get("flow", "")
        if flow:
            if flow != "xtls-rprx-vision":
                raise ValueError("Unsupported VLESS flow")
            outbound["flow"] = flow
        packet_encoding = params.get("packetEncoding") or params.get("packet_encoding")
        if packet_encoding in {"xudp", "packetaddr"}:
            outbound["packet_encoding"] = packet_encoding

        security = (params.get("security") or "none").lower()
        if security in {"tls", "reality"}:
            outbound["tls"] = tls_settings(params, host, reality=security == "reality")
        elif security not in {"none", ""}:
            raise ValueError("Unsupported VLESS security mode")

        transport_type = (params.get("type") or "tcp").lower()
        path = params.get("path", "")
        transport_host = params.get("host", "")
        if transport_type in {"", "tcp", "raw"}:
            pass
        elif transport_type == "ws":
            transport: dict = {"type": "ws"}
            if path:
                transport["path"] = path
            if transport_host:
                transport["headers"] = {"Host": transport_host}
            outbound["transport"] = transport
        elif transport_type in {"grpc", "gun"}:
            service_name = params.get("serviceName") or params.get("service_name") or path.lstrip("/")
            transport = {"type": "grpc"}
            if service_name:
                transport["service_name"] = service_name
            outbound["transport"] = transport
        elif transport_type in {"http", "h2"}:
            transport = {"type": "http"}
            if path:
                transport["path"] = path
            if transport_host:
                transport["host"] = [part.strip() for part in transport_host.split(",") if part.strip()]
            outbound["transport"] = transport
        elif transport_type in {"httpupgrade", "http-upgrade"}:
            transport = {"type": "httpupgrade"}
            if path:
                transport["path"] = path
            if transport_host:
                transport["host"] = transport_host
            outbound["transport"] = transport
        elif transport_type == "quic":
            outbound["transport"] = {"type": "quic"}
        else:
            raise ValueError("Unsupported VLESS transport")
        return outbound

    if scheme == "hysteria2":
        # In hysteria2 links the URI user-info is the authentication password.
        password = unquote(parsed.username or parsed.password or "")
        if not password or not port:
            raise ValueError("Hysteria2 URI is missing password or port")
        outbound = {
            "type": "hysteria2",
            "tag": tag,
            "server": host,
            "server_port": port,
            "password": password,
            "tls": tls_settings(params, host),
        }
        if not outbound["tls"].get("alpn"):
            outbound["tls"]["alpn"] = ["h3"]
        obfs_type = params.get("obfs", "")
        if obfs_type:
            obfs_password = params.get("obfs-password") or params.get("obfs_password")
            if obfs_type == "salamander" and not obfs_password:
                raise ValueError("Hysteria2 salamander obfuscation has no password")
            outbound["obfs"] = {"type": obfs_type}
            if obfs_password:
                outbound["obfs"]["password"] = obfs_password
        for key in ("up_mbps", "down_mbps"):
            value = params.get(key) or params.get(key.replace("_", ""))
            if value:
                try:
                    outbound[key] = int(value)
                except ValueError:
                    pass
        if params.get("hop_interval"):
            outbound["hop_interval"] = params["hop_interval"]
        return outbound

    raise ValueError("Unsupported proxy scheme")


def find_binary(name: str) -> str | None:
    env_name = name.upper().replace("-", "_") + "_BIN"
    configured = os.environ.get(env_name)
    if configured and Path(configured).is_file():
        return configured
    found = shutil.which(name)
    if found:
        return found
    local = Path(".tools") / name
    return str(local.resolve()) if local.is_file() else None


def allocate_local_ports(count: int) -> list[int]:
    """Reserve distinct ephemeral loopback ports before starting sing-box."""
    reservations: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            reservation = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            reservation.bind(("127.0.0.1", 0))
            reservations.append(reservation)
            ports.append(reservation.getsockname()[1])
    finally:
        for reservation in reservations:
            reservation.close()
    return ports


def recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise OSError("Unexpected EOF from SOCKS proxy")
        chunks.extend(chunk)
    return bytes(chunks)


def proxy_get_via_socks(port: int, timeout: float = PROXY_GET_TIMEOUT_SECONDS) -> float | None:
    """Perform an actual HTTPS GET through a local SOCKS5 proxy and return RTT in ms."""
    target_host = "www.gstatic.com"
    target_port = 443
    started = time.perf_counter()
    raw: socket.socket | None = None
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=min(timeout, 2.0))
        raw.settimeout(timeout)
        raw.sendall(b"\x05\x01\x00")
        if recv_exact(raw, 2) != b"\x05\x00":
            return None

        host_bytes = target_host.encode("idna")
        request = (
            b"\x05\x01\x00\x03"
            + bytes((len(host_bytes),))
            + host_bytes
            + target_port.to_bytes(2, "big")
        )
        raw.sendall(request)
        response = recv_exact(raw, 4)
        if response[0] != 5 or response[1] != 0:
            return None
        address_type = response[3]
        if address_type == 1:
            recv_exact(raw, 4)
        elif address_type == 3:
            address_length = recv_exact(raw, 1)[0]
            recv_exact(raw, address_length)
        elif address_type == 4:
            recv_exact(raw, 16)
        else:
            return None
        recv_exact(raw, 2)

        tls_socket = ssl.create_default_context().wrap_socket(raw, server_hostname=target_host)
        raw = None
        with tls_socket:
            tls_socket.sendall(
                b"GET /generate_204 HTTP/1.1\r\n"
                b"Host: www.gstatic.com\r\n"
                b"User-Agent: StekloMix-Proxy-Check/1.0\r\n"
                b"Accept: */*\r\n"
                b"Connection: close\r\n\r\n"
            )
            reader = tls_socket.makefile("rb")
            try:
                status_line = reader.readline(4096)
            finally:
                reader.close()
        match = re.match(rb"^HTTP/1\.[01]\s+(\d{3})\b", status_line)
        if not match:
            return None
        status_code = int(match.group(1))
        if not 200 <= status_code < 300:
            return None
        return (time.perf_counter() - started) * 1000
    except (OSError, ssl.SSLError, ValueError, TimeoutError):
        return None
    finally:
        if raw is not None:
            raw.close()


def local_port_ready(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.15):
            return True
    except OSError:
        return False


def run_singbox_batch(entries: list[dict], binary: str) -> dict[int, float] | None:
    """Run one sing-box process with a dedicated SOCKS inbound per outbound.

    None means sing-box rejected the batch config; the caller will split it to
    isolate an incompatible share link. An empty dict means valid config but
    no successful Via Proxy GET response.
    """
    if not entries:
        return {}
    ports = allocate_local_ports(len(entries))
    inbounds: list[dict] = []
    outbounds: list[dict] = []
    route_rules: list[dict] = []
    for position, (entry, local_port) in enumerate(zip(entries, ports)):
        inbound_tag = f"probe-in-{position}"
        outbound_tag = f"probe-out-{position}"
        outbound = dict(entry["outbound"])
        outbound["tag"] = outbound_tag
        inbounds.append({
            "type": "socks",
            "tag": inbound_tag,
            "listen": "127.0.0.1",
            "listen_port": local_port,
        })
        outbounds.append(outbound)
        route_rules.append({
            "inbound": [inbound_tag],
            "outbound": outbound_tag,
        })

    config = {
        "log": {"level": "error", "timestamp": False},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "rules": route_rules,
            "final": outbounds[0]["tag"],
        },
    }

    with tempfile.TemporaryDirectory(prefix="steklo-proxy-get-") as temp_dir:
        config_path = Path(temp_dir) / "sing-box.json"
        config_path.write_text(json.dumps(config, separators=(",", ":")), encoding="utf-8")
        try:
            process = subprocess.Popen(
                [binary, "run", "-c", str(config_path)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            return None

        try:
            ready_ports: set[int] = set()
            deadline = time.monotonic() + PROXY_START_TIMEOUT_SECONDS
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    return None
                for local_port in ports:
                    if local_port not in ready_ports and local_port_ready(local_port):
                        ready_ports.add(local_port)
                if len(ready_ports) == len(ports):
                    break
                time.sleep(0.05)
            if len(ready_ports) != len(ports):
                return None

            def check_entry(pair: tuple[dict, int]) -> tuple[int, float | None]:
                entry, local_port = pair
                return entry["index"], proxy_get_via_socks(local_port)

            with ThreadPoolExecutor(max_workers=min(PROXY_GET_MAX_WORKERS, len(entries))) as executor:
                results = list(executor.map(check_entry, zip(entries, ports)))
            return {index: latency for index, latency in results if latency is not None}
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)


def probe_singbox_entries(entries: list[dict], binary: str) -> dict[int, float]:
    """Probe batches; recursively split a rejected batch to isolate bad links."""
    if not entries:
        return {}
    result = run_singbox_batch(entries, binary)
    if result is not None:
        return result
    if len(entries) == 1:
        return {}
    middle = len(entries) // 2
    left = probe_singbox_entries(entries[:middle], binary)
    right = probe_singbox_entries(entries[middle:], binary)
    left.update(right)
    return left


def qwdtt_proxy_get_latency(uri: str, binary: str) -> float | None:
    """Use qwdtt-cli's SOCKS mode, then make the same HTTPS GET through it."""
    profile = "mix-probe"
    with tempfile.TemporaryDirectory(prefix="steklo-qwdtt-probe-") as temp_dir:
        work_dir = Path(temp_dir)
        env = os.environ.copy()
        env["HOME"] = temp_dir
        env["XDG_CONFIG_HOME"] = str(work_dir / "config")
        env["XDG_DATA_HOME"] = str(work_dir / "data")
        env["XDG_STATE_HOME"] = str(work_dir / "state")
        Path(env["XDG_CONFIG_HOME"]).mkdir(parents=True, exist_ok=True)
        Path(env["XDG_DATA_HOME"]).mkdir(parents=True, exist_ok=True)
        Path(env["XDG_STATE_HOME"]).mkdir(parents=True, exist_ok=True)

        # The URI (which contains the profile's secret fields) is sent only
        # through stdin and is never added to command-line arguments or logs.
        try:
            imported = subprocess.run(
                [binary, "profile", "import", profile],
                input=uri + "\n",
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=12,
                cwd=temp_dir,
                env=env,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if imported.returncode != 0:
            return None

        if local_port_ready(QWDTT_SOCKS_PORT):
            # Another process already owns qwdtt-cli's fixed SOCKS port.
            return None
        try:
            process = subprocess.Popen(
                [binary, "connect", profile, "-datapath", "socks"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                cwd=temp_dir,
                env=env,
            )
        except OSError:
            return None

        try:
            deadline = time.monotonic() + QWDTT_CONNECT_TIMEOUT_SECONDS
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    return None
                if local_port_ready(QWDTT_SOCKS_PORT):
                    latency = proxy_get_via_socks(QWDTT_SOCKS_PORT, timeout=3.0)
                    if latency is not None:
                        return latency
                time.sleep(0.6)
            return None
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)


def probe_and_order(
    uris: list[str],
    singbox_binary: str,
    qwdtt_binary: str | None,
) -> tuple[list[str], int, int]:
    """Keep nodes that return a real HTTPS GET response through the proxy."""
    singbox_entries: list[dict] = []
    qwdtt_entries: list[tuple[int, str]] = []
    unsupported = 0

    for index, uri in enumerate(uris):
        try:
            scheme = urlsplit(uri).scheme.lower()
            if scheme in {"vless", "hysteria2"}:
                outbound = sing_box_outbound(uri, f"out-{index}")
                singbox_entries.append({
                    "index": index,
                    "uri": uri,
                    "outbound": outbound,
                })
            elif scheme == "qwdtt":
                if qwdtt_binary:
                    qwdtt_entries.append((index, uri))
                else:
                    unsupported += 1
            else:
                unsupported += 1
        except (ValueError, TypeError):
            unsupported += 1

    results: dict[int, float] = {}
    for offset in range(0, len(singbox_entries), PROXY_GET_BATCH_SIZE):
        batch = singbox_entries[offset:offset + PROXY_GET_BATCH_SIZE]
        results.update(probe_singbox_entries(batch, singbox_binary))

    responsive: list[tuple[float, int, str]] = [
        (latency, index, uris[index])
        for index, latency in results.items()
    ]

    # qwdtt-cli uses a fixed local SOCKS5 port, so qWDTT nodes are tested one
    # at a time instead of racing over the same listener.
    for index, uri in qwdtt_entries:
        latency = qwdtt_proxy_get_latency(uri, qwdtt_binary) if qwdtt_binary else None
        if latency is not None:
            responsive.append((latency, index, uri))

    responsive.sort(key=lambda item: (item[0], item[1]))
    ordered = [uri for _, _, uri in responsive]
    failed = max(0, len(uris) - len(ordered))
    return ordered, len(ordered), failed



def country_sort_key(uri: str) -> tuple[int, str]:
    """Sort nodes by their normalized country label; preserve latency order per country."""
    raw_name = unquote(urlsplit(uri).fragment).strip()
    country_name = FLAG_RE.sub("", raw_name).strip()
    if not country_name:
        return (1, "")
    # Treat Ё as Е for a natural Russian alphabetical order.
    return (0, country_name.casefold().replace("ё", "е"))


def update_info_marker(config_count: int) -> str:
    """Create a non-connectable VLESS label with the sync timestamp and node count."""
    updated_at = datetime.now(timezone.utc).astimezone(timezone(timedelta(hours=3))).strftime("%d.%m.%Y %H:%M МСК")
    label = f"Обновлено: {updated_at} | Конфигов: {config_count}"
    return (
        "vless://00000000-0000-0000-0000-000000000000@example.invalid:1"
        f"?encryption=none#{label}"
    )

def profile_headers(
    template_path: Path = HEADER_TEMPLATE,
    profile_title: str | None = PROFILE_TITLE,
) -> list[str]:
    """Read profile metadata from a file, optionally replacing its title."""
    if not template_path.exists():
        raise FileNotFoundError(f"{template_path} is missing; cannot build profile headers.")
    headers = [
        line.strip()
        for line in template_path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip().startswith("#")
    ]
    if not headers:
        raise ValueError(f"{template_path} contains no profile headers.")

    if profile_title is None:
        return headers

    title_line = f"#profile-title: {profile_title}"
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


def routing_directives(path: Path) -> list[str]:
    """Preserve Happ routing directives when rebuilding a profile file."""
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.strip().lower().startswith("happ://")
    ]


def write_profile_file(
    path: Path,
    headers: list[str],
    servers: list[str],
    directives: list[str],
) -> None:
    """Write one standalone profile while preserving its metadata and Happ rules."""
    lines = headers + [""] + servers
    if directives:
        lines += [""] + directives
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_singbox_config(uris: list[str]) -> tuple[dict | None, int]:
    """Build a complete sing-box profile from nodes already checked by Via Proxy GET.

    sing-box has native VLESS and Hysteria2 outbounds. qWDTT and the separately
    pinned WDTT entry are intentionally not translated into fake/unsupported
    outbounds.
    """
    proxy_outbounds: list[dict] = []
    proxy_tags: list[str] = []
    skipped = 0

    for uri in uris:
        scheme = urlsplit(uri).scheme.lower()
        if scheme not in {"vless", "hysteria2"}:
            skipped += 1
            continue

        index = len(proxy_outbounds) + 1
        display_name = clean_server_name(unquote(urlsplit(uri).fragment))
        tag = f"node-{index:03d}" + (f" {display_name}" if display_name else "")
        try:
            outbound = sing_box_outbound(uri, tag)
        except (ValueError, TypeError):
            skipped += 1
            continue
        proxy_outbounds.append(outbound)
        proxy_tags.append(tag)

    if not proxy_outbounds:
        return None, skipped

    outbounds = proxy_outbounds + [
        {
            "type": "urltest",
            "tag": "auto",
            "outbounds": proxy_tags,
            "url": PROXY_GET_URL,
            "interval": "5m",
            "tolerance": 100,
            "interrupt_exist_connections": True,
        },
        {
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["auto", *proxy_tags, "direct"],
            "default": "auto",
            "interrupt_exist_connections": True,
        },
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
    ]

    config = {
        "$schema": "https://sing-box.sagernet.org/schema.json",
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "dns-remote",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "tls": {
                        "enabled": True,
                        "server_name": "cloudflare-dns.com",
                    },
                    "detour": "proxy",
                },
                {"type": "local", "tag": "dns-local"},
            ],
            "final": "dns-remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": [
                    "172.19.0.1/30",
                    "fdfe:dcba:9876::1/126",
                ],
                "auto_route": True,
                "strict_route": True,
                "stack": "system",
            },
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": 2080,
            },
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                {
                    "protocol": ["dns"],
                    "action": "hijack-dns",
                }
            ],
            "final": "proxy",
            "auto_detect_interface": True,
            "default_domain_resolver": "dns-local",
        },
        "experimental": {
            "clash_api": {
                "external_controller": "127.0.0.1:9090",
            }
        },
    }
    return config, skipped


def write_singbox_file(path: Path, uris: list[str]) -> tuple[bool, int, int]:
    """Write a sing-box JSON profile, preserving the previous file if empty."""
    config, skipped = build_singbox_config(uris)
    if config is None:
        return False, 0, skipped

    path.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return True, len(config["outbounds"]) - 4, skipped



def mihomo_outbound(uri: str, name: str) -> dict:
    """Convert supported VLESS/Hysteria2 share links to a native Mihomo proxy."""
    parsed = urlsplit(uri)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port
    params = query_params(uri)

    if not host or not port:
        raise ValueError("Missing server host or port")

    if scheme == "vless":
        user_id = unquote(parsed.username or "")
        if not user_id:
            raise ValueError("VLESS URI is missing UUID")

        proxy: dict = {
            "name": name,
            "type": "vless",
            "server": host,
            "port": port,
            "uuid": user_id,
            "udp": True,
        }

        flow = params.get("flow", "")
        if flow:
            if flow != "xtls-rprx-vision":
                raise ValueError("Unsupported VLESS flow")
            proxy["flow"] = flow

        packet_encoding = params.get("packetEncoding") or params.get("packet_encoding")
        if packet_encoding in {"xudp", "packetaddr"}:
            proxy["packet-encoding"] = packet_encoding

        security = (params.get("security") or "none").lower()
        if security in {"tls", "reality"}:
            proxy["tls"] = True
            server_name = params.get("sni") or params.get("serverName") or host
            if server_name:
                proxy["servername"] = server_name
            if truthy(params.get("allowInsecure") or params.get("insecure")):
                proxy["skip-cert-verify"] = True

            alpn = split_csv(params.get("alpn"))
            if alpn:
                proxy["alpn"] = alpn

            fingerprint = params.get("fp") or params.get("fingerprint")
            allowed_fingerprints = {
                "chrome", "firefox", "safari", "ios", "android",
                "edge", "360", "qq", "random",
            }
            if fingerprint and fingerprint.lower() in allowed_fingerprints:
                proxy["client-fingerprint"] = fingerprint

            if security == "reality":
                public_key = params.get("pbk") or params.get("publicKey")
                if not public_key:
                    raise ValueError("Reality VLESS URI has no public key")
                proxy["reality-opts"] = {
                    "public-key": public_key,
                    "short-id": params.get("sid") or params.get("shortId") or "",
                }
        elif security not in {"none", ""}:
            raise ValueError("Unsupported VLESS security mode")

        encryption = params.get("encryption", "")
        if encryption and encryption.lower() != "none":
            proxy["encryption"] = encryption

        transport_type = (params.get("type") or "tcp").lower()
        path = params.get("path", "")
        transport_host = params.get("host", "")
        hosts = [part.strip() for part in transport_host.split(",") if part.strip()]

        if transport_type in {"", "tcp", "raw"}:
            proxy["network"] = "tcp"
        elif transport_type == "ws":
            proxy["network"] = "ws"
            ws_opts: dict = {}
            if path:
                ws_opts["path"] = path
            if transport_host:
                ws_opts["headers"] = {"Host": transport_host}
            early_data = params.get("ed")
            if early_data:
                try:
                    ws_opts["max-early-data"] = int(early_data)
                except ValueError:
                    pass
            early_data_header = params.get("eh")
            if early_data_header:
                ws_opts["early-data-header-name"] = early_data_header
            if ws_opts:
                proxy["ws-opts"] = ws_opts
        elif transport_type in {"grpc", "gun"}:
            proxy["network"] = "grpc"
            service_name = params.get("serviceName") or params.get("service_name") or path.lstrip("/")
            if service_name:
                proxy["grpc-opts"] = {"grpc-service-name": service_name}
        elif transport_type == "http":
            proxy["network"] = "http"
            http_opts: dict = {}
            if path:
                http_opts["path"] = [path]
            if hosts:
                http_opts["headers"] = {"Host": hosts}
            if http_opts:
                proxy["http-opts"] = http_opts
        elif transport_type == "h2":
            proxy["network"] = "h2"
            h2_opts: dict = {}
            if hosts:
                h2_opts["host"] = hosts
            if path:
                h2_opts["path"] = path
            if h2_opts:
                proxy["h2-opts"] = h2_opts
        elif transport_type == "xhttp":
            proxy["network"] = "xhttp"
            xhttp_opts: dict = {}
            if path:
                xhttp_opts["path"] = path
            if transport_host:
                xhttp_opts["host"] = transport_host
            mode = params.get("mode")
            if mode in {"auto", "stream-one", "stream-up", "packet-up"}:
                xhttp_opts["mode"] = mode
            if xhttp_opts:
                proxy["xhttp-opts"] = xhttp_opts
        else:
            raise ValueError(f"Unsupported Mihomo VLESS transport: {transport_type}")

        return proxy

    if scheme == "hysteria2":
        # In Hysteria2 share links, the URI user-info is the authentication password.
        password = unquote(parsed.username or parsed.password or "")
        if not password:
            raise ValueError("Hysteria2 URI is missing password")

        proxy = {
            "name": name,
            "type": "hysteria2",
            "server": host,
            "port": port,
            "password": password,
        }

        sni = params.get("sni") or params.get("serverName") or host
        if sni:
            proxy["sni"] = sni
        if truthy(params.get("allowInsecure") or params.get("insecure")):
            proxy["skip-cert-verify"] = True

        alpn = split_csv(params.get("alpn"))
        if alpn:
            proxy["alpn"] = alpn

        obfs_type = params.get("obfs", "")
        if obfs_type:
            if obfs_type not in {"salamander", "gecko"}:
                raise ValueError("Unsupported Hysteria2 obfuscation type")
            proxy["obfs"] = obfs_type
            obfs_password = params.get("obfs-password") or params.get("obfs_password")
            if obfs_password:
                proxy["obfs-password"] = obfs_password
            elif obfs_type == "salamander":
                raise ValueError("Hysteria2 salamander obfuscation has no password")

        for output_key, candidates in (
            ("up", ("up", "up_mbps", "upMbps")),
            ("down", ("down", "down_mbps", "downMbps")),
        ):
            value = next((params[key] for key in candidates if params.get(key)), "")
            if value:
                proxy[output_key] = value

        hop_interval = params.get("hop_interval") or params.get("hop-interval")
        if hop_interval:
            proxy["hop-interval"] = hop_interval
        ports = params.get("ports")
        if ports:
            proxy["ports"] = ports

        return proxy

    raise ValueError("Unsupported proxy scheme")


def build_mihomo_config(uris: list[str]) -> tuple[dict | None, int]:
    """Build a Mihomo profile from nodes already checked by Via Proxy GET.

    Mihomo supports native VLESS and Hysteria2 outbounds. qWDTT and the
    separately pinned WDTT entry are intentionally omitted.
    """
    proxies: list[dict] = []
    proxy_names: list[str] = []
    name_counts: dict[str, int] = {}
    skipped = 0

    for uri in uris:
        scheme = urlsplit(uri).scheme.lower()
        if scheme not in {"vless", "hysteria2"}:
            skipped += 1
            continue

        base_name = clean_server_name(unquote(urlsplit(uri).fragment))
        if not base_name:
            base_name = f"Сервер {len(proxies) + 1}"
        next_count = name_counts.get(base_name, 0) + 1
        name_counts[base_name] = next_count
        display_name = base_name if next_count == 1 else f"{base_name} {next_count}"

        try:
            proxy = mihomo_outbound(uri, display_name)
        except (ValueError, TypeError):
            skipped += 1
            continue

        proxies.append(proxy)
        proxy_names.append(display_name)

    if not proxies:
        return None, skipped

    config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": True,
        "external-controller": "127.0.0.1:9090",
        "profile": {
            "store-selected": True,
            "store-fake-ip": True,
        },
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "Авто",
                "type": "url-test",
                "proxies": proxy_names,
                "url": PROXY_GET_URL,
                "interval": 300,
                "tolerance": 100,
                "lazy": False,
            },
            {
                "name": "Выбор",
                "type": "select",
                "proxies": ["Авто", *proxy_names, "DIRECT"],
            },
        ],
        "rules": ["MATCH,Выбор"],
    }
    return config, skipped


def write_mihomo_file(path: Path, uris: list[str]) -> tuple[bool, int, int]:
    """Write a Mihomo YAML profile, preserving the previous file if empty.

    JSON is a valid YAML 1.2 subset; emitting it as flow-style YAML avoids adding
    a third-party serializer dependency to the scheduled parser.
    """
    config, skipped = build_mihomo_config(uris)
    if config is None:
        return False, 0, skipped

    path.write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return True, len(config["proxies"]), skipped

def fetch_source_or_skip(label: str, url: str) -> tuple[list[str], bool]:
    """Fetch one source independently; a broken source must not abort the sync."""
    try:
        uris = fetch_source_uris(url)
    except Exception as exc:
        print(
            f"WARNING: {label} unavailable or invalid ({url}); "
            f"continuing with remaining sources: {exc}",
            file=sys.stderr,
        )
        return [], False

    print(f"OK: {label} ({url}) — parsed {len(uris)} config(s).")
    return uris, True


def main() -> int:
    # Each subscription source is isolated: DNS, HTTP or parse errors in one
    # source do not prevent the other sources from being used.
    main_uris, main_ok = fetch_source_or_skip("ЧС main", MAIN_SOURCE_URL)

    additional_blacklist_results = [
        fetch_source_or_skip(f"ЧС {label}", url)
        for label, url in BLACKLIST_SOURCE_URLS
    ]
    blacklist_uris = merge_unique(
        [uris for uris, _ok in additional_blacklist_results]
    )
    additional_blacklist_ok = any(
        ok for _uris, ok in additional_blacklist_results
    )

    whitelist_results = [
        fetch_source_or_skip(f"БС {label}", url)
        for label, url in WHITELIST_SOURCE_URLS
    ]
    whitelist_uris = merge_unique([uris for uris, _ok in whitelist_results])
    whitelist_source_ok = [ok for _uris, ok in whitelist_results]
    whitelist_ok = any(whitelist_source_ok)

    blacklist_sources_ok = main_ok or additional_blacklist_ok

    successful_sources = (
        int(main_ok)
        + sum(ok for _uris, ok in additional_blacklist_results)
        + sum(whitelist_source_ok)
    )
    if successful_sources == 0:
        print(
            "All subscription sources failed or contained no supported URI lines; "
            "keeping mix.txt, BS.txt and CHS.txt unchanged.",
            file=sys.stderr,
        )
        # Treat source outages as a skipped update, not a failed workflow.
        return 0

    singbox_binary = find_binary("sing-box")
    if not singbox_binary:
        print(
            "Via Proxy GET requires sing-box. Install it or run the GitHub Actions workflow.",
            file=sys.stderr,
        )
        return 1
    qwdtt_binary = find_binary("qwdtt-cli")

    # Keep the pinned WDTT server as the sole entry for its IP.
    # It is appended after checked subscription nodes and is not included in
    # the Via Proxy GET counters because this WDTT format has no probe adapter here.
    pinned_ip_key = duplicate_ip_key(PINNED_WDTT_URI)

    # Blacklist/main sources have priority. Duplicate server IPs are removed
    # before probing, regardless of protocol, port, credentials or labels.
    combined_middle = blacklist_uris + main_uris
    middle_uris = [
        uri for uri in merge_unique([blacklist_uris, main_uris])
        if duplicate_ip_key(uri) != pinned_ip_key
    ]
    duplicate_count = len(combined_middle) - len(middle_uris)

    seen_keys = {pinned_ip_key}
    seen_keys.update(duplicate_ip_key(uri) for uri in middle_uris)
    whitelist_candidates: list[str] = []
    for uri in whitelist_uris:
        key = duplicate_ip_key(uri)
        if key in seen_keys:
            duplicate_count += 1
            continue
        seen_keys.add(key)
        whitelist_candidates.append(uri)

    checked_middle, middle_ok, middle_failed = probe_and_order(
        middle_uris, singbox_binary, qwdtt_binary
    )
    checked_whitelist, white_ok, white_failed = probe_and_order(
        whitelist_candidates, singbox_binary, qwdtt_binary
    )

    # Group servers alphabetically by country. Python's stable sort preserves
    # the Via Proxy GET latency order among servers from the same country.
    checked_middle.sort(key=country_sort_key)
    checked_whitelist.sort(key=country_sort_key)

    total_config_count = len(checked_middle) + len(checked_whitelist) + 1
    info_marker = update_info_marker(total_config_count)

    total_candidates = len(middle_uris) + len(whitelist_candidates)
    total_checked = len(checked_middle) + len(checked_whitelist)
    if total_candidates and not total_checked:
        print(
            "No node passed Via Proxy GET; keeping the previous mix.txt unchanged.",
            file=sys.stderr,
        )
        return 1

    # Capture each profile's own metadata and Happ routing rules before
    # replacing its server list. CHS.txt is also the metadata template for mix.txt.
    mix_headers = profile_headers(HEADER_TEMPLATE, PROFILE_TITLE)
    chs_headers = profile_headers(Path("CHS.txt"), profile_title=None)
    bs_headers = profile_headers(Path("BS.txt"), profile_title=None)
    chs_directives = routing_directives(Path("CHS.txt"))
    bs_directives = routing_directives(Path("BS.txt"))

    lines = (
        mix_headers
        + ["", info_marker, "", BLACKLIST_MARKER, ""]
        + checked_middle
        + ["", WHITELIST_MARKER, ""]
        + checked_whitelist
        + [PINNED_WDTT_URI]
    )
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")

    mix_sin_written, mix_sin_count, mix_sin_skipped = write_singbox_file(
        Path("MIX_SIN.json"), checked_middle + checked_whitelist
    )
    if mix_sin_written:
        print(
            f"Updated MIX_SIN.json: {mix_sin_count} VLESS/Hysteria2 node(s); "
            f"excluded unsupported sing-box protocols: {mix_sin_skipped}."
        )
    else:
        print("MIX_SIN.json kept unchanged: no supported sing-box nodes passed Via Proxy GET.")

    mix_mihomo_written, mix_mihomo_count, mix_mihomo_skipped = write_mihomo_file(
        Path("MIX_MIHOMO.yaml"), checked_middle + checked_whitelist
    )
    if mix_mihomo_written:
        print(
            f"Updated MIX_MIHOMO.yaml: {mix_mihomo_count} VLESS/Hysteria2 node(s); "
            f"excluded unsupported Mihomo protocols: {mix_mihomo_skipped}."
        )
    else:
        print("MIX_MIHOMO.yaml kept unchanged: no supported Mihomo nodes passed Via Proxy GET.")

    chs_file_servers = checked_middle + [PINNED_WDTT_URI]
    chs_file_servers.sort(key=country_sort_key)
    if blacklist_sources_ok and not (middle_uris and not checked_middle):
        write_profile_file(Path("CHS.txt"), chs_headers, chs_file_servers, chs_directives)
        print(f"Updated CHS.txt: {len(chs_file_servers)} ЧС server(s).")
        chs_sin_written, chs_sin_count, chs_sin_skipped = write_singbox_file(
            Path("CHS_SIN.json"), checked_middle
        )
        if chs_sin_written:
            print(
                f"Updated CHS_SIN.json: {chs_sin_count} VLESS/Hysteria2 node(s); "
                f"excluded unsupported sing-box protocols: {chs_sin_skipped}."
            )
        else:
            print("CHS_SIN.json kept unchanged: no supported sing-box nodes passed Via Proxy GET.")
        chs_mihomo_written, chs_mihomo_count, chs_mihomo_skipped = write_mihomo_file(
            Path("CHS_MIHOMO.yaml"), checked_middle
        )
        if chs_mihomo_written:
            print(
                f"Updated CHS_MIHOMO.yaml: {chs_mihomo_count} VLESS/Hysteria2 node(s); "
                f"excluded unsupported Mihomo protocols: {chs_mihomo_skipped}."
            )
        else:
            print("CHS_MIHOMO.yaml kept unchanged: no supported Mihomo nodes passed Via Proxy GET.")
    elif not blacklist_sources_ok:
        print("CHS.txt kept unchanged: all ЧС sources are unavailable or invalid.")
    else:
        print("CHS.txt kept unchanged: ЧС candidates were found, but none passed Via Proxy GET.")

    if whitelist_ok and not (whitelist_candidates and not checked_whitelist):
        write_profile_file(Path("BS.txt"), bs_headers, checked_whitelist, bs_directives)
        print(f"Updated BS.txt: {len(checked_whitelist)} БС server(s).")
        bs_sin_written, bs_sin_count, bs_sin_skipped = write_singbox_file(
            Path("BS_SIN.json"), checked_whitelist
        )
        if bs_sin_written:
            print(
                f"Updated BS_SIN.json: {bs_sin_count} VLESS/Hysteria2 node(s); "
                f"excluded unsupported sing-box protocols: {bs_sin_skipped}."
            )
        else:
            print("BS_SIN.json kept unchanged: no supported sing-box nodes passed Via Proxy GET.")
        bs_mihomo_written, bs_mihomo_count, bs_mihomo_skipped = write_mihomo_file(
            Path("BS_MIHOMO.yaml"), checked_whitelist
        )
        if bs_mihomo_written:
            print(
                f"Updated BS_MIHOMO.yaml: {bs_mihomo_count} VLESS/Hysteria2 node(s); "
                f"excluded unsupported Mihomo protocols: {bs_mihomo_skipped}."
            )
        else:
            print("BS_MIHOMO.yaml kept unchanged: no supported Mihomo nodes passed Via Proxy GET.")
    elif not whitelist_ok:
        print("BS.txt kept unchanged: БС source is unavailable or invalid.")
    else:
        print("BS.txt kept unchanged: БС candidates were found, but none passed Via Proxy GET.")

    print(
        f"Updated {OUTPUT}: {len(checked_middle)} main/blacklist and "
        f"{len(checked_whitelist)} whitelist URI(s); "
        f"Via Proxy GET successful: {middle_ok + white_ok}; "
        f"failed/unsupported: {middle_failed + white_failed}; "
        f"duplicate IP entries removed: {duplicate_count}; "
        f"subscription sources parsed: {successful_sources}; "
        "pinned WDTT entries appended: 1 (not Via Proxy GET-tested)."
    )
    if not qwdtt_binary and any(urlsplit(uri).scheme.lower() == "qwdtt" for uri in middle_uris + whitelist_candidates):
        print("qwdtt-cli is missing; qWDTT entries were excluded from the checked output.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
