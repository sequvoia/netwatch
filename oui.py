"""
netwatch.oui — вендор MAC-адреса.

Работает так:
  1. если рядом лежит кэш IEEE (oui_cache.txt) — читаем его
  2. иначе пытаемся скачать один раз и сохранить
  3. иначе — встроенная таблица самых частых префиксов
  4. отдельно ловим локально administered MAC (рандомизация в wifi)
"""

from __future__ import annotations

import os
import re
import threading
from typing import Optional

CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "oui_cache.txt")
IEEE_URL = "https://standards-oui.ieee.org/oui/oui.txt"

# встроенная мини-таблица (пока качается или если нет сети)
BUNDLED = {
    "000C29": "VMware",
    "000569": "VMware",
    "001C14": "VMware",
    "005056": "VMware",
    "080027": "VirtualBox",
    "525400": "QEMU/KVM",
    "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "00163C": "Raspberry Pi",
    "001A11": "Google",
    "F4F5D8": "Google",
    "3C5AB4": "Google",
    "001B21": "Intel",
    "001E67": "Intel",
    "002314": "Intel",
    "6805CA": "Intel",
    "8C1645": "Intel",
    "A0C589": "Intel",
    "B49691": "Intel",
    "D8FC93": "Intel",
    "00E04C": "Realtek",
    "50C7BF": "TP-Link",
    "1C61B4": "TP-Link",
    "647002": "TP-Link",
    "98DAC4": "TP-Link",
    "C4E984": "TP-Link",
    "64CC2E": "Xiaomi",
    "8CBEBE": "Xiaomi",
    "F88FCA": "Xiaomi",
    "7811DC": "Xiaomi",
    "00E0FC": "Huawei",
    "286C07": "Huawei",
    "4846FB": "Huawei",
    "00166C": "Samsung",
    "0050F2": "Microsoft",
    "7C1E52": "Microsoft",
    "0003FF": "Microsoft",
    "00155D": "Hyper-V",
    "00000C": "Cisco",
    "001A2F": "Cisco",
    "FCFBFB": "Cisco",
    "001E4F": "Cisco",
    "002481": "Cisco",
    "00078D": "Cisco-Linksys",
    "001D7E": "Cisco-Linksys",
    "E8CD2D": "Huawei",
    "001788": "Philips",
    "000D3A": "Microsoft (Azure)",
    "00155D": "Microsoft Hyper-V",
    "001C42": "Parallels",
    "0021F6": "Oracle (VirtualBox)",
    "080027": "Oracle VirtualBox",
    "001422": "Dell",
    "001A4B": "Dell",
    "B8AC6F": "Dell",
    "001E4F": "Dell",
    "00219D": "Dell",
    "001372": "Dell",
    "001635": "Hewlett-Packard",
    "001A4B": "Hewlett-Packard",
    "28D244": "Hewlett-Packard",
    "3C4A92": "Hewlett-Packard",
    "645106": "Hewlett-Packard",
    "001E8F": "Canon",
    "001DD8": "Canon",
    "001E90": "Microsoft",
    "001FC4": "Ubiquiti",
    "74ACB9": "Ubiquiti",
    "0418D6": "Ubiquiti",
    "00045E": "3Com",
    "001279": "3Com",
    "00016C": "Intel",
    "0002B3": "Intel",
    "001320": "Intel",
    "0016EA": "Intel",
    "0019D1": "Intel",
    "001B21": "Intel",
    "001CC0": "Intel",
    "001DE0": "Intel",
    "001E64": "Intel",
    "001F3B": "Intel",
    "00215C": "Intel",
    "0022FA": "Intel",
    "002314": "Intel",
    "0024D6": "Intel",
    "0026C6": "Intel",
    "0481AE": "Intel",
    "08D40B": "Intel",
    "0C8BFD": "Intel",
    "100B90": "Intel",
    "14A578": "Intel",
    "183DA2": "Intel",
    "1C4D70": "Intel",
    "247703": "Intel",
    "286E35": "Intel",
    "2C4D54": "Intel",
    "303A64": "Intel",
    "345DEC": "Intel",
    "3464A9": "Intel",
    "380025": "Intel",
    "3C970E": "Intel",
    "40A8F0": "Intel",
    "448500": "Intel",
    "4C8093": "Intel",
    "507B9D": "Intel",
    "54D705": "Intel",
    "5C514F": "Intel",
    "605718": "Intel",
    "648099": "Intel",
    "68F728": "Intel",
    "6C8813": "Intel",
    "74E50B": "Intel",
    "78FF88": "Intel",
    "7C2BE2": "Intel",
    "8086F4": "Intel",
    "84A6C8": "Intel",
    "8C1645": "Intel",
    "902E1C": "Intel",
    "94659C": "Intel",
    "9C4FCF": "Intel",
    "A0C589": "Intel",
    "A44CC8": "Intel",
    "A4C494": "Intel",
    "A860B6": "Intel",
    "AC7289": "Intel",
    "B49691": "Intel",
    "B808CF": "Intel",
    "BC7737": "Intel",
    "C401B2": "Intel",
    "C85B76": "Intel",
    "CC53B5": "Intel",
    "D0C94C": "Intel",
    "D4AE52": "Intel",
    "D8FC93": "Intel",
    "E09467": "Intel",
    "E4029B": "Intel",
    "E86E44": "Intel",
    "EC8EAD": "Intel",
    "F48C50": "Intel",
    "F81654": "Intel",
    "FC7774": "Intel",
}

_table: dict = {}
_lock = threading.Lock()
_loaded = False
_fetch_started = False


def _normalize(mac: str) -> str:
    hexs = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    return hexs[:6]


def _load_locked() -> None:
    global _loaded
    if _loaded:
        return
    _table.update({k: v for k, v in BUNDLED.items()})
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    parts = line.split("\t")
                    if len(parts) >= 2:
                        key = _normalize(parts[0])
                        if len(key) == 6:
                            _table[key] = parts[1].strip()
        except Exception:
            pass
    _loaded = True


def _fetch_async() -> None:
    """Скачивает IEEE oui один раз в фоне и дописывает кэш."""
    global _fetch_started
    with _lock:
        if _fetch_started:
            return
        _fetch_started = True
    if os.path.exists(CACHE_FILE):
        return
    try:
        import requests
        r = requests.get(IEEE_URL, timeout=20)
        r.raise_for_status()
        rows = []
        for line in r.text.splitlines():
            m = re.match(r"^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s*\(base16\)\s+(.+)$", line)
            if m:
                rows.append(f"{m.group(1)}\t{m.group(2).strip()}")
        if rows:
            with open(CACHE_FILE, "w", encoding="utf-8") as f:
                f.write("\n".join(rows))
            with _lock:
                for line in rows:
                    parts = line.split("\t")
                    key = _normalize(parts[0])
                    if len(key) == 6:
                        _table[key] = parts[1]
    except Exception:
        pass


def vendor_for(mac: str, fetch: bool = True) -> str:
    """Вендор по MAC. Пустой/мусорный MAC -> ''."""
    key = _normalize(mac)
    if len(key) != 6:
        return ""
    if mac_is_local(mac):
        return "локальный MAC (рандомизация wifi)"
    with _lock:
        _load_locked()
        v = _table.get(key, "")
    if not v and fetch:
        _fetch_async()
    return v


def mac_is_local(mac: str) -> bool:
    """Второй младший бит первого байта = локально administered (randomized)."""
    key = _normalize(mac)
    if len(key) != 6:
        return False
    try:
        first = int(key[:2], 16)
    except ValueError:
        return False
    return bool(first & 0x02)


def is_broadcast(mac: str) -> bool:
    return _normalize(mac) == "FFFFFF"
