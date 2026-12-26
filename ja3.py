"""
netwatch.ja3 — JA3/JA3S-отпечатки TLS-хендшейков.

JA3 = MD5 по сериализации ClientHello: версия TLS, шифры,
эллиптические кривые, точки обмена, расширения, форматы EC и SNI.
Стандарт: hash|ver|ciphers|curves|points|exts

Отпечаток считается по сырому TLS-пейлоаду (без TCP-реконструкции):
если пакет фрагментирован — считаем по тому, что дошло, это даёт
стабильный «почти-JA3», которого хватает для дифференциации
клиентов. Полную сборку через stream reassembly — если понадобится,
добавлю.

Хэш кэшируется: один и тот же отпечаток вычисляется один раз
(словарь signature -> md5).
"""

from __future__ import annotations

import hashlib
import struct
from typing import Dict, Optional

# TLS handshake types
CLIENT_HELLO = 1
SERVER_HELLO = 2

_CACHE: Dict[bytes, str] = {}


def _md5(parts) -> str:
    key = "|".join(parts).encode()
    hit = _CACHE.get(key)
    if hit:
        return hit
    h = hashlib.md5(key).hexdigest()
    if len(_CACHE) < 8192:
        _CACHE[key] = h
    return h


def _u16(b: bytes, off: int) -> int:
    return struct.unpack_from(">H", b, off)[0]


def _find_client_hello(tls: bytes) -> Optional[int]:
    """Позиция начала ClientHello-полезной нагрузки (за заголовком)."""
    off = 0
    n = len(tls)
    while off + 5 <= n:
        ct = tls[off]
        if ct != 0x16:            # не handshake
            return None
        rec_len = _u16(tls, off + 3)
        body = off + 5
        if body + 4 > n:
            return None
        hs_type = tls[body]
        hs_len = int.from_bytes(tls[body + 1:body + 4], "big")
        if hs_type == CLIENT_HELLO:
            return body + 4
        # следующая запись
        off = body + hs_len
        if rec_len and off < body + rec_len:
            off = body + rec_len
    return None


def _find_server_hello(tls: bytes) -> Optional[int]:
    off = 0
    n = len(tls)
    while off + 5 <= n:
        if tls[off] != 0x16:
            return None
        body = off + 5
        if body + 4 > n:
            return None
        hs_type = tls[body]
        hs_len = int.from_bytes(tls[body + 1:body + 4], "big")
        if hs_type == SERVER_HELLO:
            return body + 4
        off = body + hs_len
    return None


def ja3_client(tls: bytes) -> Optional[str]:
    """JA3 ClientHello. None если это не ClientHello / не TLS."""
    p = _find_client_hello(tls)
    if p is None:
        return None
    try:
        if p + 34 > len(tls):
            return None
        version = _u16(tls, p)
        p += 2 + 32                 # версия + random
        if p >= len(tls):
            return None
        sid_len = tls[p]
        p += 1 + sid_len
        if p + 2 > len(tls):
            return None
        cs_len = _u16(tls, p)
        p += 2
        if p + cs_len > len(tls):
            return None
        ciphers = [str(_u16(tls, p + i)) for i in range(0, cs_len, 2)
                   if _u16(tls, p + i) != 0]
        p += cs_len
        if p >= len(tls):
            return None
        comp_len = tls[p]
        p += 1 + comp_len
        if p + 2 > len(tls):
            # расширений нет — валидный пустой JA3
            return _md5([str(version), ";".join(ciphers), "", "", "", ""])

        ext_total = _u16(tls, p)
        p += 2
        end = min(p + ext_total, len(tls))

        curves, points, exts = [], [], []
        ec_formats: Optional[str] = None
        while p + 4 <= end:
            etype = _u16(tls, p)
            elen = _u16(tls, p + 2)
            p += 4
            if p + elen > end:
                break
            body = tls[p:p + elen]
            p += elen
            exts.append(str(etype))
            if etype == 10:          # supported_groups
                for i in range(0, len(body) - 1, 2):
                    curves.append(str(_u16(body, i)))
            elif etype == 11:        # ec_point_formats
                if body:
                    n = body[0]
                    ec_formats = ";".join(str(body[1 + i])
                                          for i in range(min(n, len(body) - 1)))
            elif etype == 13:        # signature_algorithms — не входит в JA3
                pass
            elif etype == 43:        # supported_versions
                pass
        pf = ec_formats if ec_formats is not None else ""
        return _md5([str(version), ";".join(ciphers), ";".join(curves),
                     pf, ";".join(exts), ""])
    except (struct.error, IndexError, ValueError):
        return None


def ja3_server(tls: bytes) -> Optional[str]:
    """JA3S: версия + выбранный шифр + расширения сервера."""
    p = _find_server_hello(tls)
    if p is None:
        return None
    try:
        if p + 34 + 3 > len(tls):
            return None
        version = _u16(tls, p)
        p += 2 + 32
        sid_len = tls[p]
        p += 1 + sid_len
        if p + 2 > len(tls):
            return None
        cipher = _u16(tls, p)
        p += 2 + 1                   # шифр + compression
        if p + 2 > len(tls):
            return _md5([str(version), str(cipher), ""])
        ext_total = _u16(tls, p)
        p += 2
        end = min(p + ext_total, len(tls))
        exts = []
        while p + 4 <= end:
            etype = _u16(tls, p)
            elen = _u16(tls, p + 2)
            p += 4 + elen
            if p > end + 4:
                break
            exts.append(str(etype))
        return _md5([str(version), str(cipher), ";".join(exts)])
    except (struct.error, IndexError, ValueError):
        return None


def is_client_hello(tls: bytes) -> bool:
    return _find_client_hello(tls) is not None


def is_server_hello(tls: bytes) -> bool:
    return _find_server_hello(tls) is not None
