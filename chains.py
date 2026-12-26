"""
netwatch.chains — связывание DNS-запроса → IP-соединение → SNI.

Работает по кэшу: resolver копит (домен, ip, ts), аналитик при
сопоставлении пакета смотрит, резолвился ли этот IP по домену.
Хранение — OrderedDict с вытеснением по возрасту (10k записей хватает
надолго: DNS-ответы идут по одному на соединение).
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional, Tuple
from collections import OrderedDict

MAX_ENTRIES = 10000


class DnsCache:
    """ip -> [(domain, ts), ...] плюс домен -> ip для обратного поиска."""

    def __init__(self, max_entries: int = MAX_ENTRIES):
        self.max = max_entries
        self.by_ip: "OrderedDict[str, List[Tuple[str, float]]]" = OrderedDict()
        self.by_host: "OrderedDict[str, List[Tuple[str, float]]]" = OrderedDict()
        self._total = 0

    def add(self, domain: str, ip: str, ts: Optional[float] = None) -> None:
        if not domain or not ip:
            return
        ts = ts if ts is not None else time.time()
        domain = domain.lower().rstrip(".")
        rows = self.by_ip.get(ip)
        if rows is None:
            rows = []
            self.by_ip[ip] = rows
            self._total += 1
        # дедуп: тот же домен не плодим
        if not rows or rows[-1][0] != domain:
            rows.append((domain, ts))
            if len(rows) > 8:
                del rows[:-8]
        rows_h = self.by_host.get(domain)
        if rows_h is None:
            rows_h = []
            self.by_host[domain] = rows_h
            self._total += 1
        rows_h.append((ip, ts))
        if len(rows_h) > 8:
            del rows_h[:-8]
        self.by_ip.move_to_end(ip)
        self.by_host.move_to_end(domain)
        while self._total > self.max and self.by_ip:
            k, _ = self.by_ip.popitem(last=False)
            self._total -= 1
            for _, ip2 in list(self.by_host.get(k, [])):
                pass  # обратный индекс чистится лениво ниже
        # ленивая чистка обратного индекса
        if len(self.by_host) > self.max:
            for k in list(self.by_host.keys())[: len(self.by_host) - self.max]:
                self.by_host.pop(k, None)

    def resolve(self, ip: str, window: float = 1800.0) -> Optional[str]:
        """Домен, который резолвился в этот IP. None если неизвестен."""
        rows = self.by_ip.get(ip)
        if not rows:
            return None
        now = time.time()
        # сначала свежие
        for domain, ts in reversed(rows):
            if now - ts <= window or ts > now:
                return domain
        return rows[-1][0]

    def ips_for(self, domain: str) -> List[str]:
        domain = domain.lower().rstrip(".")
        return [ip for ip, _ in self.by_host.get(domain, [])]

    def __len__(self) -> int:
        return self._total


def chain_line(dns_cache: DnsCache, sni: str, src_ip: str, dst_ip: str) -> str:
    """
    Одна строка цепочки: «dns evil.com → 1.2.3.4:443 sni=evil.com».
    Пустые звенья пропускаются.
    """
    parts = []
    domain = None
    if dst_ip:
        domain = dns_cache.resolve(dst_ip)
    if domain:
        parts.append(f"dns {domain} → {dst_ip}")
    else:
        parts.append(f"ip {dst_ip}" if dst_ip else "")
    if sni:
        parts.append(f"sni {sni}")
    if src_ip:
        parts.append(f"src {src_ip}")
    return " | ".join(p for p in parts if p)
