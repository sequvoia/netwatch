"""
netwatch.ioc — публичные списки индикаторов компрометации (abuse.ch).

Фиды (без ключей, с кэшем на диске):
  feodo     — IP C2-серверов Feodo Tracker        (ipblocklist)
  sslbl     — IP из SSL BlackList                 (sslipblacklist)
  threatfox — домены из ThreatFox                 (hostfile, формат hosts)
  urlhaus   — домены из URLhaus                   (hostfile, формат hosts)

Работает офлайн: если сеть недоступна — берётся кэш, фиды просто
помечаются неактуальными. Обновление раз в 12 часов в фоне + вручную
через меню Сеть -> Обновить IOC-фиды.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Dict, List, Optional, Set

import requests

FEEDS = [
    ("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "ip"),
    ("sslbl", "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "ip"),
    ("threatfox", "https://threatfox.abuse.ch/downloads/hostfile/", "host"),
    ("urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/", "host"),
]
REFRESH_SECONDS = 12 * 3600
UA = "netwatch/1.0 (security research; personal use)"


def _is_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def parse_ip_list(text: str) -> Set[str]:
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # бывает "1.2.3.4:443" и просто "1.2.3.4"
        tok = line.split()[0].split(":")[0].strip()
        if _is_ip(tok):
            out.add(tok)
    return out


def parse_hosts(text: str) -> Set[str]:
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and _is_ip(parts[0]):
            host = parts[1].strip().lower().rstrip(".")
        elif len(parts) == 1:
            # часть фидов отдаёт голый домен в строку
            host = parts[0].strip().lower().rstrip(".")
        else:
            continue
        if host and host not in ("localhost", "broadcasthost") and "." in host:
            out.add(host)
    return out


class IocDB:
    def __init__(self, cache_dir: Optional[str] = None, enabled: bool = True):
        base = os.path.dirname(os.path.abspath(__file__))
        self.cache_dir = cache_dir or os.path.join(base, "ioc_cache")
        self.enabled = enabled
        self.ips: Dict[str, Set[str]] = {}
        self.hosts: Dict[str, Set[str]] = {}
        self.status: Dict[str, str] = {}      # feed -> "кэш/живой/ошибка"
        self.last_update: Dict[str, float] = {}
        self.hits_total = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        os.makedirs(self.cache_dir, exist_ok=True)
        self._load_cache()
        if enabled:
            self._thread = threading.Thread(target=self._loop, daemon=True,
                                            name="ioc-refresh")
            self._thread.start()

    # ------------------------------------------------------------ загрузка

    def _cache_path(self, name: str) -> str:
        return os.path.join(self.cache_dir, f"{name}.txt")

    def _meta_path(self, name: str) -> str:
        return os.path.join(self.cache_dir, f"{name}.meta.json")

    def _load_cache(self) -> None:
        for name, _url, kind in FEEDS:
            path = self._cache_path(name)
            if not os.path.exists(path):
                self.status[name] = "нет кэша"
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
                self._ingest(name, kind, text)
                self.status[name] = "кэш"
                try:
                    with open(self._meta_path(name), "r", encoding="utf-8") as f:
                        self.last_update[name] = json.load(f).get("ts", 0)
                except Exception:
                    self.last_update[name] = 0
            except Exception:
                self.status[name] = "ошибка чтения"

    def _ingest(self, name: str, kind: str, text: str) -> int:
        items = parse_ip_list(text) if kind == "ip" else parse_hosts(text)
        with self._lock:
            target = self.ips if kind == "ip" else self.hosts
            for it in items:
                target.setdefault(it, set()).add(name)
        return len(items)

    # ------------------------------------------------------------ обновление

    def _loop(self) -> None:
        while not self._stop.is_set():
            need = False
            now = time.time()
            for name, _u, _k in FEEDS:
                if now - self.last_update.get(name, 0) > REFRESH_SECONDS:
                    need = True
                    break
            if need:
                self.refresh()
            self._stop.wait(600.0)

    def refresh(self, on_done=None) -> None:
        """Тянет все фиды. Можно звать из меню — в фоне сама."""
        def work():
            import requests as rq
            for name, url, kind in FEEDS:
                if self._stop.is_set():
                    break
                try:
                    r = rq.get(url, timeout=20,
                               headers={"User-Agent": UA})
                    r.raise_for_status()
                    text = r.text
                    n = self._ingest(name, kind, text)
                    with open(self._cache_path(name), "w",
                              encoding="utf-8") as f:
                        f.write(text)
                    with open(self._meta_path(name), "w",
                              encoding="utf-8") as f:
                        json.dump({"ts": time.time(), "count": n}, f)
                    self.last_update[name] = time.time()
                    self.status[name] = f"живой ({n})"
                except Exception as e:
                    if self.status.get(name, "").startswith("нет"):
                        self.status[name] = f"недоступен: {type(e).__name__}"
                    else:
                        self.status[name] = f"кэш (сеть: {type(e).__name__})"
            if on_done:
                try:
                    on_done()
                except Exception:
                    pass

        threading.Thread(target=work, daemon=True, name="ioc-fetch").start()

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------ поиск

    def lookup_ip(self, ip: str) -> List[str]:
        if not ip:
            return []
        with self._lock:
            hits = self.ips.get(ip)
            return sorted(hits) if hits else []

    def lookup_host(self, host: str) -> List[str]:
        """Ищет домен и все его родительские зоны (a.b.evil.com -> evil.com)."""
        if not host:
            return []
        host = host.strip().lower().rstrip(".")
        if not host:
            return []
        labels = host.split(".")
        with self._lock:
            found: Set[str] = set()
            for i in range(len(labels)):
                zone = ".".join(labels[i:])
                hits = self.hosts.get(zone)
                if hits:
                    found |= hits
            return sorted(found)

    def counts(self) -> Dict[str, int]:
        with self._lock:
            return {"ip": len(self.ips), "host": len(self.hosts)}

    def summary(self) -> str:
        c = self.counts()
        return (f"IOC: {c['ip']} IP, {c['host']} доменов | " +
                ", ".join(f"{k}={v}" for k, v in sorted(self.status.items())))
