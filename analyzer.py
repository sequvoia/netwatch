"""
netwatch.analyzer — разбор пакетов, резолв имён, геолокация,
детектор скрытого трафика.

Что умеет:
  * собирает любую рамку (Ethernet/ARP/IPv4/IPv6/TCP/UDP/ICMP) в одну запись
  * вытаскивает DNS-имя, TLS SNI, HTTP Host — даже когда порт закрытый
  * кэш DNS из прослушанных ответов + обратный резолв в фоне
  * геолокация через ip-api.com (батч, кэш на диске)
  * детектор: beaconing, DNS-туннели, null/xmas/fin-сканы, шифрованный UDP
    по энтропии, необычные IP-протоколы, подозрительные порты, маркеры команд
"""

from __future__ import annotations

import json
import math
import os
import queue
import socket
import statistics
import struct
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from scapy.all import (
    ARP, DNS, DNSQR, DNSRR, Ether, ICMP, IP, IPv6, Raw, TCP, UDP,
)
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest

# ------------------------------------------------------------------ константы

COMMON_LOW_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 111, 123, 135, 137,
    138, 139, 143, 161, 179, 389, 443, 445, 465, 514, 587, 636, 873,
    993, 995,
}
BACKDOOR_PORTS = {
    1337, 1234, 12345, 4444, 4445, 5555, 6666, 6667, 6668, 6669,
    31337, 65000, 65535, 9001, 12345,
}
PROXY_PORTS = {1080, 3128, 8118, 9050, 9051, 10808, 10809}
ICMP_OK = {"ICMP", "ICMPv6", "ARP", "TCP", "UDP"}
CMD_MARKERS = (
    b"powershell", b"cmd.exe", b"/bin/sh", b"/bin/bash", b"bash -i",
    b"base64 -d", b"certutil", b"Invoke-WebRequest", b"wget http",
    b"curl http", b"/dev/tcp/", b"whoami", b"net user", b"reg add",
)
QTYPE = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT",
         28: "AAAA", 33: "SRV", 65: "HTTPS"}


# ------------------------------------------------------------------ записи

@dataclass
class PacketRecord:
    ts: float
    no: int
    iface: str
    src: str
    dst: str
    proto: str
    sport: int = 0
    dport: int = 0
    length: int = 0
    ttl: int = 0
    direction: str = "out"          # in | out | loop
    remote: str = ""                # внешний конец соединения
    info: str = ""
    layers: str = ""
    flags: str = ""
    dns_query: str = ""
    dns_answers: list = field(default_factory=list)
    sni: str = ""
    http_host: str = ""
    http_line: str = ""
    is_broadcast: bool = False
    is_multicast: bool = False
    is_loopback: bool = False
    hidden: list = field(default_factory=list)
    flow: str = ""
    raw: object = None

    @property
    def time_str(self) -> str:
        return datetime.fromtimestamp(self.ts).strftime("%H:%M:%S.%f")[:-3]


def is_local_ip(ip: str, local_ips) -> bool:
    if not ip:
        return False
    if ip in local_ips:
        return True
    if ip.startswith("127."):
        return True
    if ip in ("0.0.0.0", "::", "::1"):
        return True
    return False


def is_private_ip(ip: str) -> bool:
    try:
        if ":" in ip:  # ipv6
            return ip.lower().startswith(("fc", "fd", "fe80", "::1", "fe"))
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4:
            return False
        a = parts[0]
        return (a == 10 or a == 127 or a == 0
                or (a == 172 and 16 <= parts[1] <= 31)
                or (a == 192 and parts[1] == 168)
                or (a == 169 and parts[1] == 254))
    except Exception:
        return False


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def hexdump(data: bytes, width: int = 16, limit: int = 1024) -> str:
    data = data[:limit]
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08X}  {hx:<{width * 3}}  {asc}")
    return "\n".join(lines)


# ------------------------------------------------------------ TLS / HTTP

def parse_sni(ch: bytes) -> Optional[str]:
    """Достаёт SNI из body ClientHello."""
    try:
        i = 2 + 32                      # client_version + random
        sid_len = ch[i]
        i += 1 + sid_len
        cs_len = int.from_bytes(ch[i:i + 2], "big")
        i += 2 + cs_len
        cm_len = ch[i]
        i += 1 + cm_len
        if i + 2 > len(ch):
            return None
        ext_total = int.from_bytes(ch[i:i + 2], "big")
        i += 2
        end = min(i + ext_total, len(ch))
        while i + 4 <= end:
            et = int.from_bytes(ch[i:i + 2], "big")
            el = int.from_bytes(ch[i + 2:i + 4], "big")
            i += 4
            if et == 0x0000:            # server_name
                j = i + 2               # пропускаем длину списка server_name
                if j + 3 <= i + el:
                    ntype = ch[j]       # 1 байт: тип имени
                    j += 1
                    nlen = int.from_bytes(ch[j:j + 2], "big")
                    j += 2
                    if ntype == 0:
                        return ch[j:j + nlen].decode("utf-8", "ignore")
                return None
            i += el
    except Exception:
        return None
    return None


def extract_tls(payload: bytes) -> Tuple[Optional[str], Optional[str]]:
    """-> (тип рукопожатия, sni)"""
    if len(payload) < 6:
        return None, None
    ct = payload[0]
    ver = int.from_bytes(payload[1:3], "big")
    if ver >> 8 != 3:
        return None, None
    if ct == 0x16:
        if len(payload) < 9:
            return "Handshake", None
        hs = payload[5]
        if hs == 0x01:
            return "ClientHello", parse_sni(payload[9:])
        names = {0x02: "ServerHello", 0x0B: "Certificate",
                 0x0C: "ServerKeyExchange", 0x0E: "ServerHelloDone",
                 0x10: "ClientKeyExchange", 0x14: "Finished"}
        return names.get(hs, f"Handshake/{hs}"), None
    if ct == 0x17:
        return "ApplicationData", None
    if ct == 0x15:
        return "Alert", None
    if ct == 0x14:
        return "ChangeCipherSpec", None
    return None, None


HTTP_METHODS = ("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ",
                "PATCH ", "TRACE ", "HTTP/")


def extract_http(payload: bytes) -> Tuple[Optional[str], str, str]:
    """-> (первая строка, host, method/path)"""
    try:
        text = payload[:2048].decode("ascii", "ignore")
    except Exception:
        return None, "", ""
    first = text.split("\r\n", 1)[0].strip()
    if not first or not first.startswith(HTTP_METHODS):
        return None, "", ""
    host = ""
    for line in text.split("\r\n")[1:30]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            break
    parts = first.split()
    short = f"{parts[0]} {parts[1]}" if len(parts) >= 2 else first
    return first, host, short


# ------------------------------------------------------------------- DNS

def _decode_name(n) -> str:
    if isinstance(n, bytes):
        n = n.decode("utf-8", "ignore")
    return str(n).rstrip(".")


def _rr_list(x) -> List:
    """scapy 2.7 отдаёт ответы списком, старые версии — цепочкой через payload."""
    if x is None:
        return []
    if isinstance(x, (list, tuple)):
        return [r for r in x if isinstance(r, DNSRR)]
    out = []
    rr = x
    for _ in range(64):
        if rr is None:
            break
        if isinstance(rr, DNSRR):
            out.append(rr)
            rr = rr.payload if isinstance(getattr(rr, "payload", None), DNSRR) else None
        elif isinstance(rr, (list, tuple)):
            out.extend(r for r in rr if isinstance(r, DNSRR))
            break
        else:
            break
    return out


def parse_dns(pkt, payload: bytes, proto: str, sport: int, dport: int
              ) -> Tuple[str, List[str], str]:
    """-> (query_name, answers, тип сообщения)"""
    dns_layer = None
    if pkt is not None and pkt.haslayer(DNS):
        dns_layer = pkt[DNS]
    elif 53 in (sport, dport) and payload:
        # DNS поверх TCP: первые 2 байта — длина
        raw = payload[2:] if proto == "TCP" and len(payload) > 2 else payload
        try:
            dns_layer = DNS(raw)
        except Exception:
            return "", [], ""
    if dns_layer is None:
        return "", [], ""

    qname = ""
    qtype = 0
    try:
        qd = dns_layer.qd
        q = None
        if isinstance(qd, (list, tuple)):
            q = qd[0] if qd else None
        elif qd is not None and hasattr(qd, "qname"):
            q = qd
        if q is not None:
            qname = _decode_name(q.qname)
            qtype = int(q.qtype)
    except Exception:
        pass

    if int(dns_layer.qr or 0) == 0:
        t = QTYPE.get(qtype, str(qtype))
        return f"{qname} [{t}]", [], "query"

    answers: List[str] = []
    for rr in _rr_list(dns_layer.an):
        try:
            t = int(rr.type)
            if t in (1, 28):
                answers.append(str(rr.rdata))
            elif t == 5:
                answers.append("CNAME " + _decode_name(rr.rdata))
            elif t == 16:
                answers.append("TXT " + str(rr.rdata)[:80])
            elif t == 15:
                answers.append("MX " + str(rr.rdata))
            elif t == 2:
                answers.append("NS " + _decode_name(rr.rdata))
            elif t == 12:
                answers.append("PTR " + _decode_name(rr.rdata))
        except Exception:
            pass
    return qname, answers, "response"


# -------------------------------------------------------- beacon-детектор

class BeaconDetector:
    """Ловит регулярную периодичность: один и тот же поток, одинаковый интервал."""

    def __init__(self, min_samples: int = 6, max_mean: float = 600.0,
                 max_cv: float = 0.25, max_window: int = 60):
        self.min_samples = min_samples
        self.max_mean = max_mean
        self.max_cv = max_cv
        self.max_window = max_window
        self.samples: Dict[str, List[float]] = defaultdict(list)
        self.confirmed: Dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, key: str, ts: float) -> Optional[float]:
        """Возвращает интервал, если поток — beacon (при первом подтверждении)."""
        with self._lock:
            arr = self.samples[key]
            arr.append(ts)
            if len(arr) > self.max_window:
                del arr[:len(arr) - self.max_window]
            if key in self.confirmed:
                return self.confirmed[key]
            if len(arr) < self.min_samples:
                return None
            iv = [arr[i + 1] - arr[i] for i in range(len(arr) - 1)]
            iv = [x for x in iv if x > 0.05]
            if len(iv) < self.min_samples - 1:
                return None
            mean = statistics.fmean(iv)
            if not (0.3 <= mean <= self.max_mean):
                return None
            cv = statistics.pstdev(iv) / mean if mean else 1.0
            if cv <= self.max_cv:
                self.confirmed[key] = mean
                return mean
            return None


# ----------------------------------------------------------- DNS-кэш

class DnsCache:
    """Имя хоста: из прослушанных DNS-ответов + обратный резолв в фоне."""

    def __init__(self, reverse: bool = True, workers: int = 2):
        self.ip2name: Dict[str, str] = {}
        self.name2ip: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._q: "queue.Queue[str]" = queue.Queue(maxsize=20000)
        self._stop = threading.Event()
        self._workers = []
        if reverse:
            for i in range(workers):
                t = threading.Thread(target=self._worker, daemon=True,
                                     name=f"dns-{i}")
                t.start()
                self._workers.append(t)
        try:
            socket.setdefaulttimeout(3.0)
        except Exception:
            pass

    def observe(self, qname: str, answers: List[str], ip_hint: str = "") -> None:
        if not qname:
            return
        base = qname.split(" ", 1)[0]
        for a in answers:
            if a and a[0].isdigit() and " " not in a:
                with self._lock:
                    self.ip2name[a] = base
                    self.name2ip[base] = a
        if ip_hint and ip_hint not in self.ip2name:
            with self._lock:
                self.name2ip.setdefault(base, ip_hint)

    def resolve(self, ip: str) -> str:
        """Синхронно из кэша; если пусто — ставит задачу на обратный резолв."""
        if not ip or is_private_ip(ip) and not ip.startswith("127."):
            # приватные адреса тоже резолвим (свои устройства), но не первые
            pass
        with self._lock:
            name = self.ip2name.get(ip, "")
        if name:
            return name
        if ip and not ip.startswith("127.") and ":" not in ip:
            try:
                self._q.put_nowait(ip)
            except queue.Full:
                pass
        return ""

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                ip = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            with self._lock:
                if ip in self.ip2name:
                    continue
            try:
                host = socket.gethostbyaddr(ip)[0]
            except Exception:
                host = ""
            if host:
                with self._lock:
                    self.ip2name[ip] = host

    def stop(self) -> None:
        self._stop.set()


# ------------------------------------------------------- геолокация IP

class GeoResolver:
    """ip -> {country, city, org, isp, as}. ip-api.com, батч, кэш на диске."""

    BATCH_URL = "http://ip-api.com/batch"
    FIELDS = "status,message,country,city,org,isp,as,query"

    def __init__(self, cache_path: Optional[str] = None, enable: bool = True):
        base = os.path.dirname(os.path.abspath(__file__))
        self.cache_path = cache_path or os.path.join(base, "geo_cache.json")
        self.enable = enable
        self.cache: Dict[str, dict] = {}
        self._pending: set = set()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._load()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="geo-worker")
        if enable:
            self._thread.start()

    def _load(self) -> None:
        try:
            if os.path.exists(self.cache_path):
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    self.cache = json.load(f)
        except Exception:
            self.cache = {}

    def save(self) -> None:
        try:
            with open(self.cache_path, "w", encoding="utf-8") as f:
                json.dump(self.cache, f, ensure_ascii=False)
        except Exception:
            pass

    def lookup(self, ip: str) -> dict:
        return self.cache.get(ip, {})

    def resolve(self, ip: str) -> Optional[dict]:
        if not self.enable or not ip:
            return None
        if is_private_ip(ip) or ip in ("0.0.0.0",):
            return None
        if ip in self.cache:
            return self.cache[ip]
        with self._lock:
            if ip in self._pending:
                return None
            self._pending.add(ip)
        return None

    def _loop(self) -> None:
        import requests
        batch: List[str] = []
        last_flush = time.time()
        while not self._stop.is_set():
            time.sleep(0.5)
            with self._lock:
                while self._pending and len(batch) < 100:
                    batch.append(self._pending.pop())
            now = time.time()
            if not batch or (len(batch) < 100 and now - last_flush < 2.0):
                if not batch:
                    continue
            last_flush = now
            try:
                r = requests.post(
                    self.BATCH_URL,
                    json=[{"query": ip, "fields": self.FIELDS} for ip in batch],
                    timeout=6,
                )
                data = r.json()
                for item in data:
                    if not isinstance(item, dict) or item.get("status") != "success":
                        continue
                    ip = item.get("query", "")
                    if not ip:
                        continue
                    self.cache[ip] = {
                        "country": item.get("country", ""),
                        "city": item.get("city", ""),
                        "org": item.get("org", ""),
                        "isp": item.get("isp", ""),
                        "as": item.get("as", ""),
                    }
                self.save()
            except Exception:
                # не резолвится — гасим на сессию, чтобы не долбить API
                with self._lock:
                    for ip in batch:
                        self.cache.setdefault(ip, {"country": "?", "city": "",
                                                   "org": "", "isp": "", "as": ""})
            batch = []

    def geo_str(self, ip: str) -> str:
        g = self.lookup(ip)
        if not g:
            return ""
        bits = [b for b in (g.get("city"), g.get("country")) if b]
        if bits:
            return ", ".join(bits)
        return g.get("isp") or g.get("org") or ""

    def org_str(self, ip: str) -> str:
        g = self.lookup(ip)
        if not g:
            return ""
        return g.get("org") or g.get("isp") or g.get("as") or ""

    def stop(self) -> None:
        self._stop.set()
        self.save()


# --------------------------------------------------- сборка записи

class PacketFactory:
    def __init__(self, local_ips, beacon: Optional[BeaconDetector] = None):
        self.local_ips = set(local_ips)
        self.beacon = beacon or BeaconDetector()
        self.no = 0
        self._lock = threading.Lock()

    def build(self, pkt, iface: str, loopback_iface: bool = False
              ) -> Optional[PacketRecord]:
        with self._lock:
            self.no += 1
            no = self.no
        ts = float(getattr(pkt, "time", None) or time.time())

        rec = PacketRecord(ts=ts, no=no, iface=iface, src="", dst="", proto="?")
        rec.raw = pkt
        rec.is_loopback = loopback_iface
        rec.length = len(pkt)

        # ---------- ARP
        if pkt.haslayer(ARP):
            a = pkt[ARP]
            rec.proto = "ARP"
            rec.src = a.psrc
            rec.dst = a.pdst
            rec.layers = " / ".join(l.__name__ for l in pkt.layers())
            if int(a.op) == 1:
                rec.info = f"who-has {a.pdst} tell {a.psrc}"
            elif int(a.op) == 2:
                rec.info = f"{a.psrc} is-at {a.hwsrc}"
            else:
                rec.info = f"op={a.op}"
            rec.direction = "loop" if loopback_iface else "out"
            rec.remote = a.pdst
            return self._finish(rec, pkt, b"")

        # ---------- IP / IPv6
        if pkt.haslayer(IP):
            ip = pkt[IP]
            rec.src = ip.src
            rec.dst = ip.dst
            rec.ttl = int(ip.ttl)
            p = int(ip.proto)
            if p == 6:
                rec.proto = "TCP"
            elif p == 17:
                rec.proto = "UDP"
            elif p == 1:
                rec.proto = "ICMP"
            elif p == 47:
                rec.proto = "GRE"
            elif p == 50:
                rec.proto = "ESP"
            elif p == 51:
                rec.proto = "AH"
            elif p == 89:
                rec.proto = "OSPF"
            elif p == 58:
                rec.proto = "ICMPv6"
            else:
                rec.proto = f"IP/{p}"
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            rec.src = ip6.src
            rec.dst = ip6.dst
            rec.ttl = int(ip6.hlim)
            nh = int(ip6.nh)
            if nh == 6:
                rec.proto = "TCP"
            elif nh == 17:
                rec.proto = "UDP"
            elif nh == 58:
                rec.proto = "ICMPv6"
            else:
                rec.proto = f"IPv6/{nh}"
        else:
            # что-то без IP: показываем ethertype
            try:
                et = int(pkt[Ether].type)
                rec.proto = f"Ether/0x{et:04X}"
                rec.src = pkt[Ether].src
                rec.dst = pkt[Ether].dst
            except Exception:
                return None
            rec.layers = " / ".join(l.__name__ for l in pkt.layers())
            rec.info = "не-IP кадр"
            rec.direction = "loop" if loopback_iface else "out"
            return self._finish(rec, pkt, b"")

        # ---------- транспорт
        payload = b""
        if pkt.haslayer(TCP):
            t = pkt[TCP]
            rec.sport = int(t.sport)
            rec.dport = int(t.dport)
            rec.flags = str(t.flags)
            payload = bytes(t.payload) if t.payload else b""
        elif pkt.haslayer(UDP):
            u = pkt[UDP]
            rec.sport = int(u.sport)
            rec.dport = int(u.dport)
            payload = bytes(u.payload) if u.payload else b""
        elif pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest) \
                or pkt.haslayer(ICMPv6EchoReply):
            try:
                ic = pkt[ICMP] if pkt.haslayer(ICMP) else pkt.getlayer(
                    ICMPv6EchoRequest if pkt.haslayer(ICMPv6EchoRequest)
                    else ICMPv6EchoReply)
                rec.info = f"type={int(ic.type)} code={int(ic.code)}"
            except Exception:
                rec.info = "icmp"
            payload = bytes(pkt[Raw]) if pkt.haslayer(Raw) else b""

        # ---------- адреса
        try:
            if pkt.haslayer(Ether):
                mac_dst = pkt[Ether].dst
                rec.is_broadcast = mac_dst == "ff:ff:ff:ff:ff:ff" \
                    or rec.dst == "255.255.255.255"
                rec.is_multicast = mac_dst[:2] in ("01",) or \
                    _is_mcast_ip(rec.dst)
        except Exception:
            pass

        local = self.local_ips
        src_local = is_local_ip(rec.src, local)
        dst_local = is_local_ip(rec.dst, local)
        if loopback_iface or (src_local and dst_local):
            rec.direction = "loop"
        elif dst_local:
            rec.direction = "in"
        else:
            rec.direction = "out"
        rec.remote = rec.src if dst_local else rec.dst

        # ---------- содержимое
        if rec.proto in ("TCP", "UDP") and (rec.sport == 53 or rec.dport == 53):
            qname, answers, kind = parse_dns(pkt, payload, rec.proto,
                                             rec.sport, rec.dport)
            rec.dns_query = qname
            rec.dns_answers = answers
            if kind == "response" and answers:
                rec.info = f"DNS {qname} -> {', '.join(answers[:3])}"
            elif qname:
                rec.info = f"DNS {qname}"
            elif kind == "response":
                rec.info = "DNS response (NXDOMAIN/пусто)"
        elif rec.proto == "TCP" and payload:
            hs, sni = extract_tls(payload)
            if hs:
                rec.sni = sni or ""
                rec.info = f"TLS {hs}" + (f" SNI={sni}" if sni else "")
            else:
                line, host, short = extract_http(payload)
                if line:
                    rec.http_line = short
                    rec.http_host = host
                    rec.info = f"HTTP {short}" + (f" Host={host}" if host else "")
        if not rec.info:
            if rec.proto == "TCP" and rec.flags:
                rec.info = f"flags={rec.flags}"
            elif rec.proto == "UDP" and payload:
                rec.info = f"udp {len(payload)}B: {_peek(payload)}"
            elif rec.proto in ("GRE", "ESP", "AH", "OSPF"):
                rec.info = f"{rec.proto} (скрытый транспорт)"
            elif rec.proto.startswith("IP/") or rec.proto.startswith("IPv6/"):
                rec.info = f"необычный IP-протокол {rec.proto}"

        rec.layers = " / ".join(l.__name__ for l in pkt.layers())
        rec.flow = f"{rec.src}:{rec.sport}>{rec.dst}:{rec.dport}/{rec.proto}"
        return self._finish(rec, pkt, payload)

    # ------------------------------------------------------------ финализация

    def _finish(self, rec: PacketRecord, pkt, payload: bytes) -> PacketRecord:
        if not rec.flow:
            rec.flow = f"{rec.src}>{rec.dst}/{rec.proto}"

        # DNS-ответ кэшуем сразу
        if rec.dns_query and rec.dns_answers:
            pass  # кэш обновляется снаружи (app), тут только флаг

        # beacon по потоку
        beacon_iv = self.beacon.check(rec.flow, rec.ts)
        if beacon_iv is not None:
            rec.hidden.append(f"beacon: повтор каждые {beacon_iv:.1f} c")

        detect_hidden(rec, payload)
        return rec


def _is_mcast_ip(ip: str) -> bool:
    try:
        if ":" in ip:
            return ip.lower().startswith("ff")
        a = ip.split(".")
        return a and a[0] == "224"
    except Exception:
        return False


def _peek(payload: bytes, n: int = 48) -> str:
    chunk = payload[:n]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)


# --------------------------------------------------- детектор скрытого

def detect_hidden(rec: PacketRecord, payload: bytes) -> None:
    """Дописывает в rec.hidden список причин, почему пакет выглядит скрытым."""
    h = rec.hidden

    # 1. необычный IP-протокол (GRE/ESP/AH/OSPF/прочее)
    if rec.proto not in ICMP_OK and not rec.proto.startswith("Ether/"):
        h.append(f"необычный протокол {rec.proto} (туннель/маршрутизация)")

    # 2. скрытые/нестандартные флаги TCP (null, xmas, fin, syn+fin)
    if rec.proto == "TCP":
        f = rec.flags or ""
        if f == "" or f == "0":
            h.append("TCP без флагов (null-scan)")
        elif set(f) == {"F", "P", "U"} or f == "FPU":
            h.append("TCP XMAS-флаги (xmas-scan)")
        elif f == "F":
            h.append("TCP только FIN (fin-scan)")
        elif "F" in f and "S" in f:
            h.append("TCP SYN+FIN одновременно")
        elif "S" in f and "R" in f:
            h.append("TCP SYN+RST одновременно")

    # 3. порты — смотрим на сторону удалённого сервиса:
    #    исходящий/локальный -> dport, входящий -> sport.
    #    broadcast/multicast пропускаем — это discovery, а не сервисный трафик
    if rec.proto in ("TCP", "UDP"):
        rport = rec.sport if rec.direction == "in" else rec.dport
    else:
        rport = rec.dport
    local_disc = rec.is_broadcast or rec.is_multicast
    if not local_disc:
        if rport in BACKDOOR_PORTS:
            h.append(f"подозрительный порт {rport} (часто используется C2/бэкдорами)")
        if rport and rport < 1024 and rport not in COMMON_LOW_PORTS \
                and rec.proto in ("TCP", "UDP"):
            h.append(f"необычный низкий порт {rport}")
        if rport in PROXY_PORTS:
            h.append("порты прокси/тор (socks)")

    # 4. нулевой порт
    if rec.proto in ("TCP", "UDP") and (rec.dport == 0 or rec.sport == 0):
        h.append("нулевой порт")

    # 5. DNS-туннель (обратные зоны in-addr.arpa / ip6.arpa по устройству
    #    всегда длинные — их не считаем, это штатный PTR)
    if rec.dns_query:
        name = rec.dns_query.split(" ", 1)[0]
        labels = [x for x in name.split(".") if x]
        is_reverse = name.endswith(".in-addr.arpa") or name.endswith(".ip6.arpa")
        if not is_reverse:
            if len(name) > 60 or len(labels) > 6:
                h.append(f"подозрительно длинное DNS-имя ({len(name)} симв.) — "
                         "возможен DNS-туннель")
            if labels and len(labels[0]) >= 32:
                h.append(f"длинная первая метка DNS ({len(labels[0])} симв.) — "
                         "похоже на закодированные данные")

    # 6. DNS на нестандартном порту
    if rec.dns_query and rec.proto in ("TCP", "UDP") \
            and 53 not in (rec.sport, rec.dport):
        h.append("DNS на нестандартном порту")

    # 7. TLS не на 443
    if rec.sni and rec.dport not in (443, 8443) and rec.sport not in (443, 8443):
        h.append(f"TLS-трафик на нестандартном порту {rec.dport}")

    # 8. шифрованный/случайный поток UDP (на заведомо шифрованных портах
    #    высокая энтропия ожидаема — там не сигнализируем)
    if rec.proto == "UDP" and len(payload) > 200 \
            and rport not in (443, 8443, 53, 5353, 5355, 1900):
        e = shannon_entropy(payload[:1500])
        if e >= 7.4:
            h.append(f"энтропия UDP {e:.2f} бит/байт — похоже на шифрование")

    # 9. маркеры исполнения команд в payload
    if payload:
        low = payload[:1500].lower()
        for m in CMD_MARKERS:
            if m in low:
                h.append(f"маркеры исполнения команд в payload ({m.decode()})")
                break

    # 10. аномальный TTL (на multicast-discovery TTL 1/255 штатный)
    if rec.ttl and rec.ttl <= 5 and rec.proto != "ARP" and not local_disc:
        h.append(f"аномально низкий TTL {rec.ttl}")

    # 11. широковещательный нестандартный UDP
    if rec.is_broadcast and rec.proto == "UDP" and rec.dport not in (
            67, 68, 137, 138, 1900, 5353, 5355, 123):
        h.append(f"широковещательный UDP на порту {rec.dport}")

    # дедупликация, сохраняя порядок
    seen = set()
    uniq = []
    for x in h:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    rec.hidden = uniq
