"""
netwatch.services — карта имён в сети: mDNS/Bonjour, SSDP/UPnP, NetBIOS.

Отдельный лёгкий сниффер (udp 5353/1900/137) + питание из основного
потока — кто первый увидел, тот и записал, дедуп по IP.

mDNS  — принтеры, ТВ, колонки, Apple-устройства: PTR/SRV/TXT/A ответы
SSDP — UPnP-девайсы: NOTIFY/200 OK с ST, LOCATION, SERVER, USN
NBNS — старые винды/принтеры: NetBIOS-имя из 32-символьного кодирования

LOCATION от SSDP дёргается в фоне (только приватные адреса, таймаут 2с,
кэш) — оттуда вытаскивается friendlyName.
"""

from __future__ import annotations

import ipaddress
import re
import struct
import threading
import time
from typing import Dict, List, Optional, Set

from scapy.all import DNS, IP, UDP, Ether, Raw  # noqa: E402

# ---------------------------------------------------------------- сервисы

SERVICE_LABELS = {
    "_http": "HTTP", "_https": "HTTPS", "_ipp": "IPP-принтер",
    "_ipps": "IPPS-принтер", "_printer": "Принтер", "_pdl-datastream": "Принтер",
    "_scanner": "Сканер", "_smb": "SMB-файлы", "_afpovertcp": "AFP-файлы",
    "_ssh": "SSH", "_workstation": "Workstation", "_rdp": "RDP",
    "_vnc": "VNC", "_raop": "AirPlay", "_airplay": "AirPlay",
    "_googlecast": "Chromecast", "_companion-link": "Apple-пара",
    "_homekit": "HomeKit", "_matter": "Matter", "_ntp": "NTP",
    "_dns-sd": "DNS-SD", "_spotify-connect": "Spotify", "_amzn-wplay": "Echo",
    "_melco": "Pечать", "_uscan": "Сканер", "_uscan-secure": "Сканер",
    "_suburi": "Принтер", "_lap": "L2TP", "_openvpn": "OpenVPN",
    "_wireguard": "WireGuard", "_mqtt": "MQTT", "_coap": "CoAP",
    "_node-red": "Node-RED", "_hap": "HomeKit", "_sleep-proxy": "SleepProxy",
}


def _label_for(service: str) -> str:
    """_ipp._tcp.local. -> IPP-принтер (неизвестные — как есть, с регистром)."""
    key = service.split(".", 1)[0]
    return SERVICE_LABELS.get(key.lower(), key)


def _s(v) -> str:
    """rdata из scapy -> str без точки на конце."""
    if v is None:
        return ""
    if isinstance(v, (bytes, bytearray)):
        return v.decode("utf-8", "ignore").rstrip(".")
    return str(v).rstrip(".")


def _decode_dns_name(b: bytes) -> str:
    """Простое декодирование DNS-имени из байт (без указателей сжатия)."""
    out = []
    i = 0
    while i < len(b):
        ln = b[i]
        if ln == 0:
            break
        if ln & 0xC0:
            break           # указатель сжатия — дальше не читаем
        i += 1
        if i + ln > len(b):
            break
        out.append(b[i:i + ln].decode("utf-8", "ignore"))
        i += ln
    return ".".join(out)


def _decode_nb_name(b32: bytes) -> str:
    """NetBIOS first-level encoding: пары A-P -> байты, байт0 = длина."""
    if len(b32) != 32:
        return ""
    raw = bytearray()
    for i in range(0, 32, 2):
        hi, lo = b32[i] - 0x41, b32[i + 1] - 0x41
        if not (0 <= hi <= 15 and 0 <= lo <= 15):
            return ""
        raw.append((hi << 4) | lo)
    n = raw[0] if 0 < raw[0] <= 16 else 16
    if 0 < raw[0] <= 16:
        name = bytes(raw[1:1 + n])
    else:
        # нет префикса длины — трактуем все 16 байт как имя
        name = bytes(raw[:16])
    name = name.decode("utf-8", "ignore").rstrip(" \x00")
    return name


def _rrs(section) -> list:
    """scapy DNS-секция -> список DNSRR (приём и цепочка, и список)."""
    out = []
    if section is None:
        return out
    if isinstance(section, (list, tuple)):
        for x in section:
            out.extend(_rrs(x))
        return out
    rr = section
    guard = 0
    while rr is not None and guard < 64:
        guard += 1
        cls = rr.__class__.__name__
        if cls.startswith("DNSRR"):
            out.append(rr)
            rr = rr.payload
        else:
            break
    return out


def _upnp_kind(st: str) -> str:
    """urn:schemas-upnp-org:device:MediaRenderer:1 -> MediaRenderer."""
    if not st:
        return ""
    if st.startswith("uuid:"):
        return "UPnP-uuid"
    if st in ("ssdp:rootdevice", "upnp:rootdevice"):
        return "UPnP-root"
    parts = st.split(":")
    if "device" in parts:
        i = parts.index("device")
        return parts[i + 1] if i + 1 < len(parts) else "UPnP"
    if "service" in parts:
        i = parts.index("service")
        return parts[i + 1] if i + 1 < len(parts) else "UPnP"
    return st[:40]


def _is_private_url(url: str) -> bool:
    m = re.match(r"https?://([^:/]+)", url or "")
    if not m:
        return False
    host = m.group(1).strip("[]")
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        # hostname — SSDP-девайсы в локалке, разрешаем только .local/.lan
        return host.lower().endswith((".local", ".lan", ".internal"))


# ---------------------------------------------------------------- запись

class ServiceRecord:
    __slots__ = ("ip", "mac", "hostname", "friendly", "services", "sources",
                 "location", "server", "ports", "last_seen", "fetched")

    def __init__(self, ip: str, ts: float):
        self.ip = ip
        self.mac = ""
        self.hostname = ""
        self.friendly = ""
        self.services: Set[str] = set()
        self.sources: Set[str] = set()
        self.location = ""
        self.server = ""
        self.ports: Set[int] = set()
        self.last_seen = ts
        self.fetched = False

    def display(self) -> str:
        return self.friendly or self.hostname or self.ip


class ServiceDirectory:
    def __init__(self, fetch: bool = True):
        self._d: Dict[str, ServiceRecord] = {}
        self._pending: Dict[str, dict] = {}     # instance -> {"service","target","port"}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._fetch_q: "list" = []
        self._fetch_lock = threading.Lock()
        self._do_fetch = fetch
        self._fetcher: Optional[threading.Thread] = None
        self.iface = ""
        self._sniffer = None
        self.mdns_seen = 0
        self.ssdp_seen = 0
        self.nbns_seen = 0

    # ------------------------------------------------------------ пуск

    def start(self, iface: str) -> None:
        """Свой сниффер на интерфейсе (bpf: 5353/1900/137)."""
        if self._thread and self._thread.is_alive() and self.iface == iface:
            return
        self.stop()
        self.iface = iface or ""
        self._stop.clear()
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True,
                                        name="svc-mdns")
        self._thread.start()
        if self._do_fetch and not (self._fetcher and self._fetcher.is_alive()):
            self._fetcher = threading.Thread(target=self._fetch_loop,
                                             daemon=True, name="svc-fetch")
            self._fetcher.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            if self._sniffer is not None:
                from capture import stop_sniffer
                stop_sniffer(self._sniffer)
                self._sniffer = None
        except Exception:
            pass

    def _sniff_loop(self) -> None:
        while not self._stop.is_set():
            try:
                from capture import start_sniffer, sniffer_alive
                self._sniffer = start_sniffer(
                    self.iface, self.feed,
                    bpf="udp and (port 5353 or port 1900 or port 137)",
                    promisc=True)
                while not self._stop.is_set() and sniffer_alive(self._sniffer):
                    time.sleep(0.5)
            except Exception:
                pass
            if not self._stop.is_set():
                time.sleep(2.0)     # интерфейс пропал — пробуем снова

    # ------------------------------------------------------------ разбор

    def feed(self, pkt, ts: Optional[float] = None) -> None:
        try:
            ts = ts if ts is not None else float(
                getattr(pkt, "time", time.time()))
            if not pkt.haslayer(UDP):
                return
            udp = pkt[UDP]
            port = int(udp.dport)
            payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            ip = ""
            if pkt.haslayer(IP):
                ip = pkt[IP].src
            mac = ""
            if pkt.haslayer(Ether):
                mac = pkt[Ether].src

            if port == 5353 or int(udp.sport) == 5353:
                if pkt.haslayer(DNS):
                    self._feed_mdns(pkt, ip, mac, ts)
            elif port == 1900 or int(udp.sport) == 1900:
                if payload:
                    self._feed_ssdp(payload, ip, mac, ts)
            elif port == 137 or int(udp.sport) == 137:
                if payload:
                    self._feed_nbns(payload, ip, mac, ts)
        except Exception:
            pass

    # -------- mDNS

    def _feed_mdns(self, pkt, ip: str, mac: str, ts: float) -> None:
        d = pkt[DNS]
        ancs = _rrs(getattr(d, "an", None))
        arrs = _rrs(getattr(d, "ar", None))
        if not ancs and not arrs:
            return
        self.mdns_seen += 1

        a_map: Dict[str, str] = {}       # имя -> ip
        ptr_map: Dict[str, str] = {}     # instance -> service type
        srv_map: Dict[str, tuple] = {}   # instance -> (target, port)
        txt_map: Dict[str, str] = {}     # instance -> "name=.." friendly hint

        for rr in ancs + arrs:
            typ = int(getattr(rr, "type", 0) or 0)
            name = _s(getattr(rr, "rrname", ""))
            rdata = getattr(rr, "rdata", None)
            if typ == 1:                 # A
                val = rdata
                if isinstance(val, (bytes, bytearray)) and len(val) == 4:
                    val = ".".join(str(b) for b in val)
                val = _s(val)
                if name and val.count(".") == 3:
                    a_map[name] = val
            elif typ == 12:              # PTR
                inst = _s(rdata)
                if inst and name:
                    ptr_map[inst] = name
            elif typ == 33:              # SRV
                if isinstance(rdata, (bytes, bytearray)) and len(rdata) >= 7:
                    port = struct.unpack_from(">H", rdata, 4)[0]
                    target = _decode_dns_name(bytes(rdata[6:]))
                    if not target:
                        # часть устрой отдаёт цель голым ASCII
                        tail = bytes(rdata[6:]).split(b"\x00")[0]
                        if all(32 <= c < 127 for c in tail) and b"." in tail:
                            target = tail.decode("utf-8", "ignore").rstrip(".")
                    srv_map[name] = (target, port)
                else:
                    srv_map[name] = (_s(rdata), 0)
            elif typ == 16:              # TXT
                if isinstance(rdata, (bytes, bytearray)):
                    txt_map[name] = _parse_txt(bytes(rdata))

        # все instance, о которых что-то известно
        instances = set(ptr_map) | set(srv_map) | set(txt_map)
        for inst in instances:
            service = ptr_map.get(inst, "")
            target, port = srv_map.get(inst, ("", 0))
            host_ip = a_map.get(inst) or a_map.get(target) or \
                (ip if ip and not ip.startswith("224.") else "")
            if not host_ip:
                # ip придёт в следующем пакете — запоминаем
                self._pending[inst] = {"service": service, "target": target,
                                       "port": port,
                                       "txt": txt_map.get(inst, "")}
                continue
            self._apply(host_ip, mac, ts, service=service, instance=inst,
                        target=target, port=port,
                        txt=txt_map.get(inst, ""), source="mdns")

        # добрать ожидающих с тем же target/instance
        if self._pending and (a_map or ip):
            for inst in list(self._pending):
                p = self._pending[inst]
                host_ip = a_map.get(inst) or a_map.get(p["target"]) or ""
                if host_ip:
                    self._apply(host_ip, mac, ts, service=p["service"],
                                instance=inst, target=p["target"],
                                port=p["port"], txt=p["txt"], source="mdns")
                    del self._pending[inst]

    # -------- SSDP

    def _feed_ssdp(self, payload: bytes, ip: str, mac: str, ts: float) -> None:
        head = payload[:900]
        if not (head.startswith(b"NOTIFY") or head.startswith(b"HTTP/1.1")
                or head.startswith(b"M-SEARCH")):
            return
        text = head.decode("utf-8", "ignore")
        if "HTTP/1.1" not in text and "NOTIFY" not in text:
            return
        headers: Dict[str, str] = {}
        for line in text.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        st = headers.get("st") or headers.get("nt") or ""
        if not st:
            return
        self.ssdp_seen += 1
        kind = _upnp_kind(st)
        loc = headers.get("location", "")
        if loc and not _is_private_url(loc):
            loc = ""
        rec = self._apply(ip, mac, ts, service=kind, instance="",
                          target="", port=0, txt="", source="ssdp")
        if rec is None:
            return
        if loc and not rec.location:
            rec.location = loc
        srv = headers.get("server", "")
        if srv and not rec.server:
            rec.server = srv[:70]
        usn = headers.get("usn", "")
        if "uuid:" in usn and not rec.friendly:
            rec.friendly = usn.split("::")[0][:44]

    # -------- NetBIOS

    def _feed_nbns(self, payload: bytes, ip: str, mac: str, ts: float) -> None:
        if len(payload) < 47 or payload[11] != 0x20:
            return
        name = _decode_nb_name(payload[12:44])
        if not name or len(name) < 2:
            return
        if name.startswith(("\x01", "__MSBROWSE__")):
            return
        self.nbns_seen += 1
        self._apply(ip, mac, ts, service="", instance="", target=name,
                    port=0, txt="", source="nbns")

    # ------------------------------------------------------------ запись

    def _apply(self, ip: str, mac: str, ts: float, service: str,
               instance: str, target: str, port: int, txt: str,
               source: str) -> Optional[ServiceRecord]:
        if not ip or ip.startswith(("224.", "239.")):
            return None
        with self._lock:
            rec = self._d.get(ip)
            if rec is None:
                rec = ServiceRecord(ip, ts)
                self._d[ip] = rec
            rec.last_seen = max(rec.last_seen, ts)
            rec.sources.add(source)
            if mac and not rec.mac:
                rec.mac = mac
            if target and not rec.hostname:
                rec.hostname = target.split(".", 1)[0]
            if service:
                label = _label_for(service)
                rec.services.add(label)
            if instance:
                friendly = instance.split("._", 1)[0]
                if friendly and not rec.friendly:
                    rec.friendly = friendly[:60]
            if port:
                rec.ports.add(port)
            if txt and not rec.friendly:
                hint = _txt_name(txt)
                if hint:
                    rec.friendly = hint[:60]
            if len(self._d) > 512:
                # вытесняем самых старых
                for k in sorted(self._d, key=lambda k: self._d[k].last_seen)[:32]:
                    if k != ip:
                        self._d.pop(k, None)
            return rec

    # ------------------------------------------------------------ SSDP-вытяжка

    def _fetch_loop(self) -> None:
        import requests
        while not self._stop.is_set():
            item = None
            with self._fetch_lock:
                if self._fetch_q:
                    item = self._fetch_q.pop(0)
            if item is None:
                time.sleep(0.5)
                continue
            ip, url = item
            try:
                r = requests.get(url, timeout=2, headers={
                    "User-Agent": "netwatch/1.0"}, verify=False)
                m = re.search(r"<friendlyName>\s*([^<]{1,60})",
                              r.text[:8000], re.I)
                with self._lock:
                    rec = self._d.get(ip)
                    if rec and m and not rec.friendly:
                        rec.friendly = m.group(1).strip()
            except Exception:
                pass

    def _queue_fetch(self, rec: ServiceRecord) -> None:
        if not rec.location or rec.fetched:
            return
        rec.fetched = True
        with self._fetch_lock:
            if len(self._fetch_q) < 40:
                self._fetch_q.append((rec.ip, rec.location))

    # ------------------------------------------------------------ выдача

    def rows(self) -> List[ServiceRecord]:
        with self._lock:
            out = list(self._d.values())
            for rec in out:
                if rec.location and not rec.fetched:
                    self._queue_fetch(rec)
        out.sort(key=lambda r: r.ip)
        return out

    def resolve(self, ip: str) -> str:
        """Человекочитаемое имя для IP: friendly > hostname > ''."""
        with self._lock:
            rec = self._d.get(ip)
            if not rec:
                return ""
            return rec.friendly or rec.hostname or ""

    def count(self) -> int:
        with self._lock:
            return len(self._d)

    def stats(self) -> str:
        with self._lock:
            return (f"служб: {len(self._d)} (mDNS {self.mdns_seen}, "
                    f"SSDP {self.ssdp_seen}, NBNS {self.nbns_seen})")


def _parse_txt(b: bytes) -> str:
    out = []
    i = 0
    while i < len(b):
        ln = b[i]
        i += 1
        if ln == 0 or i + ln > len(b):
            break
        out.append(b[i:i + ln].decode("utf-8", "ignore"))
        i += ln
    return ";".join(out)


def _txt_name(txt: str) -> str:
    for part in txt.split(";"):
        k, _, v = part.partition("=")
        if k.lower() in ("name", "fn", "model", "device_name") and v:
            return v
    return ""
