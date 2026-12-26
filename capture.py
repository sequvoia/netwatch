r"""
netwatch.capture — движок захвата трафика.

Что умеет:
  * перечисление интерфейсов с понятными именами (scapy + psutil)
  * promiscuous mode (linux: ip link; windows: npcap сам режет)
  * живой сниффинг через AsyncSniffer с BPF-фильтром
  * отдельный захват loopback (\Device\NPF_Loopback)
  * ARP-sweep и ICMP-sweep по подсети
  * резолв MAC шлюза, сохранение pcap

Зависимости: scapy (+ Npcap на Windows, libpcap на Linux), psutil.
"""

from __future__ import annotations

import platform
import subprocess
from typing import Callable, Dict, List, Optional, Tuple

import psutil
from scapy.all import (
    ARP, AsyncSniffer, Ether, ICMP, IP, conf, get_if_addr, get_if_hwaddr,
    get_if_list, sr, srp, wrpcap,
)

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
CREATE_NO_WINDOW = 0x08000000


# ---------------------------------------------------------------- интерфейсы

def _strip_npf(name: str) -> str:
    for p in ("\\Device\\NPF_", "\\Device\\NPF"):
        if name.startswith(p):
            return name[len(p):]
    return name


def list_interfaces() -> List[dict]:
    """Список интерфейсов: {name(scapy), label, ip, mac, kind, up}."""
    ip_to_nic: Dict[str, str] = {}
    try:
        for nic, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                fam = getattr(a.family, "name", str(a.family))
                if fam == "AF_INET":
                    ip_to_nic.setdefault(a.address, nic)
    except Exception:
        pass

    up: Dict[str, bool] = {}
    try:
        for nic, st in psutil.net_if_stats().items():
            up[nic] = st.isup
    except Exception:
        pass

    out: List[dict] = []
    for name in get_if_list():
        try:
            ip = get_if_addr(name)
        except Exception:
            ip = "0.0.0.0"
        try:
            mac = get_if_hwaddr(name)
        except Exception:
            mac = "-"
        nic = ip_to_nic.get(ip)
        label = nic or _strip_npf(name)
        low = name.lower()
        if ip.startswith("127.") or "loopback" in low:
            kind = "loopback"
        elif any(x in low for x in ("vpn", "tun", "tap", "wintun", "wireguard")):
            kind = "vpn"
        else:
            kind = "net"
        out.append({
            "name": name,
            "label": label,
            "ip": ip,
            "mac": mac,
            "kind": kind,
            "up": up.get(nic, True) if nic else True,
        })
    return out


def default_iface() -> Optional[dict]:
    """Интерфейс, которым ходит трафик по умолчанию."""
    iff, src = "", ""
    try:
        i, s, g, d, m = conf.route.route("8.8.8.8")
        iff, src = str(i), str(s)
    except Exception:
        pass
    ifaces = list_interfaces()
    for it in ifaces:
        if it["name"] == iff or (src and it["ip"] == src):
            return it
    live = [i for i in ifaces if i["kind"] == "net" and i["up"] and i["ip"] not in ("0.0.0.0", "-")]
    return live[0] if live else (ifaces[0] if ifaces else None)


def find_gateway(iface_ip: str = "", iface_name: str = "") -> Tuple[str, str]:
    """
    Шлюз по умолчанию. -> (gateway_ip, iface_name)

    Кандидаты собираются из таблицы маршрутов scapy и route print / ip route,
    а выбирается тот, что лежит в той же подсети, что и интерфейс — иначе
    VPN-туннель (Radmin, WireGuard) подсовывает свой шлюз вместо домашнего.
    """
    candidates: List[Tuple[str, str]] = []

    def add(gw: str, iff: str = "") -> None:
        if gw and gw not in ("0.0.0.0", "None", "::", "127.0.0.1"):
            candidates.append((gw, iff))

    # 1) scapy route
    try:
        if iface_name:
            i, s, g, d, m = conf.route.route("8.8.8.8", dev=iface_name)
            add(str(g), str(i))
        i, s, g, d, m = conf.route.route("8.8.8.8")
        add(str(g), str(i))
    except Exception:
        pass

    # 2) Windows: route print (все маршруты по умолчанию)
    if IS_WINDOWS:
        try:
            out = subprocess.run(
                ["route", "print", "0.0.0.0"],
                capture_output=True, text=True, timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            for line in out.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    add(parts[2])
        except Exception:
            pass

    # 3) Linux: ip route show default
    if IS_LINUX:
        try:
            out = subprocess.run(
                ["ip", "route", "show", "default"],
                capture_output=True, text=True, timeout=5,
            )
            for line in out.stdout.splitlines():
                if " via " in line:
                    gw = line.split(" via ")[1].split()[0]
                    iff = ""
                    if " dev " in line:
                        iff = line.split(" dev ")[1].split()[0]
                    add(gw, iff)
        except Exception:
            pass

    if not candidates:
        return "", ""

    # выбираем шлюз в той же /24, что и интерфейс
    if iface_ip and iface_ip.count(".") == 3:
        prefix = ".".join(iface_ip.split(".")[:3])
        for gw, iff in candidates:
            if gw.startswith(prefix + "."):
                return gw, iff or iface_name
    gw, iff = candidates[0]
    return gw, (iff or iface_name)


def set_promisc(iface: str, enable: bool = True) -> bool:
    """Promiscuous mode. На Windows это делает Npcap внутри sniff()."""
    if IS_LINUX:
        try:
            subprocess.run(
                ["ip", "link", "set", "dev", iface, "promisc", "on" if enable else "off"],
                capture_output=True, timeout=5,
            )
            return True
        except Exception:
            return False
    return True


# ------------------------------------------------------------------ захват

def check_capture(iface: str, bpf: str = "") -> Optional[str]:
    """Пробное открытие сокета. Возвращает текст ошибки или None если всё ок."""
    opener = getattr(conf, "L2listen", None) or getattr(conf, "L2ListenSocket", None)
    if opener is None:
        return "scapy не отдал L2listen-сокет"
    try:
        s = opener(iface=iface)
        try:
            s.close()
        except Exception:
            pass
        return None
    except Exception as e:
        return str(e)


def start_sniffer(iface: str, prn: Callable, bpf: str = "", promisc: bool = True) -> AsyncSniffer:
    sn = AsyncSniffer(
        iface=iface,
        prn=prn,
        filter=(bpf or None),
        store=False,
        promisc=promisc,
    )
    sn.start()
    return sn


def stop_sniffer(sn: Optional[AsyncSniffer]) -> None:
    if sn is None:
        return
    try:
        sn.stop(join=False)
    except Exception:
        try:
            sn.stop()
        except Exception:
            pass


def sniffer_alive(sn: Optional[AsyncSniffer]) -> bool:
    if sn is None:
        return False
    th = getattr(sn, "thread", None)
    if th is None:
        return True
    return th.is_alive()


# --------------------------------------------------------------- разведка

def resolve_mac(iface: str, ip: str, timeout: float = 2.0) -> str:
    try:
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip),
            iface=iface, timeout=timeout, verbose=0, retry=1,
        )
        for _, r in ans:
            return r.hwsrc
    except Exception:
        pass
    return ""


def arp_scan(
    iface: str,
    targets: List[str],
    timeout: float = 3.0,
    progress: Optional[Callable[[int, int], None]] = None,
    stop=None,
    chunk: int = 64,
) -> Dict[str, str]:
    """ARP-sweep: кто жив в подсети. -> {ip: mac}"""
    results: Dict[str, str] = {}
    total = len(targets)
    for i in range(0, total, chunk):
        if stop is not None and stop.is_set():
            break
        part = targets[i:i + chunk]
        pkts = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in part]
        try:
            ans, _ = srp(pkts, iface=iface, timeout=timeout, verbose=0, retry=1)
        except Exception:
            continue
        for _, r in ans:
            try:
                results[r.psrc] = r.hwsrc
            except Exception:
                pass
        if progress:
            progress(len(results), min(i + chunk, total))
    return results


def ping_scan(
    iface: str,
    targets: List[str],
    timeout: float = 1.0,
    progress: Optional[Callable[[int, int], None]] = None,
    stop=None,
    chunk: int = 64,
) -> set:
    """ICMP sweep — добирает хосты, которые не ответили на ARP."""
    alive: set = set()
    total = len(targets)
    for i in range(0, total, chunk):
        if stop is not None and stop.is_set():
            break
        part = targets[i:i + chunk]
        pkts = [IP(dst=ip) / ICMP() for ip in part]
        try:
            ans, _ = sr(pkts, iface=iface, timeout=timeout, verbose=0)
        except Exception:
            continue
        for _, r in ans:
            try:
                alive.add(r[IP].src)
            except Exception:
                pass
        if progress:
            progress(len(alive), min(i + chunk, total))
    return alive


def save_pcap(path: str, packets: List) -> int:
    """Сохраняет пакеты в pcap. Возвращает сколько записано."""
    clean = [p for p in packets if p is not None]
    if not clean:
        return 0
    wrpcap(path, clean, verbose=False)
    return len(clean)
