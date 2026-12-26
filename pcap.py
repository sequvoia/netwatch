"""
netwatch.pcap — чтение pcap-файлов и ротация записи.

Чтение: PcapReader из scapy, итерируется по пакетам, отдаёт те же
dict'ы, что и live-захват (через analyzer), так что вся остальная
логика (анализ, статистика, графики) работает и на файлах.

Запись: PcapWriter с ротацией по размеру — файл растёт до лимита,
закрывается, открывается новый с суффиксом _001, _002...
Старые файлы подчищаются по количеству (чтобы диск не съели).
"""

from __future__ import annotations

import glob
import os
import re
import threading
import time
from typing import Callable, Iterator, List, Optional

from scapy.all import PcapReader, PcapWriter  # noqa: E402

from analyzer import PacketFactory, PacketRecord  # noqa: E402


def _local_ips() -> set:
    """Локальные IP машины — чтобы direction в офлайн-чтении был верным."""
    out = set()
    try:
        import psutil
        for _a, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family.name in ("AF_INET", "AF_INET6"):
                    out.add(a.address.split("%")[0])
    except Exception:
        pass
    out.update({"127.0.0.1", "::1"})
    return out


def read_pcap(path: str, limit: int = 0, iface: str = "pcap",
              on_packet: Optional[Callable[[PacketRecord], None]] = None
              ) -> List[PacketRecord]:
    """
    Читает pcap/pcapng, возвращает список PacketRecord — те же записи,
    что и live-захват, значит вся аналитика работает и на файлах.
    limit — максимум пакетов (0 = все).
    on_packet — колбэк по мере чтения (для прогресса в GUI).
    """
    out: List[PacketRecord] = []
    factory = PacketFactory(_local_ips())
    try:
        reader = PcapReader(path)
    except Exception as e:
        raise RuntimeError(f"не открылся {os.path.basename(path)}: {e}")
    try:
        for pkt in reader:
            try:
                rec = factory.build(pkt, iface=iface)
            except Exception:
                rec = None
            if rec is None:
                continue
            out.append(rec)
            if on_packet:
                try:
                    on_packet(rec)
                except Exception:
                    pass
            if limit and len(out) >= limit:
                break
    finally:
        try:
            reader.close()
        except Exception:
            pass
    return out


class PcapRecorder:
    """Запись в pcap с ротацией по размеру и лимитом на количество."""

    def __init__(self, out_dir: str, prefix: str = "netwatch",
                 max_mb: int = 100, max_files: int = 10):
        self.out_dir = out_dir
        self.prefix = prefix
        self.max_bytes = max(1, max_mb) * 1024 * 1024
        self.max_files = max(1, max_files)
        self._writer: Optional[PcapWriter] = None
        self._path = ""
        self._size = 0
        self._seq = 0
        self._lock = threading.Lock()
        self._running = False
        self.packets_written = 0
        self.bytes_written = 0
        os.makedirs(out_dir, exist_ok=True)

    @property
    def active(self) -> bool:
        return self._running

    @property
    def path(self) -> str:
        return self._path

    def start(self) -> str:
        with self._lock:
            self._running = True
            self._open_next()
            return self._path

    def _open_next(self) -> None:
        self._close_locked()
        # ищем свободный номер
        seq = 0
        while True:
            path = os.path.join(self.out_dir,
                                f"{self.prefix}_{seq:03d}.pcap")
            if not os.path.exists(path):
                break
            seq += 1
        self._seq = seq
        self._path = path
        self._writer = PcapWriter(path, append=False, sync=False)
        self._size = 0
        self._cleanup_locked()

    def write(self, pkt) -> None:
        if not self._running:
            return
        with self._lock:
            if not self._writer:
                return
            try:
                raw_len = len(pkt)
                self._writer.write(pkt)
                self._size += raw_len
                self.packets_written += 1
                self.bytes_written += raw_len
                if self._size >= self.max_bytes:
                    self._open_next()   # ротация
            except Exception:
                pass

    def stop(self) -> None:
        with self._lock:
            self._running = False
            self._close_locked()

    def _close_locked(self) -> None:
        if self._writer:
            try:
                self._writer.close()
            except Exception:
                pass
            self._writer = None

    def _cleanup_locked(self) -> None:
        """Оставляет не больше max_files файлов нашего префикса."""
        pattern = os.path.join(self.out_dir, f"{self.prefix}_*.pcap")
        files = sorted(glob.glob(pattern))
        while len(files) >= self.max_files:
            victim = files.pop(0)
            try:
                os.remove(victim)
            except OSError:
                break

    def list_files(self) -> List[tuple]:
        """[(путь, размер, мtime)] для вкладки чтения pcap."""
        pattern = os.path.join(self.out_dir, f"{self.prefix}_*.pcap")
        out = []
        for p in sorted(glob.glob(pattern)):
            try:
                st = os.stat(p)
                out.append((p, st.st_size, st.st_mtime))
            except OSError:
                continue
        return out


def format_ts(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))


def guess_kind(path: str) -> str:
    name = os.path.basename(path).lower()
    if re.search(r"_\d{3}\.pcap$", name):
        return "наши записи"
    if name.endswith(".pcapng"):
        return "pcapng"
    return "pcap"
