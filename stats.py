"""
netwatch.stats — агрегатор: байты/пакеты в секунду, топ-говоруны,
разбивка по протоколам, окно для графиков.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Dict, List, Tuple


class StatsAggregator:
    def __init__(self, window: int = 90):
        self.window = window
        # (ts, rx_bytes, tx_bytes, pkts) — бакеты по секундам
        self.series: deque = deque(maxlen=window)
        self._rx = 0
        self._tx = 0
        self._pk = 0
        self.proto_bytes: Dict[str, int] = defaultdict(int)
        self.proto_pkts: Dict[str, int] = defaultdict(int)
        self.ip_bytes: Dict[str, List[int]] = defaultdict(lambda: [0, 0])  # [in, out]
        self.ip_pkts: Dict[str, List[int]] = defaultdict(lambda: [0, 0])
        self.total_bytes = 0
        self.total_pkts = 0
        self.hidden_pkts = 0
        self.start_ts = time.time()

    def add(self, rec) -> None:
        n = rec.length
        self.total_pkts += 1
        self.total_bytes += n
        self.proto_bytes[rec.proto] += n
        self.proto_pkts[rec.proto] += 1
        if rec.hidden:
            self.hidden_pkts += 1

        remote = rec.remote
        if remote and not remote.startswith("127."):
            if rec.direction == "in":
                self.ip_bytes[remote][0] += n
                self.ip_pkts[remote][0] += 1
                self._rx += n
            elif rec.direction == "out":
                self.ip_bytes[remote][1] += n
                self.ip_pkts[remote][1] += 1
                self._tx += n
            else:
                self.ip_bytes[remote][0] += n // 2
                self.ip_bytes[remote][1] += n - n // 2
                self._rx += n // 2
                self._tx += n - n // 2
        else:
            self._rx += n // 2
            self._tx += n - n // 2
        self._pk += 1

    def tick(self) -> None:
        """Вызывается UI раз в секунду — закрывает бакет."""
        self.series.append((time.time(), self._rx, self._tx, self._pk))
        self._rx = self._tx = self._pk = 0

    def current(self) -> Tuple[int, int, int]:
        """Последний закрытый бакет: (rx, tx, pps)."""
        if not self.series:
            return 0, 0, 0
        _, rx, tx, pk = self.series[-1]
        return rx, tx, pk

    def top_talkers(self, n: int = 12) -> List[Tuple[str, int]]:
        rows = [(ip, v[0] + v[1]) for ip, v in self.ip_bytes.items() if v[0] + v[1] > 0]
        rows.sort(key=lambda x: -x[1])
        return rows[:n]

    def proto_split(self) -> List[Tuple[str, int]]:
        rows = [(k, v) for k, v in self.proto_bytes.items() if v > 0]
        rows.sort(key=lambda x: -x[1])
        return rows[:9]

    def uptime(self) -> float:
        return time.time() - self.start_ts

    def reset(self) -> None:
        self.series.clear()
        self.proto_bytes.clear()
        self.proto_pkts.clear()
        self.ip_bytes.clear()
        self.ip_pkts.clear()
        self.total_bytes = 0
        self.total_pkts = 0
        self.hidden_pkts = 0
        self._rx = self._tx = self._pk = 0
        self.start_ts = time.time()
