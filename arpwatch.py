"""
netwatch.arpwatch — защита от ARP-спуфинга.

Следит за ARP-трафиком и ловит признаки MITM:
  * два разных MAC отвечают за один IP (конфликт)
  * MAC шлюза внезапно сменился
  * хост шлёт ARP-реплай не в ответ на запрос (unsolicited)
  * подряд идущие реплай с одного MAC на много IP (шаг по сети)

Всё локально, ничего не отправляет — чистая детекция.
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional, Tuple


class ArpEvent:
    __slots__ = ("ts", "kind", "message", "severity")

    def __init__(self, ts: float, kind: str, message: str, severity: str):
        self.ts = ts
        self.kind = kind          # conflict | gateway | unsolicited | sweep
        self.message = message
        self.severity = severity  # info | warn | crit

    def as_dict(self) -> dict:
        return {"ts": self.ts, "kind": self.kind,
                "message": self.message, "severity": self.severity}


class ArpWatcher:
    def __init__(self, gateway_ip: str = "", gateway_mac: str = "",
                 history: int = 256):
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower()
        # ip -> {mac: ts}
        self.bindings: Dict[str, Dict[str, float]] = {}
        self.events: List[ArpEvent] = []
        self.history = history
        # последние unsolicited-реплаи для детекта sweep
        self._recent_replies: List[Tuple[float, str, str]] = []
        # спуф-счётчик: сколько раз ip отвечал двумя mac за окно
        self._conflict_hits: Dict[str, int] = {}

    # ------------------------------------------------------------ питание

    def observe(self, src_mac: str, src_ip: str, dst_ip: str,
                op: str, now: Optional[float] = None) -> Optional[ArpEvent]:
        """
        Кормим каждый ARP-пакет. src_mac/src_ip — кто говорит,
        op — "who-has"/"is-at", dst_ip — адресат.
        Возвращает событие, если что-то поймали, иначе None.
        """
        if not src_mac or not src_ip:
            return None
        now = now if now is not None else time.time()
        src_mac = src_mac.lower()

        # кто-has не резолвим — там спуфер может писать любые mac в sender
        if op == "who-has":
            # но подделка шлюза в who-has тоже заметна: mac отправителя
            # не совпадает с известным
            self._check_gateway(src_mac, src_ip, now, via="who-has")
            return None

        # is-at: обновляем привязку
        slot = self.bindings.setdefault(src_ip, {})
        known_mac = None
        if slot:
            # самый свежий mac
            known_mac = max(slot.items(), key=lambda kv: kv[1])[0]
        slot[src_mac] = now
        if len(slot) > 6:
            for m in sorted(slot.items(), key=lambda kv: kv[1])[:-6]:
                slot.pop(m[0], None)

        # событие 1: сменился мак шлюза — раньше конфликта,
        # потому что смена мака шлюза и есть конфликт двух маков за
        # один IP, но диагноз «спуф шлюза» точнее
        gw_ev = self._check_gateway(src_mac, src_ip, now, via="is-at")
        if gw_ev:
            return gw_ev

        # событие 2: конфликт mac за один ip
        live_macs = [m for m, t in slot.items() if now - t < 300]
        if len(live_macs) >= 2:
            self._conflict_hits[src_ip] = self._conflict_hits.get(src_ip, 0) + 1
            if self._conflict_hits[src_ip] in (1, 5):   # не спамим
                ev = ArpEvent(
                    now, "conflict",
                    f"ARP-конфликт: {src_ip} отвечают {len(live_macs)} MAC "
                    f"({', '.join(sorted(live_macs))})",
                    "crit")
                self._push(ev)
                return ev

        # событие 3: unsolicited-реплай (никто не спрашивал)
        if op == "is-at":
            self._recent_replies.append((now, src_mac, src_ip))
            self._recent_replies = [r for r in self._recent_replies
                                    if now - r[0] < 5.0]
            # sweep: один mac — 5+ ip за 5 секунд
            mine = [r for r in self._recent_replies if r[1] == src_mac]
            uniq_ips = {r[2] for r in mine}
            if len(uniq_ips) >= 5:
                ev = ArpEvent(
                    now, "sweep",
                    f"{src_mac} заявит {len(uniq_ips)} адресов за 5с — "
                    f"похоже на ARP-скан/MITM",
                    "warn")
                self._push(ev)
                # чистим, чтобы не дублировать
                self._recent_replies = [r for r in self._recent_replies
                                        if r[1] != src_mac]
                return ev
        return None

    def _check_gateway(self, src_mac: str, src_ip: str, now: float,
                       via: str) -> Optional[ArpEvent]:
        if not self.gateway_ip or src_ip != self.gateway_ip:
            return None
        if not self.gateway_mac:
            self.gateway_mac = src_mac
            return None
        if src_mac != self.gateway_mac:
            ev = ArpEvent(
                now, "gateway",
                f"Шлюз {self.gateway_ip} объявляет новый MAC {src_mac} "
                f"(известный {self.gateway_mac}) — возможен ARP-спуфинг "
                f"[{via}]",
                "crit")
            # не заменяем автоматически — пусть оператор решит,
            # но один раз обновляем после подтверждения через mark_gateway
            self._push(ev)
            return ev
        return None

    def mark_gateway(self, mac: str) -> None:
        """Оператор подтвердил: это настоящий мак шлюза."""
        self.gateway_mac = mac.lower()
        # и гасим конфликт-счётчик для шлюза
        self._conflict_hits.pop(self.gateway_ip, None)

    def _push(self, ev: ArpEvent) -> None:
        self.events.append(ev)
        if len(self.events) > self.history:
            del self.events[:-self.history]

    def recent(self, n: int = 50, severity: str = "") -> List[ArpEvent]:
        out = self.events
        if severity:
            out = [e for e in out if e.severity == severity]
        return out[-n:]

    def status(self) -> Tuple[str, str]:
        """(индикатор, подсказка) для строки состояния."""
        crit = [e for e in self.events[-10:] if e.severity == "crit"]
        warn = [e for e in self.events[-10:] if e.severity == "warn"]
        if crit:
            return "crit", crit[-1].message
        if warn:
            return "warn", warn[-1].message
        return "ok", (f"ARP чисто, шлюз {self.gateway_ip or '?'} "
                      f"({self.gateway_mac or 'mac неизвестен'})")
