"""
netwatch.charts — графики на tk.Canvas.

Есть: временной ряд rx/tx, бары топ-говоруны, бублик протоколов,
heatmap «кто шумит в какой час», карта соединений (живой граф).

Все цвета берутся из theme.P — при смене темы вызывается sync_theme(),
а графики перерисовываются на следующем тике уже в новой палитре.
"""

from __future__ import annotations

import math
import time
import tkinter as tk
from typing import Callable, Dict, List, Optional, Tuple

from theme import P

BG = P["bg"]
BG2 = P["bg2"]
GRID = P["grid"]
AXIS = P["axis"]
TEXT = P["text"]
DIM = P["dim"]
RX_COLOR = P["rx"]
TX_COLOR = P["tx"]
PALETTE = list(P["palette"])
WARN = P["warn"]
IOC_COLOR = P["ioc"]
OK = P["ok"]


def sync_theme() -> None:
    """Подтягивает глобальные цвета из текущей палитры."""
    global BG, BG2, GRID, AXIS, TEXT, DIM, RX_COLOR, TX_COLOR, PALETTE
    global WARN, IOC_COLOR, OK
    BG = P["bg"]
    BG2 = P["bg2"]
    GRID = P["grid"]
    AXIS = P["axis"]
    TEXT = P["text"]
    DIM = P["dim"]
    RX_COLOR = P["rx"]
    TX_COLOR = P["tx"]
    PALETTE = list(P["palette"])
    WARN = P["warn"]
    IOC_COLOR = P["ioc"]
    OK = P["ok"]


def human_size(b: float) -> str:
    b = float(b)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(b) < 1024.0:
            return f"{b:.0f} {unit}" if unit == "Б" else f"{b:.1f} {unit}"
        b /= 1024.0
    return f"{b:.1f} ПБ"


def _hex(c: str) -> Tuple[int, int, int]:
    c = c.lstrip("#")
    if len(c) != 6:
        return (0, 0, 0)
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16))


def lerp_color(c1: str, c2: str, t: float) -> str:
    """Смешивание двух hex-цветов, t: 0..1"""
    t = max(0.0, min(1.0, t))
    a, b = _hex(c1), _hex(c2)
    r = int(a[0] + (b[0] - a[0]) * t)
    g = int(a[1] + (b[1] - a[1]) * t)
    bl = int(a[2] + (b[2] - a[2]) * t)
    return f"#{r:02x}{g:02x}{bl:02x}"


# --------------------------------------------------------------- ряд

class TimeSeriesChart(tk.Frame):
    """Линии rx/tx по секундам + сетка с подписями."""

    def __init__(self, master, title: str = "", unit: str = "Б/с", **kw):
        super().__init__(master, bg=BG, **kw)
        self.title = title
        self.unit = unit
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=8, pady=(6, 0))
        self.title_lbl = tk.Label(head, text=title, bg=BG, fg=TEXT,
                                  font=("Segoe UI", 10, "bold"))
        self.title_lbl.pack(side="left")
        self.legend = tk.Label(head, bg=BG, fg=DIM, font=("Consolas", 9))
        self.legend.pack(side="right")
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=180)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self._data: List[Tuple[float, int, int, int]] = []

    def recolor(self) -> None:
        self.configure(bg=BG)
        self.title_lbl.configure(bg=BG, fg=TEXT)
        self.legend.configure(bg=BG, fg=DIM)
        self.canvas.configure(bg=BG)

    def set_series(self, series) -> None:
        self._data = list(series)
        self.redraw()

    def redraw(self) -> None:
        self.recolor()
        c = self.canvas
        c.delete("all")
        w = c.winfo_width() or 600
        h = c.winfo_height() or 180
        if w < 50 or h < 50:
            return
        pad_l, pad_r, pad_t, pad_b = 62, 10, 8, 20
        pw = max(w - pad_l - pad_r, 10)
        ph = max(h - pad_t - pad_b, 10)

        data = self._data
        peak = 1024
        for _, rx, tx, _ in data:
            peak = max(peak, rx, tx)
        exp = math.floor(math.log10(peak))
        base = 10 ** exp
        peak = math.ceil(peak / base * 2) / 2 * base

        for i in range(5):
            y = pad_t + ph * i / 4
            val = peak * (1 - i / 4)
            c.create_line(pad_l, y, w - pad_r, y, fill=GRID)
            c.create_text(pad_l - 6, y, text=human_size(val) + "/с",
                          anchor="e", fill=AXIS, font=("Consolas", 8))
        if len(data) > 1:
            span = max(data[-1][0] - data[0][0], 1)
            for i in (0, len(data) // 2, len(data) - 1):
                x = pad_l + pw * i / max(len(data) - 1, 1)
                sec_ago = int(span - (data[i][0] - data[0][0]))
                c.create_text(x, h - 6,
                              text=f"-{sec_ago}с" if i < len(data) - 1 else "сейчас",
                              fill=AXIS, font=("Consolas", 8))

        if len(data) < 2:
            c.create_text(w / 2, h / 2, text="нет данных", fill=AXIS)
            return

        def pts(idx: int) -> List[float]:
            out = []
            n = len(data)
            for i, row in enumerate(data):
                x = pad_l + pw * i / (n - 1)
                y = pad_t + ph * (1 - row[idx] / peak)
                out.extend((x, y))
            return out

        c.create_line(*pts(1), fill=RX_COLOR, width=2, smooth=True)
        c.create_line(*pts(2), fill=TX_COLOR, width=2, smooth=True)

        rx, tx, pk = data[-1][1], data[-1][2], data[-1][3]
        self.legend.config(
            text=f"↓ вход {human_size(rx)}/с   ↑ выход {human_size(tx)}/с   "
                 f"{pk} пак/с")


# --------------------------------------------------------------- бары

class BarChart(tk.Frame):
    def __init__(self, master, title: str = "", **kw):
        super().__init__(master, bg=BG, **kw)
        self.title_lbl = tk.Label(self, text=title, bg=BG, fg=TEXT,
                                  font=("Segoe UI", 10, "bold"))
        self.title_lbl.pack(anchor="w", padx=8, pady=(6, 0))
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=200)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self._items: List[Tuple[str, int]] = []

    def recolor(self) -> None:
        self.configure(bg=BG)
        self.title_lbl.configure(bg=BG, fg=TEXT)
        self.canvas.configure(bg=BG)

    def set_data(self, items: List[Tuple[str, int]]) -> None:
        self._items = items
        self.redraw()

    def redraw(self) -> None:
        self.recolor()
        c = self.canvas
        c.delete("all")
        w = c.winfo_width() or 500
        h = c.winfo_height() or 200
        items = self._items
        if not items:
            c.create_text(w / 2, h / 2, text="нет данных", fill=AXIS)
            return
        n = len(items)
        row_h = max(min(h // max(n, 1), 34), 16)
        pad_l, pad_r = 130, 90
        max_v = max(v for _, v in items) or 1
        for i, (label, val) in enumerate(items[:n]):
            y0 = 6 + i * row_h
            y1 = y0 + row_h - 6
            bw = max((w - pad_l - pad_r) * val / max_v, 2)
            c.create_text(pad_l - 6, (y0 + y1) / 2, text=label[:18],
                          anchor="e", fill=TEXT, font=("Consolas", 9))
            c.create_rectangle(pad_l, y0, pad_l + bw, y1,
                               fill=PALETTE[i % len(PALETTE)], outline="")
            c.create_text(pad_l + bw + 6, (y0 + y1) / 2, text=human_size(val),
                          anchor="w", fill=DIM, font=("Consolas", 9))


# --------------------------------------------------------------- бублик

class DonutChart(tk.Frame):
    def __init__(self, master, title: str = "", **kw):
        super().__init__(master, bg=BG, **kw)
        self.title_lbl = tk.Label(self, text=title, bg=BG, fg=TEXT,
                                  font=("Segoe UI", 10, "bold"))
        self.title_lbl.pack(anchor="w", padx=8, pady=(6, 0))
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=200)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self._items: List[Tuple[str, int]] = []

    def recolor(self) -> None:
        self.configure(bg=BG)
        self.title_lbl.configure(bg=BG, fg=TEXT)
        self.canvas.configure(bg=BG)

    def set_data(self, items: List[Tuple[str, int]]) -> None:
        self._items = items
        self.redraw()

    def redraw(self) -> None:
        self.recolor()
        c = self.canvas
        c.delete("all")
        w = c.winfo_width() or 420
        h = c.winfo_height() or 200
        items = [i for i in self._items if i[1] > 0]
        total = sum(v for _, v in items)
        if not items or total <= 0:
            c.create_text(w / 2, h / 2, text="нет данных", fill=AXIS)
            return

        cx, cy = min(w * 0.28, 110), h / 2
        r = max(min(cx, cy) - 14, 30)
        start = -90.0
        for i, (label, val) in enumerate(items):
            extent = 360.0 * val / total
            color = PALETTE[i % len(PALETTE)]
            c.create_arc(cx - r, cy - r, cx + r, cy + r, start=start,
                         extent=extent, fill=color, outline=BG, width=1)
            start += extent
        c.create_oval(cx - r * 0.55, cy - r * 0.55, cx + r * 0.55,
                      cy + r * 0.55, fill=BG, outline=BG)
        c.create_text(cx, cy - 8, text=human_size(total), fill=TEXT,
                      font=("Consolas", 11, "bold"))
        c.create_text(cx, cy + 10, text="всего", fill=AXIS,
                      font=("Consolas", 8))

        lx = cx + r + 26
        ly = max(cy - len(items) * 10, 8)
        for i, (label, val) in enumerate(items):
            color = PALETTE[i % len(PALETTE)]
            c.create_rectangle(lx, ly + i * 20, lx + 10, ly + i * 20 + 10,
                               fill=color, outline="")
            pct = 100.0 * val / total
            c.create_text(lx + 16, ly + i * 20 + 5,
                          text=f"{label}  {human_size(val)} ({pct:.0f}%)",
                          anchor="w", fill=TEXT, font=("Consolas", 9))


# --------------------------------------------------------------- heatmap

class HeatmapChart(tk.Frame):
    """
    «Кто шумит в какой час»: строки — топ-хосты, колонки — часы 0..23.
    Цвет ячейки — сколько байт за час (лог-шкала).
    """

    def __init__(self, master, title: str = "", hours: int = 24, **kw):
        super().__init__(master, bg=BG, **kw)
        self.hours = hours
        self.title_lbl = tk.Label(self, text=title, bg=BG, fg=TEXT,
                                  font=("Segoe UI", 10, "bold"))
        self.title_lbl.pack(anchor="w", padx=8, pady=(6, 0))
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=190)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        # rows: [(label, [b0..b23])]
        self._rows: List[Tuple[str, List[int]]] = []
        self._max = 1

    def recolor(self) -> None:
        self.configure(bg=BG)
        self.title_lbl.configure(bg=BG, fg=TEXT)
        self.canvas.configure(bg=BG)

    def set_data(self, rows: List[Tuple[str, List[int]]]) -> None:
        self._rows = rows
        self._max = 1
        for _, vals in rows:
            for v in vals:
                self._max = max(self._max, v)
        self.redraw()

    def redraw(self) -> None:
        self.recolor()
        c = self.canvas
        c.delete("all")
        w = c.winfo_width() or 800
        h = c.winfo_height() or 190
        if not self._rows:
            c.create_text(w / 2, h / 2, text="нет данных", fill=AXIS)
            return

        pad_l, pad_r, pad_t, pad_b = 150, 12, 22, 24
        cols = self.hours
        rows = self._rows
        cw = max((w - pad_l - pad_r) / cols, 4)
        ch = max((h - pad_t - pad_b) / len(rows), 8)

        # подписи часов
        for hh in range(0, cols, 3):
            x = pad_l + cw * hh + cw / 2
            c.create_text(x, pad_t - 8, text=f"{hh:02d}", fill=AXIS,
                          font=("Consolas", 8))

        peak = self._max
        for i, (label, vals) in enumerate(rows):
            y0 = pad_t + i * ch
            c.create_text(pad_l - 6, y0 + ch / 2, text=label[:22],
                          anchor="e", fill=TEXT, font=("Consolas", 9))
            for hh in range(cols):
                v = vals[hh] if hh < len(vals) else 0
                if v <= 0:
                    color = BG2
                else:
                    t = math.log10(v + 1) / math.log10(peak + 1)
                    color = lerp_color(GRID, RX_COLOR, t)
                x0 = pad_l + cw * hh
                c.create_rectangle(x0, y0, x0 + cw - 1, y0 + ch - 1,
                                   fill=color, outline="")

        # легенда
        c.create_text(pad_l, h - 8, anchor="w", fill=AXIS,
                      font=("Consolas", 8),
                      text=f"0")
        for t in (0.25, 0.5, 0.75, 1.0):
            v = (peak + 1) ** t - 1
            x = pad_l + (w - pad_l - pad_r) * t
            c.create_text(x, h - 8, text=human_size(v), fill=AXIS,
                          font=("Consolas", 8))
        c.create_text(w - pad_r, h - 8, anchor="e", fill=DIM,
                      font=("Consolas", 8), text="байт за час")


# --------------------------------------------------------------- карта

class ConnectionMap(tk.Frame):
    """
    Живой граф: в центре — эта машина, вокруг — адресаты.
    Размер узла ∝ трафик, толщина линии ∝ трафик, IOC-хосты горят красным.
    """

    def __init__(self, master, on_pick: Optional[Callable[[str], None]] = None,
                 **kw):
        super().__init__(master, bg=BG, **kw)
        self.on_pick = on_pick
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=8, pady=(6, 0))
        self.title_lbl = tk.Label(head, text="Карта соединений", bg=BG,
                                  fg=TEXT, font=("Segoe UI", 10, "bold"))
        self.title_lbl.pack(side="left")
        self.legend = tk.Label(
            head, bg=BG, fg=DIM, font=("Consolas", 9),
            text="● IOC-хост   ○ обычный   ◉ новый   толщина = трафик")
        self.legend.pack(side="right")
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, cursor="hand2")
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self.canvas.bind("<Button-1>", self._click)

        self.center_label = "ты"
        # nodes: {id: {"label","bytes","kind","x","y"}}
        self._nodes: Dict[str, dict] = {}
        self._edges: List[Tuple[str, int, str]] = []   # (node_id, bytes, state)
        self._geom: Dict[str, Tuple[float, float, float]] = {}  # x, y, r
        self._phase = 0.0

    def recolor(self) -> None:
        self.configure(bg=BG)
        self.title_lbl.configure(bg=BG, fg=TEXT)
        self.legend.configure(bg=BG, fg=DIM)
        self.canvas.configure(bg=BG)

    def set_map(self, center_label: str, nodes: List[dict],
                edges: List[Tuple[str, int, str]]) -> None:
        """
        nodes: [{"id","label","bytes","kind"}] kind: self|ioc|normal|new
        edges: [(node_id, bytes, state)] state: ioc|normal
        """
        self.center_label = center_label
        self._nodes = {n["id"]: dict(n) for n in nodes}
        self._edges = list(edges)
        self.redraw()

    def redraw(self) -> None:
        self.recolor()
        c = self.canvas
        c.delete("all")
        w = c.winfo_width() or 900
        h = c.winfo_height() or 640
        if not self._nodes:
            c.create_text(w / 2, h / 2, text="нет соединений", fill=AXIS)
            return

        cx, cy = w / 2, h / 2
        radius = max(min(w, h) / 2 - 70, 90)
        max_b = max((n.get("bytes", 0) for n in self._nodes.values()), default=1) or 1
        max_e = max((e[1] for e in self._edges), default=1) or 1

        # раскладка по кругу, новые ближе к верху
        items = sorted(self._nodes.values(),
                       key=lambda n: (n.get("first", 0)))
        n = len(items)
        self._geom = {}
        self._phase = time.time()
        for i, node in enumerate(items):
            ang = -math.pi / 2 + 2 * math.pi * i / max(n, 1)
            x = cx + radius * math.cos(ang)
            y = cy + radius * math.sin(ang)
            r = 7 + 26 * math.sqrt(node.get("bytes", 0) / max_b)
            self._geom[node["id"]] = (x, y, r)

        # рёбра
        for node_id, b, state in self._edges:
            if node_id not in self._geom:
                continue
            x, y, r = self._geom[node_id]
            width = 0.6 + 5.0 * b / max_e
            color = IOC_COLOR if state == "ioc" else RX_COLOR
            c.create_line(cx, cy, x, y, fill=color, width=width,
                          stipple="gray50" if state != "ioc" else "")

        # узлы
        for node in items:
            g = self._geom.get(node["id"])
            if not g:
                continue
            x, y, r = g
            kind = node.get("kind", "normal")
            if kind == "ioc":
                fill, outline = IOC_COLOR, IOC_COLOR
            elif kind == "self":
                fill, outline = TX_COLOR, TX_COLOR
            elif kind == "new":
                fill, outline = OK, OK
            else:
                fill, outline = BG, RX_COLOR
            c.create_oval(x - r, y - r, x + r, y + r, fill=fill,
                          outline=outline, width=2)
            if kind == "new":
                # пульс вокруг нового хоста
                pulse = (math.sin((time.time() - node.get("first", 0)) * 4) + 1) / 2
                pr = r + 4 + 8 * pulse
                c.create_oval(x - pr, y - pr, x + pr, y + pr,
                              outline=OK, width=1)
            lbl = str(node.get("label", ""))[:26]
            c.create_text(x, y + r + 10, text=lbl, fill=TEXT,
                          font=("Consolas", 8))

        # центр
        cr = 30
        c.create_oval(cx - cr, cy - cr, cx + cr, cy + cr,
                      fill=BG2, outline=TX_COLOR, width=2)
        c.create_text(cx, cy - 6, text="ты", fill=TEXT,
                      font=("Segoe UI", 10, "bold"))
        c.create_text(cx, cy + 10, text=self.center_label[:16], fill=DIM,
                      font=("Consolas", 7))

    def _click(self, event) -> None:
        if not self.on_pick:
            return
        for node_id, (x, y, r) in self._geom.items():
            if (event.x - x) ** 2 + (event.y - y) ** 2 <= (r + 6) ** 2:
                self.on_pick(node_id)
                return
