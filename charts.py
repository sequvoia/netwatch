"""
netwatch.charts — графики на tk.Canvas: временной ряд (rx/tx),
горизонтальные бары (топ-говоруны), бублик (протоколы).
Без matplotlib — один файл, ничего лишнего.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import List, Tuple

BG = "#14161b"
BG2 = "#1b1e25"
GRID = "#262a33"
AXIS = "#7d8491"
TEXT = "#e6e9ef"
DIM = "#9aa1ad"
RX_COLOR = "#4fc3f7"
TX_COLOR = "#ffb74d"
PALETTE = ["#4fc3f7", "#ffb74d", "#81c784", "#e57373", "#ba68c8",
           "#4dd0e1", "#fff176", "#a1887f", "#f06292"]


def human_size(b: float) -> str:
    b = float(b)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(b) < 1024.0:
            return f"{b:.0f} {unit}" if unit == "Б" else f"{b:.1f} {unit}"
        b /= 1024.0
    return f"{b:.1f} ПБ"


class TimeSeriesChart(tk.Frame):
    """Линии rx/tx по секундам + сетка с подписями."""

    def __init__(self, master, title: str = "", unit: str = "Б/с", **kw):
        super().__init__(master, bg=BG, **kw)
        self.title = title
        self.unit = unit
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=8, pady=(6, 0))
        tk.Label(head, text=title, bg=BG, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(side="left")
        self.legend = tk.Label(head, bg=BG, fg=DIM, font=("Consolas", 9))
        self.legend.pack(side="right")
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=180)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self._data: List[Tuple[float, int, int, int]] = []

    def set_series(self, series) -> None:
        self._data = list(series)
        self.redraw()

    def redraw(self) -> None:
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
        # округляем вверх до "красивого" максимума
        import math
        exp = math.floor(math.log10(peak))
        base = 10 ** exp
        peak = math.ceil(peak / base * 2) / 2 * base

        # сетка + подписи
        for i in range(5):
            y = pad_t + ph * i / 4
            val = peak * (1 - i / 4)
            c.create_line(pad_l, y, w - pad_r, y, fill=GRID)
            c.create_text(pad_l - 6, y, text=human_size(val) + "/с",
                          anchor="e", fill=AXIS, font=("Consolas", 8))
        # подписи времени
        if len(data) > 1:
            span = max(data[-1][0] - data[0][0], 1)
            for i in (0, len(data) // 2, len(data) - 1):
                x = pad_l + pw * i / max(len(data) - 1, 1)
                sec_ago = int(span - (data[i][0] - data[0][0]))
                c.create_text(x, h - 6, text=f"-{sec_ago}с" if i < len(data) - 1
                              else "сейчас", fill=AXIS, font=("Consolas", 8))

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


class BarChart(tk.Frame):
    """Горизонтальные бары: топ-говоруны."""

    def __init__(self, master, title: str = "", unit: str = "Б", **kw):
        super().__init__(master, bg=BG, **kw)
        tk.Label(self, text=title, bg=BG, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w",
                                                     padx=8, pady=(6, 0))
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=200)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self._items: List[Tuple[str, int]] = []

    def set_data(self, items: List[Tuple[str, int]]) -> None:
        self._items = items
        self.redraw()

    def redraw(self) -> None:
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


class DonutChart(tk.Frame):
    """Бублик: разбивка по протоколам."""

    def __init__(self, master, title: str = "", **kw):
        super().__init__(master, bg=BG, **kw)
        tk.Label(self, text=title, bg=BG, fg=TEXT,
                 font=("Segoe UI", 10, "bold")).pack(anchor="w",
                                                     padx=8, pady=(6, 0))
        self.canvas = tk.Canvas(self, bg=BG, highlightthickness=0, height=200)
        self.canvas.pack(fill="both", expand=True, padx=8, pady=(2, 8))
        self._items: List[Tuple[str, int]] = []

    def set_data(self, items: List[Tuple[str, int]]) -> None:
        self._items = items
        self.redraw()

    def redraw(self) -> None:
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
        # дырка — получаем бублик
        c.create_oval(cx - r * 0.55, cy - r * 0.55, cx + r * 0.55,
                      cy + r * 0.55, fill=BG, outline=BG)
        c.create_text(cx, cy - 8, text=human_size(total), fill=TEXT,
                      font=("Consolas", 11, "bold"))
        c.create_text(cx, cy + 10, text="всего", fill=AXIS,
                      font=("Consolas", 8))

        # легенда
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
