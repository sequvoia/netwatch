#!/usr/bin/env python3
"""
netwatch — живой анализ сетевого трафика на tkinter.

Запуск (Windows, от администратора):
    pip install -r requirements.txt
    python netwatch.py

Что внутри:
    Живой поток      — каждый пакет в реальном времени: откуда, куда, порт, инфо
    Соединения       — агрегация по внешним адресам: имя, гео, провайдер, байты
    Устройства wifi  — ARP/ping скан подсети + перехват любого устройства
    Локалхост        — что летит на твою машину + привязка к процессам
    Скрытые пакеты   — beacon, DNS-туннели, сканы, шифрованные потоки, бэкдор-порты
    Статистика       — графики rx/tx, топ-говоруны, разбивка протоколов
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import platform
import queue
import sys
import threading
import time
from collections import deque
from datetime import datetime
from tkinter import filedialog, messagebox, simpledialog, ttk

import tkinter as tk

from analyzer import (BeaconDetector, DnsCache, GeoResolver, PacketFactory,
                      hexdump, is_local_ip, is_private_ip)
from capture import (check_capture, default_iface, find_gateway, list_interfaces,
                     resolve_mac, save_pcap, set_promisc, sniffer_alive,
                     start_sniffer, stop_sniffer)
from charts import (BG, BG2, DIM, PALETTE, RX_COLOR, TX_COLOR, TEXT,
                    BarChart, DonutChart, TimeSeriesChart, human_size)
from devices import DeviceInterceptor, DeviceTable, NetworkScanner, subnet_targets
from stats import StatsAggregator

import psutil

IS_WINDOWS = platform.system() == "Windows"
GRID = "#262a33"
WARN = "#e57373"
OK = "#81c784"


def is_admin() -> bool:
    if not IS_WINDOWS:
        try:
            return os.geteuid() == 0
        except Exception:
            return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class NetWatch(tk.Tk):
    MAX_ROWS = 5000
    FLUSH_MS = 80
    TICK_MS = 1000

    def __init__(self, args):
        super().__init__()
        self.args = args
        self.title("netwatch — живой анализ трафика")
        self.geometry("1360x840")
        self.minsize(1080, 660)

        # ---------------------------------------------------------- состояние
        self.sniffer = None
        self.current_iface: dict = {}
        self.factory: PacketFactory = None
        self.paused = False
        self.capturing = False
        self.is_loopback_iface = False
        self.local_ips = set()

        self.records = deque(maxlen=args.max_rows)
        self.row_rec: dict = {}
        self.q: "queue.Queue" = queue.Queue(maxsize=100000)
        self.connections: dict = {}

        self.stats = StatsAggregator(window=90)
        self.devices = DeviceTable()
        self.scanner = NetworkScanner()
        self.interceptor: DeviceInterceptor = None
        self.beacon = BeaconDetector()
        self.dns_cache = DnsCache(reverse=True)
        self.geo = GeoResolver(enable=not args.no_geo)

        self._port_proc: dict = {}
        self._port_proc_map: dict = {}
        self._proc_thread: threading.Thread = None
        self._proc_stop = threading.Event()
        self._closing = False
        self._last_conn_refresh = 0.0
        self._last_dev_refresh = 0.0
        self._scan_total = 0

        if args.iface:
            self._initial_iface = args.iface
        else:
            self._initial_iface = None

        self._theme()
        self._build_menu()
        self._build_topbar()
        self._build_notebook()
        self._build_statusbar()
        self._refresh_interfaces(select=args.iface)
        if args.bpf:
            self.bpf_var.set(args.bpf)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(self.FLUSH_MS, self._flush)
        self.after(self.TICK_MS, self._tick)
        if not is_admin():
            self.after(400, lambda: messagebox.showwarning(
                "Запусти от администратора",
                "Захват пакетов требует прав администратора.\n"
                "Без них часть интерфейсов будет недоступна."))

    # ================================================================ тема

    def _theme(self):
        self.configure(bg=BG)
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", background=BG, foreground=TEXT,
                        fieldbackground=BG2, bordercolor=GRID,
                        lightcolor=BG2, darkcolor=BG, troughcolor=BG2,
                        selectbackground="#2f6fb0", selectforeground="#ffffff",
                        font=("Segoe UI", 9))
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG2, foreground=TEXT,
                        padding=(16, 8))
        style.map("TNotebook.Tab",
                  background=[("selected", "#2a2f3a")],
                  foreground=[("selected", "#ffffff")])
        style.configure("Treeview", background=BG2, fieldbackground=BG2,
                        foreground=TEXT, rowheight=23, borderwidth=0)
        style.configure("Treeview.Heading", background="#222630",
                        foreground=TEXT, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#2f6fb0")])
        style.configure("TButton", background=BG2, foreground=TEXT, padding=(12, 5))
        style.map("TButton", background=[("active", "#2a2f3a")])
        style.configure("TEntry", fieldbackground=BG2, foreground=TEXT,
                        insertcolor=TEXT)
        style.configure("TCombobox", fieldbackground=BG2, foreground=TEXT,
                        arrowcolor=TEXT)
        style.configure("Horizontal.TProgressbar", troughcolor=BG2,
                        background=RX_COLOR)
        style.configure("TCheckbutton", background=BG, foreground=TEXT)
        self.option_add("*TCombobox*Listbox.background", BG2)
        self.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.option_add("*TCombobox*Listbox.selectBackground", "#2f6fb0")

    def _btn(self, parent, text, cmd, color="#2a2f3a", **kw):
        return tk.Button(parent, text=text, command=cmd, bg=color, fg=TEXT,
                         activebackground="#333a49", activeforeground="#ffffff",
                         relief="flat", padx=10, pady=3,
                         font=("Segoe UI", 9), cursor="hand2", **kw)

    def _lbl(self, parent, text, **kw):
        return tk.Label(parent, text=text, bg=kw.pop("bg", BG2), fg=kw.pop("fg", TEXT),
                        font=kw.pop("font", ("Segoe UI", 9)), **kw)

    # ================================================================ меню

    def _build_menu(self):
        mb = tk.Menu(self, tearoff=0, bg=BG2, fg=TEXT,
                     activebackground="#2f6fb0", activeforeground="#fff",
                     font=("Segoe UI", 9))
        m_file = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                         activebackground="#2f6fb0", activeforeground="#fff")
        m_file.add_command(label="Экспорт PCAP...", command=self.export_pcap)
        m_file.add_command(label="Экспорт CSV...", command=self.export_csv)
        m_file.add_command(label="Экспорт JSON...", command=self.export_json)
        m_file.add_separator()
        m_file.add_command(label="Выход", command=self.on_close)
        mb.add_cascade(label="Файл", menu=m_file)

        m_net = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                        activebackground="#2f6fb0", activeforeground="#fff")
        m_net.add_command(label="Обновить интерфейсы",
                          command=lambda: self._refresh_interfaces())
        m_net.add_command(label="Сканировать сеть", command=self.start_scan)
        m_net.add_command(label="Остановить скан", command=self.scanner.stop)
        m_net.add_separator()
        m_net.add_command(label="Захват localhost",
                          command=lambda: self._quick_start(kind="loopback"))
        m_net.add_command(label="Захват основного интерфейса",
                          command=lambda: self._quick_start(kind="net"))
        mb.add_cascade(label="Сеть", menu=m_net)

        m_mitm = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                         activebackground="#2f6fb0", activeforeground="#fff")
        m_mitm.add_command(label="Перехватить выбранное устройство",
                           command=self.start_intercept)
        m_mitm.add_command(label="Остановить перехват",
                           command=self.stop_intercept)
        mb.add_cascade(label="Перехват", menu=m_mitm)

        m_help = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                         activebackground="#2f6fb0", activeforeground="#fff")
        m_help.add_command(label="Требования", command=self.show_requirements)
        mb.add_cascade(label="Справка", menu=m_help)
        self.config(menu=mb)

    def show_requirements(self):
        messagebox.showinfo(
            "Требования",
            "Python 3.9+\n"
            "pip install -r requirements.txt  (scapy, psutil, requests)\n\n"
            "Windows: Npcap (режим WinPcap API-compatible) + запуск от админа\n"
            "Linux/macOS: libpcap + sudo\n\n"
            "Геолокация тянет ip-api.com. Без интернета просто не подставит страну.")

    # ================================================================ верхняя панель

    def _build_topbar(self):
        bar = tk.Frame(self, bg=BG2, padx=8, pady=6)
        bar.pack(fill="x")

        self._lbl(bar, "Интерфейс:").pack(side="left")
        self.iface_var = tk.StringVar()
        self.iface_cb = ttk.Combobox(bar, textvariable=self.iface_var,
                                     width=42, state="readonly")
        self.iface_cb.pack(side="left", padx=(4, 6))
        self.iface_cb.bind("<<ComboboxSelected>>", lambda e: None)

        self._btn(bar, "⟳", self._refresh_interfaces, width=3).pack(side="left", padx=2)

        self.start_btn = self._btn(bar, "▶  Старт", self.toggle_capture,
                                   color="#1f4d2e")
        self.start_btn.pack(side="left", padx=(12, 4))

        self.loop_btn = self._btn(bar, "⧉ localhost",
                                  lambda: self._quick_start(kind="loopback"))
        self.loop_btn.pack(side="left", padx=2)

        self._lbl(bar, " BPF:").pack(side="left", padx=(14, 2))
        self.bpf_var = tk.StringVar()
        bpf = tk.Entry(bar, textvariable=self.bpf_var, width=28, bg=BG2, fg=TEXT,
                       insertbackground=TEXT, relief="flat",
                       highlightthickness=1, highlightbackground=GRID)
        bpf.pack(side="left", padx=2, ipady=3)
        bpf.bind("<Return>", lambda e: self._apply_bpf())

        self._lbl(bar, " Поиск:").pack(side="left", padx=(14, 2))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._rebuild_live())
        srch = tk.Entry(bar, textvariable=self.search_var, width=26, bg=BG2,
                        fg=TEXT, insertbackground=TEXT, relief="flat",
                        highlightthickness=1, highlightbackground=GRID)
        srch.pack(side="left", padx=2, ipady=3)

        self.pause_btn = self._btn(bar, "⏸ Пауза", self.toggle_pause)
        self.pause_btn.pack(side="left", padx=(12, 2))

        self.autoscroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="автопрокрутка",
                        variable=self.autoscroll_var).pack(side="left", padx=8)

        self.hidden_badge = self._lbl(bar, "скрытых: 0", fg=WARN)
        self.hidden_badge.pack(side="right", padx=6)

    def _apply_bpf(self):
        if self.capturing:
            self.stop_capture()
            self.start_capture()

    def _quick_start(self, kind="net"):
        ifaces = list_interfaces()
        pick = None
        for it in ifaces:
            if kind == "loopback" and it["kind"] == "loopback":
                pick = it
                break
            if kind == "net" and it["kind"] == "net" and it["up"]:
                pick = it
                break
        if not pick:
            messagebox.showwarning("netwatch", "Интерфейс не найден")
            return
        self.iface_var.set(self._iface_label(pick))
        if self.capturing:
            self.stop_capture()
        self.start_capture()

    # ================================================================ интерфейсы

    def _iface_label(self, it: dict) -> str:
        tag = {"loopback": " [localhost]", "vpn": " [vpn]"}.get(it["kind"], "")
        up = "" if it["up"] else " [down]"
        ip = it["ip"] if it["ip"] not in ("0.0.0.0", "-", "") else "без IP"
        return f"{it['label']}  ({ip}){tag}{up}"

    def _refresh_interfaces(self, select: str = None):
        ifaces = list_interfaces()
        # живые интерфейсы с IP наверх, мёртвые ниже
        ifaces.sort(key=lambda i: (i["ip"] in ("0.0.0.0", "-", ""),
                                   i["kind"] == "loopback", not i["up"]))
        self._iface_map = {self._iface_label(i): i for i in ifaces}
        labels = list(self._iface_map.keys())
        self.iface_cb["values"] = labels
        want = select or self._initial_iface
        chosen = None
        if want:
            for lab, it in self._iface_map.items():
                if want.lower() in (it["name"].lower(), it["label"].lower(),
                                    it["ip"], lab.lower()):
                    chosen = lab
                    break
        if not chosen:
            d = default_iface()
            if d:
                chosen = self._iface_label(d)
        if chosen and chosen in self._iface_map:
            self.iface_var.set(chosen)
        self._initial_iface = None

    def _selected_iface(self) -> dict:
        return self._iface_map.get(self.iface_var.get(), {})

    # ================================================================ ноутбук (вкладки)

    def _build_notebook(self):
        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=6, pady=(6, 0))

        self.tab_live = self._build_live_tab()
        self.tab_conn = self._build_conn_tab()
        self.tab_dev = self._build_dev_tab()
        self.tab_local = self._build_local_tab()
        self.tab_hidden = self._build_hidden_tab()
        self.tab_stats = self._build_stats_tab()

        self.nb.add(self.tab_live, text="  📡 Живой поток  ")
        self.nb.add(self.tab_conn, text="  🔗 Соединения  ")
        self.nb.add(self.tab_dev, text="  📶 Устройства wifi  ")
        self.nb.add(self.tab_local, text="  🖥 Локалхост  ")
        self.nb.add(self.tab_hidden, text="  🔍 Скрытые пакеты  ")
        self.nb.add(self.tab_stats, text="  📊 Статистика  ")

    def _tab_visible(self, widget) -> bool:
        try:
            return self.nametowidget(self.nb.select()) is widget
        except Exception:
            return False

    def _make_tree(self, parent, cols, widths, height=12):
        frame = tk.Frame(parent, bg=BG)
        tree = ttk.Treeview(frame, columns=cols, show="headings",
                            selectmode="extended", height=height)
        for c, w in zip(cols, widths):
            tree.heading(c, text=c)
            tree.column(c, width=w, anchor="w",
                        stretch=(c == cols[-1]))
        vs = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        hs = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vs.set, xscrollcommand=hs.set)
        tree.grid(row=0, column=0, sticky="nsew")
        vs.grid(row=0, column=1, sticky="ns")
        hs.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return frame, tree

    # ---------------------------------------------------------- живой поток

    def _build_live_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        paned = ttk.PanedWindow(f, orient=tk.VERTICAL)
        paned.pack(fill="both", expand=True)

        top = tk.Frame(paned, bg=BG)
        cols = ("time", "no", "src", "sport", "dst", "dport", "proto",
                "len", "info")
        widths = (96, 60, 150, 60, 150, 60, 66, 62, 520)
        wrap, self.tree = self._make_tree(top, cols, widths)
        wrap.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)
        self.tree.bind("<Button-3>", self._live_menu)

        bottom = tk.Frame(paned, bg=BG, height=240)
        hdr = tk.Frame(bottom, bg=BG)
        hdr.pack(fill="x", padx=6, pady=(4, 0))
        self._lbl(hdr, "Детали пакета", bg=BG, fg=DIM,
                  font=("Segoe UI", 9, "bold")).pack(side="left")
        self.detail_info = self._lbl(hdr, "", bg=BG, fg=DIM)
        self.detail_info.pack(side="right")
        self.detail = tk.Text(bottom, bg=BG2, fg=TEXT, insertbackground=TEXT,
                              relief="flat", wrap="none", font=("Consolas", 9),
                              height=12, state="disabled",
                              highlightthickness=1, highlightbackground=GRID)
        ds = ttk.Scrollbar(bottom, orient="vertical", command=self.detail.yview)
        self.detail.configure(yscrollcommand=ds.set)
        self.detail.pack(side="left", fill="both", expand=True,
                         padx=(6, 0), pady=6)
        ds.pack(side="right", fill="y", padx=(0, 6), pady=6)

        paned.add(top, weight=4)
        paned.add(bottom, weight=1)

        self.live_menu = tk.Menu(self, tearoff=0, bg=BG2, fg=TEXT,
                                 activebackground="#2f6fb0",
                                 activeforeground="#fff", font=("Segoe UI", 9))
        self.live_menu.add_command(label="Копировать строку",
                                   command=self._copy_row)
        self.live_menu.add_command(label="Фильтр по источникам",
                                   command=lambda: self._filter_by("src"))
        self.live_menu.add_command(label="Фильтр по адресатам",
                                   command=lambda: self._filter_by("dst"))
        self.live_menu.add_separator()
        self.live_menu.add_command(label="Перехватить этот адрес",
                                   command=self._intercept_selected_ip)
        return f

    def _live_menu(self, event):
        row = self.tree.identify_row(event.y)
        if row:
            self.tree.selection_set(row)
            self.live_menu.tk_popup(event.x_root, event.y_root)

    def _copy_row(self):
        sel = self.tree.selection()
        if not sel:
            return
        self.clipboard_clear()
        self.clipboard_append(" | ".join(str(x) for x in self.tree.item(sel[0], "values")))

    def _filter_by(self, which):
        sel = self.tree.selection()
        if not sel:
            return
        rec = self.row_rec.get(sel[0])
        if not rec:
            return
        self.search_var.set(rec.src if which == "src" else rec.dst)
        self.nb.select(self.tab_live)

    def _intercept_selected_ip(self):
        sel = self.tree.selection()
        if not sel:
            return
        rec = self.row_rec.get(sel[0])
        if not rec:
            return
        ip = rec.src if rec.direction != "out" else rec.dst
        self.nb.select(self.tab_dev)
        self.after(100, lambda: self._intercept_ip(ip))

    def _info_cell(self, rec) -> str:
        mark = f"⚠{len(rec.hidden)} " if rec.hidden else ""
        return mark + rec.info

    def _matches(self, rec, q: str) -> bool:
        blob = (f"{rec.src} {rec.dst} {rec.proto} {rec.info} {rec.dns_query} "
                f"{rec.sni} {rec.http_host} {rec.sport} {rec.dport} "
                f"{' '.join(rec.hidden)}").lower()
        return q in blob

    def _tree_insert(self, rec):
        iid = self.tree.insert("", "end", values=(
            rec.time_str, rec.no, rec.src, rec.sport or "", rec.dst,
            rec.dport or "", rec.proto, rec.length, self._info_cell(rec)))
        self.row_rec[iid] = rec
        if rec.hidden:
            try:
                self.hidden_tree.insert("", "end", values=(
                    rec.time_str, rec.no, rec.src, rec.dst,
                    rec.proto, rec.dport or "", " | ".join(rec.hidden)))
            except Exception:
                pass
        if self._is_local_rec(rec):
            try:
                self.local_tree.insert("", "end", values=self._local_row(rec))
            except Exception:
                pass
        return iid

    def _trim(self, tree, store=None, limit=None):
        limit = limit or self.MAX_ROWS
        kids = tree.get_children()
        if len(kids) > limit + 200:
            drop = kids[:len(kids) - limit]
            tree.delete(*drop)
            if store is not None:
                for i in drop:
                    store.pop(i, None)

    def _flush(self):
        if self._closing:
            return
        items = []
        try:
            while True:
                items.append(self.q.get_nowait())
        except queue.Empty:
            pass
        if items:
            self._insert_batch(items)
        self.after(self.FLUSH_MS, self._flush)

    def _insert_batch(self, recs):
        search = self.search_var.get().strip().lower()
        added = 0
        for rec in recs:
            self.records.append(rec)
            if self.paused:
                continue
            if search and not self._matches(rec, search):
                continue
            self._tree_insert(rec)
            added += 1
        if added:
            self._trim(self.tree, self.row_rec)
            self._trim(self.hidden_tree, limit=3000)
            self._trim(self.local_tree, limit=3000)
            if self.autoscroll_var.get():
                self.tree.yview_moveto(1.0)
                if self._tab_visible(self.tab_local):
                    self.local_tree.yview_moveto(1.0)
                if self._tab_visible(self.tab_hidden):
                    self.hidden_tree.yview_moveto(1.0)

    def _rebuild_live(self):
        """Перестройка живого потока под текущий поисковый фильтр."""
        try:
            self.tree.delete(*self.tree.get_children())
            self.row_rec.clear()
        except Exception:
            return
        search = self.search_var.get().strip().lower()
        for rec in self.records:
            if search and not self._matches(rec, search):
                continue
            self._tree_insert(rec)
        self._trim(self.tree, self.row_rec)

    def _show_detail(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        rec = self.row_rec.get(sel[0])
        if not rec:
            return
        lines = []
        dir_ru = {"in": "входящий", "out": "исходящий", "loop": "локальный"}
        lines.append(f"Пакет #{rec.no}   {datetime.fromtimestamp(rec.ts):%d.%m.%Y %H:%M:%S.%f}"
                     f"   интерфейс={rec.iface}   размер={rec.length} B")
        lines.append(f"Слои: {rec.layers}")
        lines.append(f"{rec.src}:{rec.sport or '-'}  →  {rec.dst}:{rec.dport or '-'}"
                     f"    {rec.proto}   ttl={rec.ttl or '-'}"
                     f"   flags={rec.flags or '-'}")
        lines.append(f"Направление: {dir_ru.get(rec.direction, rec.direction)}"
                     f"   внешний адрес: {rec.remote or '-'}"
                     f"   поток: {rec.flow}")
        if rec.is_broadcast or rec.is_multicast:
            tags = []
            if rec.is_broadcast:
                tags.append("broadcast")
            if rec.is_multicast:
                tags.append("multicast")
            lines.append("Флаги кадра: " + ", ".join(tags))
        if rec.dns_query:
            ans = ", ".join(rec.dns_answers[:5]) or "—"
            lines.append(f"DNS: {rec.dns_query}   ответ: {ans}")
        if rec.sni:
            lines.append(f"TLS SNI: {rec.sni}")
        if rec.http_line:
            lines.append(f"HTTP: {rec.http_line}   Host: {rec.http_host or '-'}")
        name = self.dns_cache.ip2name.get(rec.remote, "")
        geo = self.geo.geo_str(rec.remote)
        org = self.geo.org_str(rec.remote)
        if name or geo or org:
            parts = [p for p in (name, geo, org) if p]
            lines.append("Адресат: " + " | ".join(parts))
        if rec.hidden:
            lines.append("")
            lines.append("⚠ СКРЫТЫЙ/АНОМАЛЬНЫЙ ТРАФИК:")
            for r in rec.hidden:
                lines.append(f"   • {r}")
        if rec.raw is not None:
            try:
                raw = bytes(rec.raw)
                lines.append("")
                lines.append(f"HEX ({min(len(raw), 1024)} из {len(raw)} байт):")
                lines.append(hexdump(raw, limit=1024))
            except Exception:
                pass
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(lines))
        self.detail.config(state="disabled")
        self.detail_info.config(text=f"{rec.proto}  {rec.src} → {rec.dst}")

    # ---------------------------------------------------------- соединения

    def _build_conn_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=6)
        self._btn(bar, "⟳ Обновить", self._refresh_connections).pack(side="left")
        self._btn(bar, "Экспорт CSV", self.export_csv).pack(side="left", padx=6)
        self._lbl(bar, "двойной клик — фильтр в живом потоке", bg=BG,
                  fg=DIM).pack(side="right")

        cols = ("ip", "name", "geo", "org", "protos", "ports", "pkts",
                "bytes", "hidden", "last")
        widths = (150, 190, 150, 230, 110, 170, 80, 100, 70, 90)
        wrap, self.conn_tree = self._make_tree(f, cols, widths)
        wrap.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.conn_tree.bind("<Double-1>", self._conn_double)
        return f

    def _conn_double(self, _e):
        sel = self.conn_tree.selection()
        if not sel:
            return
        ip = self.conn_tree.item(sel[0], "values")[0]
        self.search_var.set(ip)
        self.nb.select(self.tab_live)

    def _refresh_connections(self):
        self._last_conn_refresh = time.time()
        try:
            self.conn_tree.delete(*self.conn_tree.get_children())
        except Exception:
            return
        rows = sorted(self.connections.items(),
                      key=lambda kv: -kv[1]["bytes"])
        for ip, c in rows:
            name = self.dns_cache.ip2name.get(ip, "")
            if not name:
                name = self.dns_cache.resolve(ip) or ""
                name = self.dns_cache.ip2name.get(ip, "")
            self.conn_tree.insert("", "end", values=(
                ip, name or "—", self.geo.geo_str(ip) or "—",
                self.geo.org_str(ip) or "—",
                ",".join(sorted(c["protos"])),
                ",".join(str(p) for p in sorted(c["ports"])[:14]),
                c["pkts"], human_size(c["bytes"]),
                c["hidden"] or "",
                datetime.fromtimestamp(c["last"]).strftime("%H:%M:%S")))

    # ---------------------------------------------------------- устройства

    def _build_dev_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=6)
        self.scan_btn = self._btn(bar, "🔍 ARP-скан сети", self.start_scan)
        self.scan_btn.pack(side="left")
        self.ping_btn = self._btn(bar, "📡 ARP + ICMP скан",
                                  lambda: self.start_scan(mode="both"))
        self.ping_btn.pack(side="left", padx=6)
        self.stop_scan_btn = self._btn(bar, "⏹ Остановить скан",
                                       self.scanner.stop, color="#4d2a1f")
        self.stop_scan_btn.pack(side="left", padx=2)
        self._btn(bar, "⟳", self._refresh_devices).pack(side="left", padx=6)

        self.interrupt_btn = self._btn(bar, "🎯 Перехват выбранного",
                                       self.start_intercept, color="#4d1f4d")
        self.interrupt_btn.pack(side="right")
        self.stop_int_btn = self._btn(bar, "✖ Снять перехват",
                                      self.stop_intercept, color="#4d2a1f")
        self.stop_int_btn.pack(side="right", padx=6)

        cols = ("ip", "mac", "vendor", "hostname", "kind", "pkts", "bytes",
                "ports", "last")
        widths = (140, 150, 220, 170, 120, 80, 110, 200, 90)
        wrap, self.dev_tree = self._make_tree(f, cols, widths)
        wrap.pack(fill="both", expand=True, padx=6)
        self.dev_tree.bind("<Double-1>", self._dev_double)

        prog = tk.Frame(f, bg=BG)
        prog.pack(fill="x", padx=6, pady=(4, 2))
        self.scan_prog = ttk.Progressbar(prog, mode="determinate", length=260)
        self.scan_prog.pack(side="left")
        self.scan_status = self._lbl(prog, "скан не запускался", bg=BG, fg=DIM)
        self.scan_status.pack(side="left", padx=10)

        mitm = tk.Frame(f, bg=BG2, padx=8, pady=6)
        mitm.pack(fill="x", padx=6, pady=(2, 6))
        self._lbl(mitm, "Перехват:", bg=BG2, fg=DIM,
                  font=("Segoe UI", 9, "bold")).pack(side="left")
        self.mitm_status = self._lbl(mitm, "выключено", bg=BG2, fg=WARN)
        self.mitm_status.pack(side="left", padx=10)
        return f

    def _dev_double(self, _e):
        sel = self.dev_tree.selection()
        if not sel:
            return
        ip = self.dev_tree.item(sel[0], "values")[0]
        self.search_var.set(ip)
        self.nb.select(self.tab_live)

    def _refresh_devices(self, keep=True):
        self._last_dev_refresh = time.time()
        sel_ip = None
        if keep:
            try:
                sel = self.dev_tree.selection()
                if sel:
                    sel_ip = self.dev_tree.item(sel[0], "values")[0]
            except Exception:
                pass
        try:
            self.dev_tree.delete(*self.dev_tree.get_children())
        except Exception:
            return
        restore = None
        for d in self.devices.rows():
            ports = ",".join(str(p) for p in sorted(d.ports)[:14])
            last = (datetime.fromtimestamp(d.last_seen).strftime("%H:%M:%S")
                    if d.last_seen else "—")
            iid = self.dev_tree.insert("", "end", values=(
                d.ip, d.mac or "—", d.vendor or "—", d.hostname or "—",
                d.kind_ru(), d.pkts, human_size(d.bytes_total), ports, last))
            if sel_ip and d.ip == sel_ip:
                restore = iid
        if restore:
            self.dev_tree.selection_set(restore)

    def start_scan(self, mode="arp"):
        iface = self._selected_iface()
        if not iface:
            messagebox.showwarning("netwatch", "Сначала выбери интерфейс")
            return
        if self.scanner.running:
            messagebox.showwarning("netwatch", "Скан уже идёт")
            return
        ip = iface["ip"]
        if ip in ("0.0.0.0", "-", ""):
            messagebox.showwarning("netwatch",
                                   "У интерфейса нет IP — сканировать нечего")
            return
        default = f"{ip}/24"
        cidr = simpledialog.askstring(
            "Скан сети", "Диапазон в CIDR (кто сидит на wifi):",
            initialvalue=default, parent=self)
        if not cidr:
            return
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except Exception:
            messagebox.showerror("netwatch", "Неверный CIDR")
            return
        targets = subnet_targets(str(net.network_address), net.prefixlen)
        if not targets:
            messagebox.showwarning("netwatch", "Пустой диапазон")
            return
        self._scan_total = len(targets)
        self.scan_btn.config(state="disabled")
        self.ping_btn.config(state="disabled")
        self.scan_prog.config(maximum=max(len(targets), 1), value=0)
        self.scan_status.config(text=f"идёт скан {net} ({len(targets)} адресов)...")

        def on_progress(found, scanned, total, stage):
            if self._closing:
                return
            def ui():
                self.scan_prog.config(value=scanned)
                stage_ru = "ARP" if stage == "arp" else "ICMP"
                self.scan_status.config(
                    text=f"{stage_ru}: отвечает {found} из {total}")
            try:
                self.after(0, ui)
            except Exception:
                pass

        def on_done(res_arp, alive, stopped, error=None):
            def ui():
                self.scan_btn.config(state="normal")
                self.ping_btn.config(state="normal")
                if self._closing:
                    return
                if error:
                    self.scan_status.config(text=f"ошибка скана: {error}",
                                            fg=WARN)
                    return
                for ip_a, mac in res_arp.items():
                    self.devices.observe_arp(ip_a, mac)
                for ip_a in alive:
                    dev = self.devices.get(ip_a)
                    if dev is None or not dev.mac:
                        self.devices.observe_arp(ip_a, dev.mac if dev else "")
                # имя для каждого найденного устройства
                for ip_a in list(self.devices.known_ips()):
                    self.dns_cache.resolve(ip_a)
                self._refresh_devices(keep=False)
                msg = (f"скан прерван: " if stopped else "скан готов: ") + \
                      f"найдено {len(res_arp)} по ARP, {len(alive)} всего"
                self.scan_status.config(text=msg, fg=OK)
            try:
                self.after(0, ui)
            except Exception:
                pass

        self.scanner.start(iface["name"], targets, mode=mode,
                           on_progress=on_progress, on_done=on_done)

    # ---------------------------------------------------------- перехват

    def start_intercept(self):
        sel = self.dev_tree.selection()
        if not sel:
            messagebox.showinfo("netwatch",
                                "Выбери устройство в списке (сначала ARP-скан)")
            return
        ip = self.dev_tree.item(sel[0], "values")[0]
        self._intercept_ip(ip)

    def _intercept_ip(self, ip: str):
        if self.interceptor is not None and self.interceptor.running:
            messagebox.showwarning("netwatch", "Перехват уже включён — "
                                              "сначала сними его")
            return
        iface = self._selected_iface()
        if not iface:
            messagebox.showwarning("netwatch", "Сначала выбери интерфейс")
            return
        dev = self.devices.get(ip)
        if not dev or not dev.mac:
            messagebox.showwarning("netwatch",
                                   f"MAC для {ip} неизвестен — запусти ARP-скан")
            return
        # цель должна быть в том же L2-сегменте, что и мы
        if iface.get("ip") and iface["ip"].count(".") == 3 and ip.count(".") == 3:
            pre = ".".join(iface["ip"].split(".")[:3])
            if not ip.startswith(pre + "."):
                messagebox.showerror(
                    "netwatch",
                    f"Цель {ip} не в той же подсети, что и "
                    f"{iface['label']} ({iface['ip']}).\n"
                    "ARP-перехват работает только внутри одного L2-сегмента.")
                return
        gw_ip = self.devices.gw_ip
        if not gw_ip:
            gw_ip, _ = find_gateway(iface.get("ip", ""), iface.get("name", ""))
        if not gw_ip:
            messagebox.showwarning("netwatch", "Шлюз не найден в маршрутах")
            return
        gw_mac = self.devices.gw_mac
        if not gw_mac:
            self.scan_status.config(text=f"резолв MAC шлюза {gw_ip}...")
            gw_mac = resolve_mac(iface["name"], gw_ip)
        if not gw_mac:
            messagebox.showerror("netwatch",
                                 f"Не удалось получить MAC шлюза {gw_ip}")
            return
        self.devices.set_gateway(gw_ip, gw_mac)

        self.interceptor = DeviceInterceptor(
            iface["name"], ip, dev.mac, gw_ip, gw_mac)
        if not self.interceptor.start():
            messagebox.showerror("netwatch",
                                 f"Перехват не стартовал: {self.interceptor.error}")
            self.interceptor = None
            return

        dev.intercepted = True
        # сразу смотрим трафик именно этого устройства
        self.search_var.set(ip)
        self.nb.select(self.tab_live)
        if not self.capturing:
            self.start_capture()
        self.mitm_status.config(
            text=f"включён: {ip} ({dev.mac}) ↔ шлюз {gw_ip} ({gw_mac})",
            fg=OK)
        messagebox.showinfo(
            "Перехват включён",
            f"Трафик устройства {ip} идёт через нас.\n"
            f"Форвардинг в юзерспейсе — ядро не трогаем, ребут не нужен.\n"
            f"Живой поток отфильтрован на {ip}.")

    def stop_intercept(self):
        if self.interceptor is None:
            return
        st = self.interceptor.status()
        self.interceptor.stop()
        ip = st.get("target", "")
        dev = self.devices.get(ip)
        if dev:
            dev.intercepted = False
        self.mitm_status.config(
            text=f"снят: {ip}  (переслано ↑{human_size(st['fwd_in'])} "
                 f"↓{human_size(st['fwd_out'])})", fg=WARN)
        self.interceptor = None

    # ---------------------------------------------------------- локалхост

    def _build_local_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=6)
        self._btn(bar, "🖥 Прослушиваемые порты", self._show_listeners
                  ).pack(side="left")
        self._btn(bar, "⟳ Очистить", lambda: self.local_tree.delete(
            *self.local_tree.get_children())).pack(side="left", padx=6)
        self._lbl(bar, "пакеты, которым адресован этот хост (в т.ч. loopback)",
                  bg=BG, fg=DIM).pack(side="right")

        cols = ("time", "arrow", "src", "sport", "local", "proc", "proto",
                "info")
        widths = (96, 40, 150, 60, 170, 130, 66, 460)
        wrap, self.local_tree = self._make_tree(f, cols, widths)
        wrap.pack(fill="both", expand=True, padx=6)

        self.listener_text = tk.Text(f, bg=BG2, fg=TEXT, relief="flat",
                                     font=("Consolas", 9), height=10,
                                     state="disabled",
                                     highlightthickness=1,
                                     highlightbackground=GRID)
        self.listener_text.pack(fill="x", padx=6, pady=(4, 6))
        return f

    def _is_local_rec(self, rec) -> bool:
        if rec.direction == "loop":
            return True
        if rec.direction == "in" and is_local_ip(rec.dst, self.local_ips):
            return True
        return False

    def _local_row(self, rec):
        if rec.direction == "in":
            arrow, local_ep, port = "←", f"{rec.dst}:{rec.dport}", rec.dport
        else:
            dst_local = is_local_ip(rec.dst, self.local_ips)
            if dst_local:
                arrow, local_ep, port = "←", f"{rec.dst}:{rec.dport}", rec.dport
            else:
                arrow, local_ep, port = "→", f"{rec.src}:{rec.sport}", rec.sport
        proc = self._proc_for_port(port) or ""
        return (rec.time_str, arrow, rec.src, rec.sport or "", local_ep,
                proc or "—", rec.proto, self._info_cell(rec))

    def _proc_for_port(self, port: int) -> str:
        if not port:
            return ""
        hit = self._port_proc.get(port)
        now = time.time()
        if hit and now - hit[1] < 15:
            return hit[0]
        name = self._port_proc_map.get(port, "")
        self._port_proc[port] = (name, now)
        return name

    def _proc_map_loop(self):
        """Карта порт -> процесс, обновляется пока идёт захват."""
        while not self._proc_stop.is_set() and not self._closing:
            m = {}
            try:
                for c in psutil.net_connections(kind="inet"):
                    if c.laddr and getattr(c.laddr, "port", None):
                        if c.pid:
                            try:
                                m[c.laddr.port] = psutil.Process(c.pid).name()
                            except Exception:
                                m[c.laddr.port] = f"pid {c.pid}"
                        elif c.status == "LISTEN":
                            m[c.laddr.port] = "?"
            except Exception:
                pass
            self._port_proc_map = m
            self._proc_stop.wait(5.0)

    def _show_listeners(self):
        rows = []
        try:
            for c in psutil.net_connections(kind="inet"):
                if c.status != "LISTEN" or not c.laddr:
                    continue
                name = ""
                if c.pid:
                    try:
                        name = psutil.Process(c.pid).name()
                    except Exception:
                        name = f"pid {c.pid}"
                rows.append(f"{c.laddr.ip}:{c.laddr.port:<6}  {name:<28} "
                            f"pid={c.pid or '-'}")
        except Exception as e:
            rows = [f"нет доступа: {e}"]
        text = ("СЛУШАЕТСЯ НА ЭТОЙ МАШИНЕ\n" + "=" * 60 + "\n" +
                "\n".join(sorted(set(rows)) or ["пусто"]))
        self.listener_text.config(state="normal")
        self.listener_text.delete("1.0", "end")
        self.listener_text.insert("1.0", text)
        self.listener_text.config(state="disabled")

    # ---------------------------------------------------------- скрытые

    def _build_hidden_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=6)
        self._btn(bar, "⟳ Очистить", lambda: self.hidden_tree.delete(
            *self.hidden_tree.get_children())).pack(side="left")
        self.hidden_hint = self._lbl(
            bar, "детектор: beacon, DNS-туннели, null/xmas/fin-сканы, "
                 "энтропия, бэкдор-порты, маркеры команд",
            bg=BG, fg=DIM)
        self.hidden_hint.pack(side="right")

        cols = ("time", "no", "src", "dst", "proto", "dport", "reasons")
        widths = (96, 60, 150, 150, 66, 60, 640)
        wrap, self.hidden_tree = self._make_tree(f, cols, widths)
        wrap.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        return f

    # ---------------------------------------------------------- статистика

    def _build_stats_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        top = tk.Frame(f, bg=BG)
        top.pack(fill="x", padx=6, pady=(6, 0))

        self.stat_labels = {}
        for key, title in (("pkts", "пакетов"), ("bytes", "байт"),
                           ("hidden", "скрытых"), ("uptime", "время работы"),
                           ("devs", "устройств")):
            box = tk.Frame(top, bg=BG2, padx=14, pady=8)
            box.pack(side="left", padx=(0, 8), fill="x", expand=True)
            self._lbl(box, title, bg=BG2, fg=DIM,
                      font=("Segoe UI", 8)).pack(anchor="w")
            val = self._lbl(box, "0", bg=BG2, fg=TEXT,
                            font=("Consolas", 14, "bold"))
            val.pack(anchor="w")
            self.stat_labels[key] = val

        self.chart_ts = TimeSeriesChart(f, "Трафик во времени", "Б/с")
        self.chart_ts.pack(fill="x", padx=6, pady=6)

        row = tk.Frame(f, bg=BG)
        row.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        row.columnconfigure(0, weight=1)
        row.columnconfigure(1, weight=1)
        row.rowconfigure(0, weight=1)
        self.chart_talk = BarChart(row, "Топ адресатов")
        self.chart_talk.grid(row=0, column=0, sticky="nsew", padx=(0, 3))
        self.chart_proto = DonutChart(row, "Протоколы")
        self.chart_proto.grid(row=0, column=1, sticky="nsew", padx=(3, 0))
        return f

    def _refresh_stats(self):
        s = self.stats
        self.stat_labels["pkts"].config(text=f"{s.total_pkts:,}".replace(",", " "))
        self.stat_labels["bytes"].config(text=human_size(s.total_bytes))
        self.stat_labels["hidden"].config(text=str(s.hidden_pkts), fg=WARN)
        up = int(s.uptime())
        self.stat_labels["uptime"].config(
            text=f"{up // 3600:02d}:{up % 3600 // 60:02d}:{up % 60:02d}")
        self.stat_labels["devs"].config(text=str(len(self.devices.rows())))
        self.chart_ts.set_series(s.series)
        self.chart_talk.set_data(s.top_talkers(10))
        self.chart_proto.set_data(s.proto_split())

    # ================================================================ статус-бар

    def _build_statusbar(self):
        sb = tk.Frame(self, bg=BG2, padx=8, pady=4)
        sb.pack(fill="x", side="bottom")
        self.status = self._lbl(sb, "готово — выбери интерфейс и нажми Старт",
                                bg=BG2, fg=DIM)
        self.status.pack(side="left")
        self.status_right = self._lbl(sb, "", bg=BG2, fg=DIM)
        self.status_right.pack(side="right")

    def _update_status(self):
        rx, tx, pps = self.stats.current()
        bits = [f"пакетов: {self.stats.total_pkts:,}".replace(",", " "),
                f"вход {human_size(rx)}/с",
                f"выход {human_size(tx)}/с",
                f"{pps} пак/с"]
        if self.capturing and self.current_iface:
            bits.insert(0, f" iface: {self.current_iface.get('label', '')}")
            bits.insert(1, "захват ВКЛ" if not self.paused else "ПАУЗА")
        self.status.config(text="   |   ".join(bits))
        mitm = ""
        if self.interceptor and self.interceptor.running:
            st = self.interceptor.status()
            mitm = (f"   |   🎯 перехват {st['target']}: "
                    f"↑{human_size(st['fwd_in'])} ↓{human_size(st['fwd_out'])}")
        self.status_right.config(text=mitm)
        self.hidden_badge.config(text=f"скрытых: {self.stats.hidden_pkts}")

    # ================================================================ тик

    def _tick(self):
        if self._closing:
            return
        self.stats.tick()
        self._update_status()

        if self._tab_visible(self.tab_stats):
            self._refresh_stats()
        if self._tab_visible(self.tab_conn) and \
                time.time() - self._last_conn_refresh > 2.0:
            self._refresh_connections()
        if self._tab_visible(self.tab_dev) and \
                time.time() - self._last_dev_refresh > 1.5:
            self._refresh_devices()
        if self.interceptor and self.interceptor.running:
            st = self.interceptor.status()
            self.mitm_status.config(
                text=f"включён: {st['target']}  переслано "
                     f"↑{human_size(st['fwd_in'])} ↓{human_size(st['fwd_out'])} "
                     f"(кадров {st['frames_in'] + st['frames_out']})", fg=OK)
        if self.capturing and not sniffer_alive(self.sniffer):
            self.stop_capture(error=True)
        self.after(self.TICK_MS, self._tick)

    # ================================================================ захват

    def toggle_capture(self):
        if self.capturing:
            self.stop_capture()
        else:
            self.start_capture()

    def start_capture(self):
        iface = self._selected_iface()
        if not iface:
            messagebox.showwarning("netwatch", "Выбери интерфейс")
            return
        bpf = self.bpf_var.get().strip()
        err = check_capture(iface["name"], bpf)
        if err:
            messagebox.showerror(
                "Захват недоступен",
                f"Интерфейс {iface['label']}:\n{err}\n\n"
                "Windows: поставь Npcap (галка WinPcap API-compatible) "
                "и запусти от администратора.\n"
                "Linux: libpcap + sudo.")
            return

        set_promisc(iface["name"], True)
        self.current_iface = iface
        self.is_loopback_iface = iface["kind"] == "loopback"
        self.local_ips = {"127.0.0.1", "::1", "localhost"}
        if iface["ip"] and iface["ip"] not in ("0.0.0.0", "-"):
            self.local_ips.add(iface["ip"])

        self.factory = PacketFactory(self.local_ips, self.beacon)
        self.devices.set_self(iface["ip"],
                              iface["mac"] if iface["mac"] not in ("-", "") else "")

        gw_ip, _ = find_gateway(iface["ip"], iface["name"])
        if gw_ip:
            self.devices.set_gateway(gw_ip, self.devices.gw_mac)

        try:
            self.sniffer = start_sniffer(iface["name"], self.on_packet,
                                         bpf=bpf, promisc=True)
        except Exception as e:
            messagebox.showerror("netwatch", f"Ошибка запуска снифера:\n{e}")
            self.sniffer = None
            return

        self.after(400, self._verify_sniffer)

        self.capturing = True
        self.start_btn.config(text="⏹  Стоп", bg="#4d1f1f")
        if not self._proc_thread or not self._proc_thread.is_alive():
            self._proc_stop.clear()
            self._proc_thread = threading.Thread(target=self._proc_map_loop,
                                                 daemon=True, name="procmap")
            self._proc_thread.start()

        # MAC шлюза в фоне
        if gw_ip and not self.devices.gw_mac:
            def gw_worker():
                mac = resolve_mac(iface["name"], gw_ip)
                if mac:
                    self.devices.set_gateway(gw_ip, mac)
            threading.Thread(target=gw_worker, daemon=True).start()

    def _verify_sniffer(self):
        if self.capturing and not sniffer_alive(self.sniffer):
            self.stop_capture(error=True)

    def stop_capture(self, error: bool = False):
        stop_sniffer(self.sniffer)
        self.sniffer = None
        was = self.capturing
        self.capturing = False
        self.start_btn.config(text="▶  Старт", bg="#1f4d2e")
        if error:
            messagebox.showerror(
                "Захват оборвался",
                "Сниффер не держится. Обычно это:\n"
                " • нет прав администратора\n"
                " • неверный BPF-фильтр\n"
                " • не установлен Npcap/libpcap")
        elif was:
            self.status.config(text="захват остановлен")

    def toggle_pause(self):
        self.paused = not self.paused
        self.pause_btn.config(text="▶ Продолжить" if self.paused else "⏸ Пауза")

    # ================================================================ пакеты (поток снифера)

    def on_packet(self, pkt):
        if self.factory is None or self._closing:
            return
        try:
            rec = self.factory.build(pkt, self.current_iface.get("name", ""),
                                     self.is_loopback_iface)
        except Exception:
            return
        if rec is None:
            return

        # DNS-кэш из прослушанных ответов
        if rec.dns_query and rec.dns_answers:
            self.dns_cache.observe(rec.dns_query.split(" ", 1)[0],
                                   rec.dns_answers, rec.remote)

        # ARP -> таблица устройств (MAC)
        if rec.proto == "ARP" and rec.raw is not None:
            try:
                from scapy.all import ARP as _ARP
                if rec.raw.haslayer(_ARP):
                    a = rec.raw[_ARP]
                    self.devices.observe_arp(a.psrc, a.hwsrc, rec.ts)
                    if int(a.op) == 2:
                        self.devices.observe_arp(a.pdst, a.hwdst, rec.ts)
            except Exception:
                pass

        # имя и гео — в фон, синхронно только из кэша
        self.dns_cache.resolve(rec.remote)
        self.geo.resolve(rec.remote)

        self.stats.add(rec)
        self.devices.observe_record(rec)

        # агрегат соединений
        if rec.remote and not rec.remote.startswith("127.") \
                and rec.direction in ("in", "out"):
            c = self.connections.get(rec.remote)
            if c is None:
                c = {"pkts": 0, "bytes": 0, "protos": set(), "ports": set(),
                     "hidden": 0, "first": rec.ts, "last": rec.ts}
                self.connections[rec.remote] = c
            c["pkts"] += 1
            c["bytes"] += rec.length
            c["protos"].add(rec.proto)
            port = rec.dport if rec.direction == "out" else rec.sport
            if port:
                c["ports"].add(port)
            if rec.hidden:
                c["hidden"] += 1
            c["last"] = rec.ts

        try:
            self.q.put_nowait(rec)
        except queue.Full:
            pass

    # ================================================================ экспорт

    def _ask_path(self, title, ext):
        return filedialog.asksaveasfilename(
            title=title, defaultextension=ext,
            filetypes=[(ext.upper().lstrip("."), f"*{ext}"), ("все", "*.*")])

    def export_pcap(self):
        if not self.records:
            messagebox.showinfo("netwatch", "Пакетов пока нет")
            return
        path = self._ask_path("Экспорт PCAP", ".pcap")
        if not path:
            return
        try:
            n = save_pcap(path, [r.raw for r in self.records if r.raw is not None])
            messagebox.showinfo("netwatch", f"Сохранено {n} пакетов")
        except Exception as e:
            messagebox.showerror("netwatch", f"Ошибка: {e}")

    def export_csv(self):
        if not self.records:
            messagebox.showinfo("netwatch", "Пакетов пока нет")
            return
        path = self._ask_path("Экспорт CSV", ".csv")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                w = csv.writer(f)
                w.writerow(["time", "no", "src", "sport", "dst", "dport",
                            "proto", "len", "ttl", "direction", "remote",
                            "dns", "sni", "http_host", "info", "hidden"])
                for r in self.records:
                    w.writerow([
                        datetime.fromtimestamp(r.ts).isoformat(), r.no,
                        r.src, r.sport, r.dst, r.dport, r.proto, r.length,
                        r.ttl, r.direction, r.remote, r.dns_query, r.sni,
                        r.http_host, r.info, " | ".join(r.hidden)])
            messagebox.showinfo("netwatch",
                                f"Сохранено {len(self.records)} записей")
        except Exception as e:
            messagebox.showerror("netwatch", f"Ошибка: {e}")

    def export_json(self):
        if not self.records:
            messagebox.showinfo("netwatch", "Пакетов пока нет")
            return
        path = self._ask_path("Экспорт JSON", ".json")
        if not path:
            return
        try:
            data = []
            for r in self.records:
                data.append({
                    "ts": r.ts, "no": r.no, "src": r.src, "sport": r.sport,
                    "dst": r.dst, "dport": r.dport, "proto": r.proto,
                    "len": r.length, "ttl": r.ttl, "dir": r.direction,
                    "remote": r.remote, "info": r.info,
                    "dns": r.dns_query, "dns_answers": r.dns_answers,
                    "sni": r.sni, "http_host": r.http_host,
                    "hidden": r.hidden, "flow": r.flow,
                })
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"iface": self.current_iface,
                           "packets": data}, f, ensure_ascii=False, indent=1)
            messagebox.showinfo("netwatch",
                                f"Сохранено {len(data)} записей")
        except Exception as e:
            messagebox.showerror("netwatch", f"Ошибка: {e}")

    # ================================================================ выход

    def on_close(self):
        if self._closing:
            return
        self._closing = True
        try:
            self.stop_intercept()
        except Exception:
            pass
        try:
            self.scanner.stop()
        except Exception:
            pass
        try:
            stop_sniffer(self.sniffer)
        except Exception:
            pass
        self._proc_stop.set()
        try:
            self.dns_cache.stop()
            self.geo.stop()
        except Exception:
            pass
        self.destroy()


def main():
    ap = argparse.ArgumentParser(
        description="netwatch — живой анализ сетевого трафика")
    ap.add_argument("--iface", help="имя/метка интерфейса для старта")
    ap.add_argument("--bpf", default="", help="BPF-фильтр при старте")
    ap.add_argument("--no-geo", action="store_true",
                    help="не ходить в ip-api.com")
    ap.add_argument("--max-rows", type=int, default=5000,
                    help="сколько пакетов держать в памяти")
    args = ap.parse_args()

    try:
        import scapy.all  # noqa
    except Exception as e:
        print(f"scapy не установлен: {e}\npip install -r requirements.txt",
              file=sys.stderr)
        sys.exit(1)

    app = NetWatch(args)
    app.mainloop()


if __name__ == "__main__":
    main()
