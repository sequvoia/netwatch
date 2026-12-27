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
from charts import (BarChart, ConnectionMap, DonutChart, HeatmapChart,
                    TimeSeriesChart, human_size)
from devices import DeviceInterceptor, DeviceTable, NetworkScanner, subnet_targets
from stats import StatsAggregator
import charts
import theme
from ioc import IocDB
from chains import DnsCache as ChainDnsCache
import ja3 as ja3mod
from arpwatch import ArpWatcher
from pcap import PcapRecorder, read_pcap
import report as reportmod
from services import ServiceDirectory
from alerts import AlertManager

import psutil

IS_WINDOWS = platform.system() == "Windows"
GRID = "#262a33"
WARN = "#e57373"
OK = "#81c784"

# цвета живут в theme.P — стартуем с тёмной, при переключении темы
# _toggle_theme пишет свежие значения прямо в globals() этого модуля
BG = theme.P["bg"]
BG2 = theme.P["bg2"]
DIM = theme.P["dim"]
TEXT = theme.P["text"]
PALETTE = list(theme.P["palette"])
RX_COLOR = theme.P["rx"]
TX_COLOR = theme.P["tx"]


def _fmt_dur(sec: float) -> str:
    sec = int(sec)
    if sec < 60:
        return f"{sec} с"
    if sec < 3600:
        return f"{sec // 60} мин"
    if sec < 86400:
        return f"{sec // 3600} ч {sec % 3600 // 60} мин"
    return f"{sec // 86400} дн"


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

        # --- аналитика нового уровня
        self.chain_cache = ChainDnsCache()          # DNS → IP для цепочек
        self.ioc_db = IocDB(enabled=True)           # abuse.ch в фоне
        self.arp_watcher = ArpWatcher()             # защита от ARP-спуфинга
        self.recorder = PcapRecorder(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "captures"),
            prefix="netwatch", max_mb=100, max_files=10)
        self.ja3_counts: dict = {}                  # ja3 -> встреч
        self.sni_counts: dict = {}                  # sni -> соединений
        self.sni_ip: dict = {}                      # sni -> первый ip
        self.ioc_counts: dict = {}                  # ip -> {n, feeds, host, last}
        self.hourly: dict = {}                      # хост -> [24] байт по часам
        self._last_new_refresh = 0.0
        self.night_var = tk.BooleanVar(value=False)

        # --- картa имён и алерты
        self.services = ServiceDirectory()
        self.alerts = AlertManager()
        self._known_devs: set = set()
        self._devs_seeded = False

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

        # карта имён — свой лёгкий сниффер сразу, даже без основного захвата
        try:
            di = default_iface()
            if di and di.get("name"):
                self.services.start(di["name"])
        except Exception:
            pass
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
                        selectbackground=theme.P["select"],
                        selectforeground="#ffffff",
                        font=("Segoe UI", 9))
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG2, foreground=TEXT,
                        padding=(16, 8))
        style.map("TNotebook.Tab",
                  background=[("selected", theme.P["btn_active"])],
                  foreground=[("selected", "#ffffff")])
        style.configure("Treeview", background=BG2, fieldbackground=BG2,
                        foreground=TEXT, rowheight=23, borderwidth=0)
        style.configure("Treeview.Heading", background=theme.P["heading"],
                        foreground=TEXT, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", theme.P["select"])])
        style.configure("TButton", background=BG2, foreground=TEXT, padding=(12, 5))
        style.map("TButton", background=[("active", theme.P["btn_active"])])
        style.configure("TEntry", fieldbackground=BG2, foreground=TEXT,
                        insertcolor=TEXT)
        style.configure("TCombobox", fieldbackground=BG2, foreground=TEXT,
                        arrowcolor=TEXT)
        style.configure("Horizontal.TProgressbar", troughcolor=BG2,
                        background=RX_COLOR)
        style.configure("TCheckbutton", background=BG, foreground=TEXT)
        self.option_add("*TCombobox*Listbox.background", BG2)
        self.option_add("*TCombobox*Listbox.foreground", TEXT)
        self.option_add("*TCombobox*Listbox.selectBackground", theme.P["select"])

    # ---------------------------------------------------------- тема: переключение

    def toggle_theme(self):
        """День ↔ ночь: палитра, ttk-стили, все виджеты, все графики."""
        target = "night" if theme.ACTIVE == "dark" else "dark"
        old = theme.set_theme(target)
        self.night_var.set(target == "night")

        # свежие цвета в globals() этого модуля — на них смотрят
        # все функции при следующем обращении к BG/TEXT/...
        g = globals()
        for name, key in (("BG", "bg"), ("BG2", "bg2"), ("GRID", "grid"),
                          ("TEXT", "text"), ("DIM", "dim"),
                          ("RX_COLOR", "rx"), ("TX_COLOR", "tx"),
                          ("WARN", "warn"), ("OK", "ok")):
            g[name] = theme.P[key]
        g["PALETTE"] = list(theme.P["palette"])

        theme.remap(self, old, theme.P)   # перекраска созданных виджетов
        charts.sync_theme()               # цвета графиков
        self._theme()                     # ttk-стили
        # форсируем перерисовку видимых графиков и вкладок
        self.after(50, self._force_redraw)

    def _force_redraw(self):
        try:
            if hasattr(self, "chart_ts"):
                self._refresh_stats()
            if hasattr(self, "map_chart"):
                self._refresh_map()
        except Exception:
            pass

    # ================================================================ настройки

    def open_settings(self):
        """Алерты: webhook вкл/выкл, URL, звук, громкость, типы событий."""
        win = getattr(self, "_settings_win", None)
        if win is not None and win.winfo_exists():
            win.lift()
            win.focus_force()
            return
        win = tk.Toplevel(self)
        win.title("Настройки — алерты")
        win.geometry("560x520")
        win.configure(bg=BG)
        win.transient(self)
        self._settings_win = win
        al = self.alerts

        box = tk.Frame(win, bg=BG, padx=16, pady=12)
        box.pack(fill="both", expand=True)

        # ---------------- webhook
        wh_frame = tk.LabelFrame(box, text=" Webhook ", bg=BG2, fg=TEXT,
                                 padx=10, pady=8)
        wh_frame.pack(fill="x", pady=(0, 10))
        wh_on = tk.BooleanVar(value=bool(al.cfg["webhook_enabled"]))
        ttk.Checkbutton(wh_frame, text="Отправлять алерты в чат",
                        variable=wh_on).pack(anchor="w")
        row = tk.Frame(wh_frame, bg=BG2)
        row.pack(fill="x", pady=(6, 0))
        tk.Label(row, text="URL:", bg=BG2, fg=DIM).pack(side="left")
        wh_url = tk.StringVar(value=al.cfg["webhook_url"])
        tk.Entry(row, textvariable=wh_url, width=52, bg=BG, fg=TEXT,
                 insertbackground=TEXT, relief="flat",
                 highlightthickness=1, highlightbackground=GRID
                 ).pack(side="left", padx=6, ipady=3, fill="x", expand=True)
        test_lbl = tk.Label(wh_frame, text="", bg=BG2, fg=OK)

        def do_test():
            al.cfg["webhook_url"] = wh_url.get().strip()
            test_lbl.config(text="отправляю...", fg=DIM)
            def work():
                res = al.test()
                self.after(0, lambda: test_lbl.config(
                    text=res, fg=OK if "ошиб" not in res else WARN))
            threading.Thread(target=work, daemon=True).start()

        tk.Button(row, text="Тест", command=do_test, bg=theme.P["btn"],
                  fg=TEXT, activebackground=theme.P["btn_active"],
                  relief="flat", padx=10).pack(side="left")
        test_lbl.pack(anchor="w", pady=(4, 0))

        # ---------------- звук
        snd_frame = tk.LabelFrame(box, text=" Звук в приложении ", bg=BG2,
                                  fg=TEXT, padx=10, pady=8)
        snd_frame.pack(fill="x", pady=(0, 10))
        snd_on = tk.BooleanVar(value=bool(al.cfg["sound_enabled"]))
        ttk.Checkbutton(snd_frame, text="Щёлкать при алерте",
                        variable=snd_on).pack(anchor="w")
        vol_row = tk.Frame(snd_frame, bg=BG2)
        vol_row.pack(fill="x", pady=(6, 0))
        tk.Label(vol_row, text="Громкость:", bg=BG2, fg=DIM).pack(side="left")
        vol_val = tk.IntVar(value=int(al.cfg["volume"]))
        vol_lbl = tk.Label(vol_row, text=f"{vol_val.get()}%",
                           bg=BG2, fg=TEXT, width=5)

        def vol_move(v):
            vol_lbl.config(text=f"{int(float(v))}%")

        vol_scale = tk.Scale(vol_row, from_=0, to=100,
                             orient=tk.HORIZONTAL, length=300,
                             variable=vol_val, showvalue=False,
                             bg=BG2, fg=TEXT, troughcolor=BG,
                             highlightthickness=0, command=vol_move)
        vol_scale.pack(side="left", padx=8, fill="x", expand=True)
        vol_lbl.pack(side="left")

        def vol_preview(_e=None):
            if snd_on.get():
                al.preview(vol_val.get())
        vol_scale.bind("<ButtonRelease-1>", vol_preview)

        tk.Button(snd_frame, text="♪ Проверить", command=lambda:
                  al.preview(vol_val.get()),
                  bg=theme.P["btn"], fg=TEXT,
                  activebackground=theme.P["btn_active"],
                  relief="flat", padx=10).pack(anchor="w", pady=(6, 0))

        # ---------------- события
        ev_frame = tk.LabelFrame(box, text=" О чём сообщать ", bg=BG2,
                                 fg=TEXT, padx=10, pady=8)
        ev_frame.pack(fill="x", pady=(0, 12))
        ev_vars = {}
        ev_rows = (
            ("new_device", "Новое устройство в сети"),
            ("ioc", "Совпадение с IOC-фидами"),
            ("arp", "ARP-атака / смена MAC шлюза"),
            ("hidden", "Скрытый/аномальный пакет"),
        )
        for key, title in ev_rows:
            var = tk.BooleanVar(value=bool(al.cfg["events"].get(key, False)))
            ev_vars[key] = var
            ttk.Checkbutton(ev_frame, text=title,
                            variable=var).pack(anchor="w", pady=1)

        # ---------------- кнопки
        btns = tk.Frame(box, bg=BG)
        btns.pack(fill="x")

        def save():
            al.cfg["webhook_enabled"] = bool(wh_on.get())
            al.cfg["webhook_url"] = wh_url.get().strip()
            al.cfg["sound_enabled"] = bool(snd_on.get())
            al.cfg["volume"] = int(vol_val.get())
            for k, v in ev_vars.items():
                al.cfg["events"][k] = bool(v.get())
            al.save()
            self.status.config(text="настройки алертов сохранены")
            win.destroy()

        tk.Button(btns, text="Сохранить", command=save,
                  bg=theme.P["btn_go"], fg=TEXT, relief="flat",
                  padx=16, pady=5).pack(side="right", padx=(8, 0))
        tk.Button(btns, text="Отмена", command=win.destroy,
                  bg=theme.P["btn"], fg=TEXT, relief="flat",
                  padx=16, pady=5).pack(side="right")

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
        m_file.add_command(label="Открыть PCAP/PCAPNG...", command=self.open_pcap_dialog)
        m_file.add_command(label="Запись с ротацией ⏺",
                           command=self.toggle_recording)
        m_file.add_separator()
        m_file.add_command(label="Отчёт HTML...", command=self.export_report_html)
        m_file.add_command(label="Отчёт PDF...", command=self.export_report_pdf)
        m_file.add_separator()
        m_file.add_command(label="Выход", command=self.on_close)
        mb.add_cascade(label="Файл", menu=m_file)

        m_view = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                         activebackground="#2f6fb0", activeforeground="#fff")
        m_view.add_checkbutton(label="Ночная тема",
                               variable=self.night_var,
                               command=self.toggle_theme)
        mb.add_cascade(label="Вид", menu=m_view)

        m_set = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                        activebackground="#2f6fb0", activeforeground="#fff")
        m_set.add_command(label="Алерты и webhook...", command=self.open_settings)
        mb.add_cascade(label="Настройки", menu=m_set)

        m_net = tk.Menu(mb, tearoff=0, bg=BG2, fg=TEXT,
                        activebackground="#2f6fb0", activeforeground="#fff")
        m_net.add_command(label="Обновить интерфейсы",
                          command=lambda: self._refresh_interfaces())
        m_net.add_command(label="Сканировать сеть", command=self.start_scan)
        m_net.add_command(label="Остановить скан", command=self.scanner.stop)
        m_net.add_separator()
        m_net.add_command(label="Обновить IOC-фиды",
                          command=lambda: self.ioc_db.refresh(
                              on_done=lambda: self.status.config(
                                  text="IOC-фиды обновлены")))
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

        self.rec_btn = self._btn(bar, "⏺ запись", self.toggle_recording,
                                 color="#4d1f4d")
        self.rec_btn.pack(side="left", padx=(8, 2))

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
        self.tab_map = self._build_map_tab()
        self.tab_svc = self._build_services_tab()
        self.tab_dev = self._build_dev_tab()
        self.tab_local = self._build_local_tab()
        self.tab_hidden = self._build_hidden_tab()
        self.tab_analytics = self._build_analytics_tab()
        self.tab_ioc = self._build_ioc_tab()
        self.tab_arp = self._build_arp_tab()
        self.tab_pcap = self._build_pcap_tab()
        self.tab_stats = self._build_stats_tab()

        self.nb.add(self.tab_live, text="  📡 Живой поток  ")
        self.nb.add(self.tab_conn, text="  🔗 Соединения  ")
        self.nb.add(self.tab_map, text="  🗺 Карта  ")
        self.nb.add(self.tab_svc, text="  🏷 Имена  ")
        self.nb.add(self.tab_dev, text="  📶 Устройства wifi  ")
        self.nb.add(self.tab_local, text="  🖥 Локалхост  ")
        self.nb.add(self.tab_hidden, text="  🔍 Скрытые пакеты  ")
        self.nb.add(self.tab_analytics, text="  📈 Аналитика  ")
        self.nb.add(self.tab_ioc, text="  🛡 IOC  ")
        self.nb.add(self.tab_arp, text="  ⚓ ARP-защита  ")
        self.nb.add(self.tab_pcap, text="  📁 Pcap  ")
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

    # ---------------------------------------------------------- карта

    def _build_map_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        self.map_chart = ConnectionMap(f, on_pick=self._map_pick)
        self.map_chart.pack(fill="both", expand=True, padx=6, pady=6)
        return f

    def _map_pick(self, node_id: str):
        """Клик по узлу карты — прыжок в живой поток с фильтром."""
        if not node_id:
            return
        self.search_var.set(node_id)
        self.nb.select(self.tab_live)

    # ---------------------------------------------------------- имена (mDNS)

    def _build_services_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(6, 0))
        self._btn(bar, "⟳ Очистить",
                  lambda: self.services._d.clear()).pack(side="left")
        self.svc_status = self._lbl(
            bar, "mDNS/Bonjour · SSDP/UPnP · NetBIOS — имена принтеров, "
                 "ТВ, колонок без DNS",
            bg=BG, fg=DIM)
        self.svc_status.pack(side="right")

        cols = ("ip", "name", "services", "mac", "source", "last")
        widths = (150, 260, 300, 150, 110, 96)
        wrap, self.svc_tree = self._make_tree(f, cols, widths, height=20)
        wrap.pack(fill="both", expand=True, padx=6, pady=6)
        self.svc_tree.bind("<Double-1>", self._svc_double)
        return f

    def _svc_double(self, _event):
        sel = self.svc_tree.selection()
        if not sel:
            return
        vals = self.svc_tree.item(sel[0], "values")
        if vals:
            self.search_var.set(vals[0])
            self.nb.select(self.tab_live)

    def _refresh_services(self):
        rows = self.services.rows()
        self.svc_status.config(text=self.services.stats())
        if len(self.svc_tree.get_children()) == len(rows):
            return
        self.svc_tree.delete(*self.svc_tree.get_children())
        for r in rows:
            self.svc_tree.insert("", "end", values=(
                r.ip,
                r.friendly or r.hostname or "—",
                ", ".join(sorted(r.services)) or "—",
                r.mac or "—",
                "+".join(sorted(r.sources)),
                datetime.fromtimestamp(r.last_seen).strftime("%H:%M:%S")))

    def _refresh_map(self):
        now = time.time()
        top = sorted(self.connections.items(),
                     key=lambda kv: kv[1]["bytes"], reverse=True)[:48]
        nodes = [{"id": "self", "label": self.current_iface.get("ip", "ты"),
                  "bytes": sum(c["bytes"] for _, c in top) or 1,
                  "kind": "self", "first": 0}]
        edges = []
        for ip, c in top:
            kind = "normal"
            if ip in self.ioc_counts:
                kind = "ioc"
            elif now - c["first"] < 60:
                kind = "new"
            name = (self.dns_cache.resolve(ip)
                    or self.services.resolve(ip) or ip)
            nodes.append({"id": ip, "label": name, "bytes": c["bytes"],
                          "kind": kind, "first": c["first"]})
            edges.append((ip, c["bytes"], "ioc" if kind == "ioc" else "normal"))
        self.map_chart.set_map(self.current_iface.get("ip", ""), nodes, edges)

    # ---------------------------------------------------------- аналитика

    def _build_analytics_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(6, 0))
        self._lbl(bar, "SNI/домены · JA3-отпечатки · цепочки DNS → IP → SNI",
                  bg=BG, fg=DIM).pack(side="left")
        self._btn(bar, "⟳ Очистить", self._clear_analytics).pack(side="right")

        paned = ttk.PanedWindow(f, orient=tk.HORIZONTAL)
        paned.pack(fill="both", expand=True, padx=6, pady=6)

        p1 = tk.Frame(paned, bg=BG)
        self._lbl(p1, "топ SNI", bg=BG, fg=DIM,
                  font=("Segoe UI", 9, "bold")).pack(anchor="w")
        w1, self.sni_tree = self._make_tree(
            p1, ("domain", "count"), (340, 90), height=20)
        w1.pack(fill="both", expand=True)
        paned.add(p1, weight=1)

        p2 = tk.Frame(paned, bg=BG)
        self._lbl(p2, "JA3 (клиент)", bg=BG, fg=DIM,
                  font=("Segoe UI", 9, "bold")).pack(anchor="w")
        w2, self.ja3_tree = self._make_tree(
            p2, ("ja3", "count"), (340, 90), height=20)
        w2.pack(fill="both", expand=True)
        paned.add(p2, weight=1)

        p3 = tk.Frame(paned, bg=BG)
        self._lbl(p3, "цепочки", bg=BG, fg=DIM,
                  font=("Segoe UI", 9, "bold")).pack(anchor="w")
        w3, self.chain_tree = self._make_tree(
            p3, ("dns", "ip", "sni", "count"), (220, 150, 240, 70), height=20)
        w3.pack(fill="both", expand=True)
        paned.add(p3, weight=1)

        # заголовок первого дерева — после создания (порядок pack)
        return f

    def _clear_analytics(self):
        self.sni_counts.clear()
        self.ja3_counts.clear()
        self.sni_ip.clear()
        for t in (self.sni_tree, self.ja3_tree, self.chain_tree):
            t.delete(*t.get_children())

    def _refresh_analytics(self):
        # SNI
        self.sni_tree.delete(*self.sni_tree.get_children())
        for host, n in sorted(self.sni_counts.items(),
                              key=lambda kv: kv[1], reverse=True)[:100]:
            self.sni_tree.insert("", "end", values=(host, n))
        # JA3
        self.ja3_tree.delete(*self.ja3_tree.get_children())
        for h, n in sorted(self.ja3_counts.items(),
                           key=lambda kv: kv[1], reverse=True)[:100]:
            self.ja3_tree.insert("", "end", values=(h, n))
        # цепочки: домен -> ip -> sni
        self.chain_tree.delete(*self.chain_tree.get_children())
        rows = []
        for sni, n in self.sni_counts.items():
            ip = self.sni_ip.get(sni, "")
            dns = self.chain_cache.resolve(ip) if ip else None
            rows.append((dns or "—", ip or "—", sni, n))
        rows.sort(key=lambda r: r[3], reverse=True)
        for r in rows[:100]:
            self.chain_tree.insert("", "end", values=r)

    # ---------------------------------------------------------- IOC

    def _build_ioc_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(6, 0))
        self._btn(bar, "⟳ Обновить фиды",
                  lambda: self.ioc_db.refresh(
                      on_done=lambda: self._refresh_ioc(force=True))
                  ).pack(side="left")
        self.ioc_status_lbl = self._lbl(bar, "фиды: …", bg=BG, fg=DIM)
        self.ioc_status_lbl.pack(side="left", padx=14)
        self._lbl(bar, "источник: abuse.ch (feodo, sslbl, threatfox, urlhaus)",
                  bg=BG, fg=DIM).pack(side="right")

        cols = ("ip", "feeds", "domain", "packets", "last")
        widths = (160, 200, 260, 90, 100)
        wrap, self.ioc_tree = self._make_tree(f, cols, widths, height=20)
        wrap.pack(fill="both", expand=True, padx=6, pady=6)
        return f

    def _refresh_ioc(self, force: bool = False):
        self.ioc_status_lbl.config(text=self.ioc_db.summary())
        if not force and time.time() - getattr(self, "_last_ioc_draw", 0) < 2:
            return
        self._last_ioc_draw = time.time()
        self.ioc_tree.delete(*self.ioc_tree.get_children())
        for ip, ic in sorted(self.ioc_counts.items(),
                             key=lambda kv: kv[1]["n"], reverse=True)[:300]:
            self.ioc_tree.insert("", "end", values=(
                ip, ",".join(sorted(ic["feeds"])), ic.get("host", "—"),
                ic["n"],
                datetime.fromtimestamp(ic.get("last", 0)).strftime("%H:%M:%S")))

    # ---------------------------------------------------------- ARP-защита

    def _build_arp_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(6, 0))
        self.arp_gw_lbl = self._lbl(bar, "шлюз: неизвестен", bg=BG, fg=DIM)
        self.arp_gw_lbl.pack(side="left")
        self.gw_mac_var = tk.StringVar()
        gw_entry = tk.Entry(bar, textvariable=self.gw_mac_var, width=18,
                            bg=BG2, fg=TEXT, insertbackground=TEXT,
                            relief="flat", highlightthickness=1,
                            highlightbackground=GRID)
        gw_entry.pack(side="left", padx=8, ipady=3)
        self._btn(bar, "Запомнить MAC шлюза",
                  lambda: self._confirm_gateway()).pack(side="left", padx=2)
        self._btn(bar, "⟳ Очистить",
                  lambda: self.arp_tree.delete(*self.arp_tree.get_children())
                  ).pack(side="right")
        self._lbl(bar, "детект: смена MAC шлюза, конфликт MAC за IP, "
                       "unsolicited-реплай, ARP-свип",
                  bg=BG, fg=DIM).pack(side="right", padx=12)

        cols = ("time", "level", "kind", "event")
        widths = (96, 80, 130, 760)
        wrap, self.arp_tree = self._make_tree(f, cols, widths, height=20)
        wrap.pack(fill="both", expand=True, padx=6, pady=6)
        self.arp_tree.tag_configure("crit", foreground="#ff5252")
        self.arp_tree.tag_configure("warn", foreground="#ffb74d")
        self.arp_tree.tag_configure("info", foreground="#4fc3f7")
        return f

    def _confirm_gateway(self):
        mac = self.gw_mac_var.get().strip().lower()
        if not mac:
            mac = self.arp_watcher.gateway_mac
        if not mac:
            messagebox.showinfo("netwatch", "MAC пока неизвестен — "
                                            "дождись ARP-трафика шлюза")
            return
        self.arp_watcher.mark_gateway(mac)
        if self.devices.gw_ip:
            self.devices.set_gateway(self.devices.gw_ip, mac)
        self.status.config(text=f"MAC шлюза подтверждён: {mac}")

    def _refresh_arp(self):
        aw = self.arp_watcher
        gw_ip = aw.gateway_ip or self.devices.gw_ip
        gw_mac = aw.gateway_mac or self.devices.gw_mac
        self.arp_gw_lbl.config(
            text=f"шлюз: {gw_ip or '—'}  mac: {gw_mac or '—'}")
        if not self.gw_mac_var.get() and gw_mac:
            self.gw_mac_var.set(gw_mac)
        # добираем события — в дереве держим последние 300
        have = self.arp_tree.get_children()
        events = aw.events
        if len(have) != len(events):
            self.arp_tree.delete(*self.arp_tree.get_children())
            for ev in events[-300:]:
                self.arp_tree.insert(
                    "", "end", values=(
                        datetime.fromtimestamp(ev.ts).strftime("%H:%M:%S"),
                        ev.severity.upper(), ev.kind, ev.message),
                    tags=(ev.severity,))

    # ---------------------------------------------------------- pcap

    def _build_pcap_tab(self):
        f = tk.Frame(self.nb, bg=BG)
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(6, 0))
        self._btn(bar, "📂 Открыть файл...", self.open_pcap_dialog
                  ).pack(side="left")
        self._btn(bar, "⟳ Список записей", self._refresh_pcap_list
                  ).pack(side="left", padx=6)
        self.pcap_info = self._lbl(bar, "", bg=BG, fg=DIM)
        self.pcap_info.pack(side="right")

        self.pcap_progress = ttk.Progressbar(f, mode="determinate", length=200)
        self.pcap_progress.pack(fill="x", padx=6, pady=(4, 0))

        paned = ttk.PanedWindow(f, orient=tk.VERTICAL)
        paned.pack(fill="both", expand=True, padx=6, pady=6)

        top = tk.Frame(paned, bg=BG)
        w, self.pcap_files_tree = self._make_tree(
            top, ("file", "size", "modified"), (420, 110, 180), height=8)
        w.pack(fill="both", expand=True)
        self.pcap_files_tree.bind("<Double-1>", self._pcap_file_double)

        bottom = tk.Frame(paned, bg=BG)
        w2, self.pcap_tree = self._make_tree(
            bottom, ("time", "src", "dst", "proto", "dport", "len",
                     "sni", "info"),
            (96, 150, 150, 66, 66, 70, 220, 380), height=14)
        w2.pack(fill="both", expand=True)

        paned.add(top, weight=1)
        paned.add(bottom, weight=3)
        self.after(300, self._refresh_pcap_list)
        return f

    def _refresh_pcap_list(self):
        self.pcap_files_tree.delete(*self.pcap_files_tree.get_children())
        for path, size, mtime in self.recorder.list_files():
            self.pcap_files_tree.insert("", "end", values=(
                os.path.basename(path), human_size(size),
                datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")))

    def _pcap_file_double(self, _event):
        sel = self.pcap_files_tree.selection()
        if not sel:
            return
        name = self.pcap_files_tree.item(sel[0], "values")[0]
        self._load_pcap(os.path.join(self.recorder.out_dir, name))

    def open_pcap_dialog(self):
        path = filedialog.askopenfilename(
            title="Открыть PCAP",
            filetypes=[("pcap", "*.pcap *.pcapng"), ("все", "*.*")])
        if path:
            self._load_pcap(path)

    def _load_pcap(self, path: str):
        """Чтение файла в фоне с прогрессом, разбор в дерево."""
        self.pcap_info.config(text=f"читаю {os.path.basename(path)}...")
        self.pcap_progress.configure(mode="indeterminate")
        self.pcap_progress.start(12)
        self.nb.select(self.tab_pcap)

        def work():
            try:
                infos = read_pcap(path)
            except Exception as e:
                self.after(0, lambda: self._pcap_done(str(e), []))
                return
            self.after(0, lambda: self._pcap_done("", infos))

        threading.Thread(target=work, daemon=True, name="pcap-read").start()

    def _pcap_done(self, err: str, infos):
        self.pcap_progress.stop()
        self.pcap_progress.configure(mode="determinate")
        if err:
            self.pcap_info.config(text=f"ошибка: {err}")
            messagebox.showerror("netwatch", err)
            return
        total_bytes = sum(r.length for r in infos)
        hidden_n = sum(1 for r in infos if r.hidden)
        sni_n = sum(1 for r in infos if r.sni)
        self.pcap_info.config(
            text=f"{len(infos)} пакетов · {human_size(total_bytes)} · "
                 f"скрытых {hidden_n} · sni {sni_n}")
        self.pcap_tree.delete(*self.pcap_tree.get_children())
        for r in infos[:5000]:
            self.pcap_tree.insert("", "end", values=(
                r.time_str, r.src, r.dst, r.proto, r.dport or "—",
                r.length, r.sni or "—",
                (r.info or "") + ((" | " + "; ".join(r.hidden))
                                  if r.hidden else "")))
        self._refresh_pcap_list()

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

        self.chart_heat = HeatmapChart(
            f, "Кто шумит в какой час (байт за час, лог-шкала)")
        self.chart_heat.pack(fill="x", padx=6, pady=(0, 6))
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
        # heatmap: топ-10 хостов по сумме за сутки (массивы 24ч как есть)
        totals = sorted(((h, v) for h, v in self.hourly.items() if sum(v) > 0),
                        key=lambda kv: sum(kv[1]), reverse=True)[:10]
        self.chart_heat.set_data(totals)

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
        if self.recorder.active:
            bits.append(f"⏺ {human_size(self.recorder.bytes_written)}")
        svc_n = self.services.count()
        if svc_n:
            bits.append(f"служб: {svc_n}")
        self.status.config(text="   |   ".join(bits))
        mitm = ""
        if self.interceptor and self.interceptor.running:
            st = self.interceptor.status()
            mitm = (f"   |   🎯 перехват {st['target']}: "
                    f"↑{human_size(st['fwd_in'])} ↓{human_size(st['fwd_out'])}")
        arp_ind, arp_msg = self.arp_watcher.status()
        if arp_ind == "crit":
            mitm += f"   |   ⚓ {arp_msg[:90]}"
        elif arp_ind == "warn":
            mitm += f"   |   ⚓ {arp_msg[:90]}"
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
        if time.time() - self._last_new_refresh > 2.0:
            self._last_new_refresh = time.time()
            if self._tab_visible(self.tab_map):
                self._refresh_map()
            if self._tab_visible(self.tab_svc):
                self._refresh_services()
            if self._tab_visible(self.tab_analytics):
                self._refresh_analytics()
            if self._tab_visible(self.tab_ioc):
                self._refresh_ioc()
            if self._tab_visible(self.tab_arp):
                self._refresh_arp()
        # новые устройства: первая порция — без алертов (иначе шквал
        # при старте/скане), дальше — пачкой с кулдауном
        cur_devs = {d.ip for d in self.devices.rows()
                    if d.kind != "self" and d.ip}
        if not self._devs_seeded:
            self._devs_seeded = True
            self._known_devs = cur_devs
        else:
            new = cur_devs - self._known_devs
            if new:
                names = []
                for ip in sorted(new)[:6]:
                    row = next((d for d in self.devices.rows()
                                if d.ip == ip), None)
                    nm = (row.vendor or row.hostname) if row else ""
                    names.append(f"{ip} ({nm})" if nm else ip)
                self.alerts.notify(
                    "new_device",
                    f"{len(new)} шт: " + ", ".join(names))
                self._known_devs |= new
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
        # карта имён — на тот же интерфейс
        try:
            self.services.start(iface["name"])
        except Exception:
            pass
        self.local_ips = {"127.0.0.1", "::1", "localhost"}
        if iface["ip"] and iface["ip"] not in ("0.0.0.0", "-"):
            self.local_ips.add(iface["ip"])

        self.factory = PacketFactory(self.local_ips, self.beacon)
        self.devices.set_self(iface["ip"],
                              iface["mac"] if iface["mac"] not in ("-", "") else "")

        gw_ip, _ = find_gateway(iface["ip"], iface["name"])
        if gw_ip:
            self.devices.set_gateway(gw_ip, self.devices.gw_mac)
            self.arp_watcher.gateway_ip = gw_ip
            if self.devices.gw_mac:
                self.arp_watcher.gateway_mac = self.devices.gw_mac.lower()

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
                    self.arp_watcher.gateway_ip = gw_ip
                    self.arp_watcher.gateway_mac = mac.lower()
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

        # ротационная запись на диск (если включена)
        if self.recorder.active:
            try:
                self.recorder.write(pkt)
            except Exception:
                pass

        # DNS-кэш из прослушанных ответов
        if rec.dns_query and rec.dns_answers:
            q = rec.dns_query.split(" ", 1)[0]
            self.dns_cache.observe(q, rec.dns_answers, rec.remote)
            for a in rec.dns_answers:
                if a and a.replace(".", "").isdigit():
                    self.chain_cache.add(q, a, rec.ts)

        # ARP -> таблица устройств (MAC) + сторож спуфинга
        if rec.proto == "ARP" and rec.raw is not None:
            try:
                from scapy.all import ARP as _ARP
                if rec.raw.haslayer(_ARP):
                    a = rec.raw[_ARP]
                    self.devices.observe_arp(a.psrc, a.hwsrc, rec.ts)
                    if int(a.op) == 2:
                        self.devices.observe_arp(a.pdst, a.hwdst, rec.ts)
                    ev = self.arp_watcher.observe(
                        a.hwsrc, a.psrc, a.pdst,
                        "who-has" if int(a.op) == 1 else "is-at", rec.ts)
                    if ev and ev.severity == "crit":
                        self.alerts.notify("arp", ev.message)
            except Exception:
                pass

        # карта имён: mDNS/SSDP/NBNS из основного потока
        # (собственный сниффер службы уже слушает, тут дедуп по IP)
        if rec.proto == "UDP" and rec.raw is not None:
            try:
                self.services.feed(rec.raw, rec.ts)
            except Exception:
                pass

        # IOC-сверка с фидами abuse.ch
        if rec.remote:
            first = rec.remote not in self.ioc_counts
            self._ioc_check(rec.remote, rec)
            if first and rec.remote in self.ioc_counts:
                ic = self.ioc_counts[rec.remote]
                self.alerts.notify(
                    "ioc", f"{rec.remote} [{','.join(sorted(ic['feeds']))}]"
                           + (f" {ic['host']}" if ic.get("host") else ""))
        if rec.sni:
            self._ioc_check_host(rec.sni, rec)

        # JA3-отпечаток ClientHello
        if rec.proto == "TCP" and rec.raw is not None:
            try:
                from scapy.layers.inet import TCP as _TCP
                if rec.raw.haslayer(_TCP):
                    pl = bytes(rec.raw[_TCP].payload)
                    if len(pl) > 6 and pl[0] == 0x16:
                        h = ja3mod.ja3_client(pl)
                        if h:
                            self.ja3_counts[h] = \
                                self.ja3_counts.get(h, 0) + 1
                            try:
                                rec.ja3 = h
                            except Exception:
                                pass
            except Exception:
                pass

        # SNI-счётчик + цепочка DNS -> IP
        if rec.sni:
            self.sni_counts[rec.sni] = self.sni_counts.get(rec.sni, 0) + 1
            self.sni_ip.setdefault(rec.sni, rec.remote or rec.dst)

        # heatmap: байты по часам суток на хост
        host = rec.remote or (rec.dst if rec.direction == "in" else "")
        if host and not host.startswith("127."):
            arr = self.hourly.get(host)
            if arr is None:
                if len(self.hourly) > 400:
                    # вытесняем самых тихих
                    dead = sorted(self.hourly.items(),
                                  key=lambda kv: sum(kv[1]))[:50]
                    for k, _v in dead:
                        self.hourly.pop(k, None)
                arr = [0] * 24
                self.hourly[host] = arr
            arr[datetime.fromtimestamp(rec.ts).hour % 24] += rec.length

        # имя и гео — в фон, синхронно только из кэша
        self.dns_cache.resolve(rec.remote)
        self.geo.resolve(rec.remote)

        if rec.hidden:
            self.alerts.notify(
                "hidden", f"{rec.hidden[0]} ({rec.src} → {rec.dst})")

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

    # ---------------------------------------------------------- IOC-сверка

    def _ioc_track(self, key: str, feeds, rec, host: str = "") -> None:
        ic = self.ioc_counts.get(key)
        if ic is None:
            ic = {"n": 0, "feeds": set(), "host": "", "last": 0.0}
            self.ioc_counts[key] = ic
        ic["n"] += 1
        ic["feeds"].update(feeds)
        ic["last"] = rec.ts
        if host and not ic["host"]:
            ic["host"] = host

    def _ioc_check(self, ip: str, rec) -> None:
        hits = self.ioc_db.lookup_ip(ip)
        if not hits:
            return
        self._ioc_track(ip, hits, rec,
                        self.dns_cache.resolve(ip) or "")
        if not any(h.startswith("IOC:") for h in rec.hidden):
            rec.hidden.append("IOC: " + ",".join(sorted(hits)))

    def _ioc_check_host(self, host: str, rec) -> None:
        hits = self.ioc_db.lookup_host(host)
        if not hits:
            return
        if rec.remote:
            self._ioc_track(rec.remote, hits, rec, host)
        elif rec.dst:
            self._ioc_track(rec.dst, hits, rec, host)
        if not any(h.startswith("IOC-домен") for h in rec.hidden):
            rec.hidden.append(f"IOC-домен: {host} ({','.join(sorted(hits))})")

    # ================================================================ запись и отчёты

    def toggle_recording(self):
        if self.recorder.active:
            self.recorder.stop()
            self.rec_btn.config(text="⏺ запись", bg="#4d1f4d")
            self.status.config(
                text=f"запись остановлена: {os.path.basename(self.recorder.path)}"
                     f" ({human_size(self.recorder.bytes_written)})")
            self._refresh_pcap_list()
        else:
            path = self.recorder.start()
            self.rec_btn.config(text="⏹ стоп-запись", bg="#4d1f1f")
            self.status.config(
                text=f"⏺ запись с ротацией 100 МБ: {os.path.basename(path)}")
            self._refresh_pcap_list()

    def _report_dict(self) -> dict:
        now = time.time()
        s = self.stats
        started = now - s.uptime()

        top = sorted(self.connections.items(),
                     key=lambda kv: kv[1]["bytes"], reverse=True)[:15]
        top_talkers = [(ip, self.dns_cache.resolve(ip) or "—",
                        c["bytes"], c["pkts"]) for ip, c in top]

        hidden_rows = []
        for r in self.records:
            for h in r.hidden:
                sev = "crit" if h.startswith("IOC") else "warn"
                hidden_rows.append((sev, h, r.src, r.dst, r.ts))
        hidden_rows = hidden_rows[-120:]

        ioc_hits = [(ip, sorted(ic["feeds"]), ic.get("host") or "—", ic["n"])
                    for ip, ic in sorted(self.ioc_counts.items(),
                                         key=lambda kv: kv[1]["n"],
                                         reverse=True)]

        sni_top = sorted(self.sni_counts.items(),
                         key=lambda kv: kv[1], reverse=True)[:40]
        chains = []
        for sni, n in sni_top:
            ip = self.sni_ip.get(sni, "")
            dns = self.chain_cache.resolve(ip) if ip else None
            chains.append((dns or "—", ip or "—", sni, n))

        ja3_top = [(h, "—", n) for h, n in sorted(
            self.ja3_counts.items(), key=lambda kv: kv[1], reverse=True)[:40]]

        new_devices = [(d.ip, d.mac, d.vendor or "—", d.first_seen)
                       for d in self.devices.rows()
                       if d.kind != "self" and d.first_seen
                       and now - d.first_seen < 3600]

        arpa_events = [(e.severity, e.kind, e.message, e.ts)
                       for e in self.arp_watcher.recent(80)]

        rx = sum(v[0] for v in s.ip_bytes.values())
        tx = sum(v[1] for v in s.ip_bytes.values())
        peak_pps = max((b[3] for b in s.series), default=0)
        peak_bps = max((b[1] + b[2] for b in s.series), default=0)

        range_label = ("последние " + _fmt_dur(s.uptime())) if s.uptime() < 86400 \
            else "текущая сессия"
        return {
            "generated": now,
            "started": started,
            "duration": s.uptime(),
            "range_label": range_label,
            "source": (self.current_iface.get("label", "live")
                       if self.current_iface else "live"),
            "totals": {"packets": s.total_pkts, "bytes": s.total_bytes,
                       "rx": rx, "tx": tx,
                       "peak_pps": peak_pps, "peak_bps": peak_bps},
            "top_talkers": top_talkers,
            "protocols": s.proto_split(),
            "hidden": hidden_rows,
            "ioc_hits": ioc_hits,
            "chains": chains,
            "sni_top": sni_top,
            "ja3_top": ja3_top,
            "new_devices": new_devices,
            "arpa_events": arpa_events,
        }

    def export_report_html(self):
        if not self.records:
            messagebox.showinfo("netwatch", "Пакетов пока нет — включи захват")
            return
        path = filedialog.asksaveasfilename(
            title="Отчёт HTML", defaultextension=".html",
            filetypes=[("HTML", "*.html"), ("все", "*.*")])
        if not path:
            return
        try:
            reportmod.save_html(self._report_dict(), path)
            self.status.config(text=f"отчёт сохранён: {path}")
            try:
                os.startfile(path)
            except Exception:
                pass
        except Exception as e:
            messagebox.showerror("netwatch", f"Ошибка отчёта: {e}")

    def export_report_pdf(self):
        """Страница-сводка на Canvas -> PostScript -> Ghostscript -> PDF."""
        if not self.records:
            messagebox.showinfo("netwatch", "Пакетов пока нет — включи захват")
            return
        path = filedialog.asksaveasfilename(
            title="Отчёт PDF", defaultextension=".pdf",
            filetypes=[("PDF", "*.pdf"), ("все", "*.*")])
        if not path:
            return
        rep = self._report_dict()

        page = tk.Canvas(width=860, height=1120, bg="#0d0f13",
                         highlightthickness=0)
        y = 36

        def line(text, size=11, color="#9ba1ab", gap=18, bold=False):
            nonlocal y
            page.create_text(40, y, anchor="w", text=text,
                             fill=color,
                             font=("Consolas", size, "bold" if bold else "normal"))
            y += gap

        t = rep["totals"]
        line(f"netwatch — отчёт за {rep['range_label']}", 18, "#e6e9ef", 26, True)
        line(f"источник: {rep['source']} · сформирован "
             f"{datetime.fromtimestamp(rep['generated']):%Y-%m-%d %H:%M:%S}",
             10, "#565c66", 24)
        line(f"пакетов {t['packets']:,} · байт {human_size(t['bytes'])} · "
             f"RX {human_size(t['rx'])} · TX {human_size(t['tx'])} · "
             f"пик {t['peak_pps']} п/с".replace(",", " "),
             12, "#4fc3f7", 26, True)

        def section(title):
            nonlocal y
            y += 10
            line(title.upper(), 11, "#4fc3f7", 20, True)

        if rep["top_talkers"]:
            section("топ говоруны")
            for ip, name, b, n in rep["top_talkers"]:
                line(f"  {ip:<16} {name[:28]:<28} {human_size(b):>10}  {n} пак",
                     10)
                y += 2
        if rep["protocols"]:
            section("протоколы")
            total = sum(v for _, v in rep["protocols"]) or 1
            for p, n in rep["protocols"]:
                line(f"  {p:<10} {n:>8} пак  {100.0*n/total:5.1f}%", 10)
        if rep["hidden"]:
            section("скрытый / подозрительный трафик")
            for sev, msg, src, dst, ts in rep["hidden"][-25:]:
                col = "#ff5252" if sev == "crit" else "#ffb74d"
                line(f"  [{sev.upper():4}] {msg[:95]}", 10, col)
                line(f"          {src} → {dst}  "
                     f"{datetime.fromtimestamp(ts):%H:%M:%S}", 9, "#565c66")
                y += 2
        if rep["ioc_hits"]:
            section("ioc-совпадения")
            for ip, feeds, host, n in rep["ioc_hits"][:25]:
                line(f"  {ip:<16} {','.join(feeds):<24} {host[:30]:<30} {n}",
                     10, "#ff5252")
        if rep["chains"]:
            section("цепочки dns → ip → sni")
            for d, ip, sni, n in rep["chains"][:25]:
                line(f"  {d[:34]:<34} {ip:<16} {sni[:34]:<34} {n}", 9)
        if rep["arpa_events"]:
            section("arp-защита")
            for sev, kind, msg, ts in rep["arpa_events"][-15:]:
                col = "#ff5252" if sev == "crit" else \
                      ("#ffb74d" if sev == "warn" else "#4fc3f7")
                line(f"  [{sev.upper():4}] {datetime.fromtimestamp(ts):%H:%M:%S}"
                     f"  {msg[:90]}", 9, col)

        page.update()
        ok, msg = reportmod.widget_to_pdf(page, path)
        page.destroy()
        if not ok:
            messagebox.showerror("netwatch", f"PDF не собрался:\n{msg}")
            return
        self.status.config(text=f"PDF сохранён: {msg}")
        try:
            os.startfile(msg)
        except Exception:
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
        try:
            self.recorder.stop()
        except Exception:
            pass
        try:
            self.ioc_db.stop()
        except Exception:
            pass
        try:
            self.services.stop()
        except Exception:
            pass
        try:
            self.alerts.save()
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
