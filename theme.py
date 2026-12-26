"""
netwatch.theme — две палитры и переключение на лету.

dark  — обычная (то, что уже есть)
night — ночная: приглушённый фон и текст, светятся только аномалии

Как переключается:
  1. set_theme("night") -> возвращает старую палитру
  2. модули (charts, netwatch) обновляют свои глобальные цвета через sync
  3. remap(root, old, new) проходит по всем виджетам и перекрашивает
     те, чей цвет совпал со старой палитрой
  4. ttk-стили переключаются в приложении, графики перерисовываются
"""

from __future__ import annotations

PALETTES = {
    "dark": {
        "bg": "#14161b",
        "bg2": "#1b1e25",
        "grid": "#262a33",
        "text": "#e6e9ef",
        "dim": "#9aa1ad",
        "axis": "#7d8491",
        "rx": "#4fc3f7",
        "tx": "#ffb74d",
        "warn": "#e57373",
        "ok": "#81c784",
        "select": "#2f6fb0",
        "heading": "#222630",
        "btn": "#2a2f3a",
        "btn_active": "#333a49",
        "btn_go": "#1f4d2e",
        "btn_stop": "#4d1f1f",
        "btn_mitm": "#4d1f4d",
        "btn_scan": "#4d2a1f",
        "ioc": "#ff5252",
        "palette": ["#4fc3f7", "#ffb74d", "#81c784", "#e57373", "#ba68c8",
                    "#4dd0e1", "#fff176", "#a1887f", "#f06292"],
    },
    "night": {
        "bg": "#07080a",
        "bg2": "#0d0f13",
        "grid": "#15171c",
        "text": "#9ba1ab",
        "dim": "#565c66",
        "axis": "#444a54",
        "rx": "#1f5f78",
        "tx": "#7a5a24",
        "warn": "#d4674a",
        "ok": "#3f6b46",
        "select": "#17384f",
        "heading": "#101318",
        "btn": "#131519",
        "btn_active": "#1b1f26",
        "btn_go": "#12281c",
        "btn_stop": "#2c1313",
        "btn_mitm": "#2a1330",
        "btn_scan": "#2a1810",
        "ioc": "#ff6b4a",
        "palette": ["#2a6f8a", "#7a5f2e", "#4a6b4e", "#8a4a3a", "#6b4a7a",
                    "#3f7a80", "#7d7d4a", "#6b5a4a", "#8a4a63"],
    },
}

# живая палитра — по ней рисуют все графики и виджеты
P = dict(PALETTES["dark"])
ACTIVE = "dark"

_ATTRS = (
    "bg", "fg", "activebackground", "activeforeground", "insertbackground",
    "highlightbackground", "highlightcolor", "disabledforeground",
    "selectbackground", "selectforeground", "troughcolor",
)


def set_theme(name: str) -> dict:
    """Переключает палитру. Возвращает старую (для перекраски виджетов)."""
    global ACTIVE
    if name not in PALETTES or name == ACTIVE:
        return dict(P)
    old = dict(P)
    P.clear()
    P.update(PALETTES[name])
    ACTIVE = name
    return old


def remap(root, old: dict, new: dict) -> None:
    """Перекрашивает виджеты, чей цвет совпал со старой палитрой."""
    # старое значение -> новое (только строки-цвета)
    mapping = {}
    for k, v in old.items():
        if k == "palette" or not isinstance(v, str):
            continue
        nv = new.get(k)
        if isinstance(nv, str) and v.lower().startswith("#"):
            mapping[v.lower()] = nv
    if not mapping:
        return

    def walk(w):
        for a in _ATTRS:
            try:
                cur = w.cget(a)
            except Exception:
                continue
            if isinstance(cur, str) and cur and cur.lower() in mapping:
                try:
                    w.configure(**{a: mapping[cur.lower()]})
                except Exception:
                    pass
        for child in w.winfo_children():
            walk(child)

    walk(root)


def is_night() -> bool:
    return ACTIVE == "night"
