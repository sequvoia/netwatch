"""
netwatch.report — HTML- и PDF-отчёт по кнопке.

HTML — самостоятельный файл со встроенными CSS (тёмная тема), открывается
в браузере, ничего не тянет извне.

PDF — генерируется через tkinter, печатается в PostScript (встроенная
канва Tk) и конвертируется, если стоит Ghostscript (gswin64c/gswin32c).
Если Ghostscript нет — HTML всегда доступен, PDF пишет причину.
"""

from __future__ import annotations

import datetime as _dt
import html
import os
import shutil
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from charts import human_size


def _esc(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def build_html(report: dict) -> str:
    """
    report — то, что собирает netwatch.build_report():
      started, duration, totals, series(сжатый), top_talkers,
      protocols, hidden, new_devices, arpa_events, ioc_hits,
      sni_top, ja3_top, host_rows
    """
    t = report["totals"]
    rows_parts: List[str] = []

    def sec(title: str, body: str) -> None:
        rows_parts.append(f"<section><h2>{_esc(title)}</h2>{body}</section>")

    # сводка
    cards = [
        ("Пакетов", f"{t['packets']:,}".replace(",", " ")),
        ("Байт", human_size(t["bytes"])),
        ("RX", human_size(t["rx"])),
        ("TX", human_size(t["tx"])),
        ("Пики", f"{t['peak_pps']} п/с, {human_size(t['peak_bps'])}/с"),
        ("Длительность", f"{report['duration']:.0f} с"),
    ]
    card_html = "".join(
        f'<div class="card"><div class="k">{_esc(k)}</div>'
        f'<div class="v">{_esc(v)}</div></div>' for k, v in cards)
    sec("Сводка", f'<div class="cards">{card_html}</div>')

    # топ говоруны
    if report["top_talkers"]:
        rows = "".join(
            f"<tr><td>{_esc(ip)}</td><td>{_esc(name)}</td>"
            f"<td class='num'>{human_size(b)}</td>"
            f"<td class='num'>{n}</td></tr>"
            for ip, name, b, n in report["top_talkers"])
        sec("Топ говоруны",
            "<table><tr><th>IP</th><th>Имя</th><th>Байт</th>"
            "<th>Пакетов</th></tr>" + rows + "</table>")

    # протоколы
    if report["protocols"]:
        total = sum(v for _, v in report["protocols"]) or 1
        rows = "".join(
            f"<tr><td>{_esc(p)}</td><td class='num'>{n}</td>"
            f"<td class='num'>{100.0*n/total:.1f}%</td></tr>"
            for p, n in report["protocols"])
        sec("Протоколы",
            "<table><tr><th>Протокол</th><th>Пакетов</th>"
            "<th>Доля</th></tr>" + rows + "</table>")

    # скрытый трафик
    if report["hidden"]:
        rows = "".join(
            f"<tr><td class='sev {_esc(sev)}'>{_esc(sev.upper())}</td>"
            f"<td>{_esc(msg)}</td><td>{_esc(src)} → {_esc(dst)}</td>"
            f"<td>{_fmt_ts(ts)}</td></tr>"
            for sev, msg, src, dst, ts in report["hidden"])
        sec("Скрытый / подозрительный трафик",
            "<table><tr><th>Уровень</th><th>Причина</th>"
            "<th>Маршрут</th><th>Время</th></tr>" + rows + "</table>")

    # IOC
    if report["ioc_hits"]:
        rows = "".join(
            f"<tr><td>{_esc(ip)}</td><td>{_esc(', '.join(feeds))}</td>"
            f"<td>{_esc(host)}</td><td class='num'>{n}</td></tr>"
            for ip, feeds, host, n in report["ioc_hits"])
        sec("IOC-совпадения (abuse.ch)",
            "<table><tr><th>IP</th><th>Фиды</th><th>Домен</th>"
            "<th>Пакетов</th></tr>" + rows + "</table>")

    # цепочки DNS → IP → SNI
    if report.get("chains"):
        rows = "".join(
            f"<tr><td>{_esc(d)}</td><td>{_esc(ip)}</td>"
            f"<td>{_esc(sni)}</td><td class='num'>{n}</td></tr>"
            for d, ip, sni, n in report["chains"])
        sec("Цепочки DNS → IP → SNI",
            "<table><tr><th>Домен</th><th>IP</th><th>SNI</th>"
            "<th>Пакетов</th></tr>" + rows + "</table>")

    # SNI
    if report.get("sni_top"):
        rows = "".join(
            f"<tr><td>{_esc(h)}</td><td class='num'>{n}</td></tr>"
            for h, n in report["sni_top"])
        sec("Топ SNI/домены",
            "<table><tr><th>Домен</th><th>Соединений</th></tr>"
            + rows + "</table>")

    # JA3
    if report.get("ja3_top"):
        rows = "".join(
            f"<tr><td class='mono'>{_esc(h[:16])}…</td>"
            f"<td>{_esc(name)}</td><td class='num'>{n}</td></tr>"
            for h, name, n in report["ja3_top"])
        sec("JA3-отпечатки",
            "<table><tr><th>Хэш</th><th>Известный клиент</th>"
            "<th>Встреч</th></tr>" + rows + "</table>")

    # устройства
    if report.get("new_devices"):
        rows = "".join(
            f"<tr><td>{_esc(ip)}</td><td class='mono'>{_esc(mac)}</td>"
            f"<td>{_esc(name)}</td><td>{_fmt_ts(ts)}</td></tr>"
            for ip, mac, name, ts in report["new_devices"])
        sec("Новые устройства",
            "<table><tr><th>IP</th><th>MAC</th><th>Производитель</th>"
            "<th>Время</th></tr>" + rows + "</table>")

    # ARP-события
    if report.get("arpa_events"):
        rows = "".join(
            f"<tr><td class='sev {_esc(sev)}'>{_esc(sev.upper())}</td>"
            f"<td>{_esc(kind)}</td><td>{_esc(msg)}</td>"
            f"<td>{_fmt_ts(ts)}</td></tr>"
            for sev, kind, msg, ts in report["arpa_events"])
        sec("ARP-защита",
            "<table><tr><th>Уровень</th><th>Тип</th><th>Событие</th>"
            "<th>Время</th></tr>" + rows + "</table>")

    body = "\n".join(rows_parts) or "<p>Данных за период нет.</p>"
    title = f"netwatch — отчёт за {_esc(report['range_label'])}"
    return f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<title>{title}</title>
<style>
  body {{ background:#0d0f13; color:#9ba1ab; font:14px/1.5 Consolas,monospace;
         margin:0; padding:32px; }}
  h1 {{ color:#e6e9ef; font:600 22px 'Segoe UI',sans-serif; margin:0 0 4px; }}
  .sub {{ color:#565c66; margin-bottom:28px; }}
  h2 {{ color:#4fc3f7; font:600 14px 'Segoe UI',sans-serif;
        text-transform:uppercase; letter-spacing:.08em;
        border-bottom:1px solid #15171c; padding-bottom:6px;
        margin:32px 0 12px; }}
  table {{ border-collapse:collapse; width:100%; }}
  th,td {{ padding:6px 10px; text-align:left;
           border-bottom:1px solid #15171c; }}
  th {{ color:#565c66; font-weight:600; }}
  td.num {{ text-align:right; }}
  td.mono {{ font-family:Consolas,monospace; }}
  tr:hover td {{ background:#101318; }}
  .cards {{ display:flex; flex-wrap:wrap; gap:12px; }}
  .card {{ background:#131519; border:1px solid #15171c; border-radius:8px;
           padding:14px 20px; min-width:150px; }}
  .card .k {{ color:#565c66; font-size:11px; text-transform:uppercase; }}
  .card .v {{ color:#e6e9ef; font-size:20px; margin-top:4px; }}
  .sev.crit {{ color:#ff5252; font-weight:700; }}
  .sev.warn {{ color:#ffb74d; font-weight:700; }}
  .sev.info {{ color:#4fc3f7; }}
  footer {{ margin-top:40px; color:#444a54; font-size:11px; }}
</style></head><body>
<h1>netwatch — отчёт за {_esc(report['range_label'])}</h1>
<div class="sub">сформирован {_esc(_fmt_ts(report['generated']))} ·
источник: {_esc(report['source'])}</div>
{body}
<footer>сгенерировано netwatch · период
{_fmt_ts(report['started'])} — {_fmt_ts(report['generated'])}</footer>
</body></html>"""


def _find_ghostscript() -> Optional[str]:
    for name in ("gswin64c", "gswin32c", "gs"):
        p = shutil.which(name)
        if p:
            return p
    for cand in (r"C:\Program Files\gs\*\bin\gswin64c.exe",
                 r"C:\Program Files\gs\*\bin\gswin32c.exe",
                 r"C:\Program Files (x86)\gs\*\bin\gswin32c.exe"):
        import glob as _g
        hits = _g.glob(cand)
        if hits:
            return hits[-1]
    return None


def widget_to_pdf(widget, out_path: str) -> Tuple[bool, str]:
    """
    Печатает виджет (tk.Frame с канвой/таблицей) в PDF.
    Путь: PostScript из Tk -> Ghostscript -> PDF.
    """
    gs = _find_ghostscript()
    if not gs:
        return False, ("Ghostscript не найден — установи его "
                       "(gswin64c) или используй HTML-отчёт")
    try:
        ps_bytes = widget.postscript(colormode="color")
    except Exception as e:
        return False, f"постscript не сформирован: {e}"

    tmp = tempfile.mkdtemp(prefix="nw_rep_")
    ps_path = os.path.join(tmp, "report.ps")
    pdf_path = out_path if out_path.lower().endswith(".pdf") else out_path + ".pdf"
    try:
        with open(ps_path, "wb") as f:
            f.write(ps_bytes if isinstance(ps_bytes, bytes)
                    else ps_bytes.encode())
        # -dEPSCrop -r150 -sDEVICE=pdfwrite
        cmd = [gs, "-dSAFER", "-dBATCH", "-dNOPAUSE", "-dNOPROMPT",
               "-sDEVICE=pdfwrite", "-dPDFSETTINGS=/prepress",
               "-r150", f"-sOutputFile={pdf_path}", ps_path]
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
        if proc.returncode != 0 or not os.path.exists(pdf_path):
            err = (proc.stderr or b"").decode(errors="ignore")[:400]
            return False, f"ghostscript ошибся: {err}"
        return True, pdf_path
    except subprocess.TimeoutExpired:
        return False, "ghostscript завис (>120с)"
    except Exception as e:
        return False, str(e)
    finally:
        try:
            shutil.rmtree(tmp, ignore_errors=True)
        except Exception:
            pass


def save_html(report: dict, out_path: str) -> str:
    content = build_html(report)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)
    return out_path
