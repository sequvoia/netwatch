"""
netwatch.alerts — алерты: webhook (Discord/Slack/любой) + звук в приложении.

Конфиг хранится в alerts_config.json рядом со скриптом:
  webhook_enabled, webhook_url, sound_enabled, volume (0..100),
  events: {new_device, ioc, arp, hidden}

Громкость — амплитуда синтезированного WAV (без внешних библиотек):
волна строится в памяти с огибающей, громкость = volume/100.
У каждого типа события свой кулдаун, чтобы поток пакетов не орал.
"""

from __future__ import annotations

import json
import math
import os
import struct
import threading
import time
from typing import Callable, Dict, Optional

DEFAULT_CONFIG = {
    "webhook_enabled": False,
    "webhook_url": "",
    "sound_enabled": True,
    "volume": 70,
    "events": {
        "new_device": True,
        "ioc": True,
        "arp": True,
        "hidden": False,
    },
}

COOLDOWN = {
    "new_device": 8.0,
    "ioc": 30.0,
    "arp": 15.0,
    "hidden": 60.0,
}

KIND_TITLE = {
    "new_device": "новое устройство",
    "ioc": "IOC-совпадение",
    "arp": "ARP-защита",
    "hidden": "скрытый трафик",
}

KIND_TONE = {
    "new_device": (760, 160),
    "ioc": (520, 240),
    "arp": (440, 300),
    "hidden": (640, 180),
}


def _make_wav(freq: int, ms: int, volume: int) -> bytes:
    """WAV в памяти: синус с огибающей, амплитуда = громкость."""
    rate = 22050
    n = max(1, rate * ms // 1000)
    vol = max(0, min(100, int(volume)))
    amp = int(32767 * (vol / 100.0) * 0.55)
    if amp <= 0:
        amp = 1
    fade_in, fade_out = 400, 1800
    frames = bytearray()
    for i in range(n):
        env = 1.0
        if i < fade_in:
            env = i / fade_in
        rem = n - i
        if rem < fade_out:
            env = min(env, rem / fade_out)
        v = int(amp * env * math.sin(2 * math.pi * freq * i / rate))
        frames += struct.pack("<h", v)
    data = bytes(frames)
    hdr = (b"RIFF" + struct.pack("<I", 36 + len(data)) + b"WAVEfmt "
           + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
           + b"data" + struct.pack("<I", len(data)))
    return hdr + data


class AlertManager:
    def __init__(self, path: Optional[str] = None,
                 post: Optional[Callable[[str, str], None]] = None):
        base = os.path.dirname(os.path.abspath(__file__))
        self.path = path or os.path.join(base, "alerts_config.json")
        self.cfg = json.loads(json.dumps(DEFAULT_CONFIG))   # deep copy
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()
        self.sent_total = 0
        self._post_fn = post          # тестовый подменный отправляльщик
        self._load()

    # ------------------------------------------------------------ конфиг

    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            for k in ("webhook_enabled", "webhook_url", "sound_enabled",
                      "volume"):
                if k in saved:
                    self.cfg[k] = saved[k]
            if isinstance(saved.get("events"), dict):
                for k, v in saved["events"].items():
                    if k in self.cfg["events"]:
                        self.cfg["events"][k] = bool(v)
        except Exception:
            pass

    def save(self) -> None:
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.cfg, f, ensure_ascii=False, indent=1)
        except Exception:
            pass

    # ------------------------------------------------------------ событие

    def enabled(self, kind: str) -> bool:
        return bool(self.cfg["events"].get(kind, False))

    def notify(self, kind: str, detail: str) -> bool:
        """Главный вход. True = алерт ушёл (хотя бы каналом)."""
        if kind not in self.cfg["events"] or not self.cfg["events"][kind]:
            return False
        now = time.time()
        with self._lock:
            last = self._last.get(kind, 0.0)
            if now - last < COOLDOWN.get(kind, 30.0):
                return False
            self._last[kind] = now
        text = f"netwatch · {KIND_TITLE.get(kind, kind)}: {detail}"
        sent = False
        if self.cfg["sound_enabled"] and int(self.cfg["volume"]) > 0:
            self.beep(kind)
            sent = True
        if self.cfg["webhook_enabled"] and self.cfg["webhook_url"].strip():
            url = self.cfg["webhook_url"].strip()
            threading.Thread(target=self._send, args=(url, text),
                             daemon=True, name="alert-post").start()
            sent = True
        return sent

    def test(self) -> str:
        """Тест-сообщение в webhook. Возвращает статус для диалога."""
        url = self.cfg["webhook_url"].strip()
        if not url:
            return "URL не задан"
        if not url.lower().startswith(("http://", "https://")):
            return "URL должен начинаться с http:// или https://"
        try:
            fn = self._post_fn or self._post
            fn(url, "netwatch: тест алерта — всё летит ✓")
            return "тест отправлен, проверь чат"
        except Exception as e:
            return f"ошибка: {type(e).__name__}: {e}"

    # ------------------------------------------------------------ отправка

    def _payload(self, text: str) -> dict:
        url = self.cfg["webhook_url"].lower()
        if "discord" in url:
            return {"content": text[:1900]}
        if "slack" in url:
            return {"text": text[:1900]}
        # универсальный: оба поля безвредны для большинства приёмников
        return {"content": text[:1900], "text": text[:1900]}

    def _post(self, url: str, text: str) -> None:
        import requests
        r = requests.post(url, json=self._payload(text), timeout=8,
                          headers={"User-Agent": "netwatch/1.0"})
        r.raise_for_status()
        with self._lock:
            self.sent_total += 1

    def _send(self, url: str, text: str) -> None:
        try:
            fn = self._post_fn or self._post
            fn(url, text)
        except Exception:
            pass

    # ------------------------------------------------------------ звук

    def beep(self, kind: str = "new_device") -> None:
        vol = int(self.cfg.get("volume", 70))
        if vol <= 0:
            return
        freq, ms = KIND_TONE.get(kind, (760, 160))
        self._play(freq, ms, vol)

    def preview(self, volume: int) -> None:
        """Короткий щелчок слайдера громкости."""
        self._play(880, 140, int(volume))

    @staticmethod
    def _play(freq: int, ms: int, volume: int) -> None:
        try:
            import winsound
            wav = _make_wav(freq, ms, volume)
            winsound.PlaySound(wav, winsound.SND_MEMORY | winsound.SND_ASYNC)
        except Exception:
            # не Windows или звук недоступен — просто пишем в консоль
            try:
                import sys
                sys.stdout.write("\a")
                sys.stdout.flush()
            except Exception:
                pass
