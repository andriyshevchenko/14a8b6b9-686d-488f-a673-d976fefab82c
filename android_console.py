"""Owner controls for the Termux foreground terminal."""

import math
import sys
import threading
import textwrap
import time
from datetime import datetime, timedelta


def elapsed_clock():
    # Android deep sleep also counts toward the owner's 30-minute grant.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


class LocalWindow:
    def __init__(self, clock=elapsed_clock):
        self._clock = clock
        self._deadline = 0
        self._generation = 0
        self._lock = threading.Lock()

    def enable(self):
        with self._lock:
            self._generation += 1
            self._deadline = self._clock() + 1800

    def disable(self):
        with self._lock:
            self._deadline = 0

    def lease(self):
        with self._lock:
            if self._clock() < self._deadline:
                return self._generation
            return None

    def remaining(self):
        with self._lock:
            return max(0, math.ceil(self._deadline - self._clock()))


class Menu:
    def __init__(self, window, audit, vps=None):
        self.window = window
        self.audit = audit
        self.page = "home"
        self.vps = vps
        self.hosts = []
        self.index = 0
        self.error = ""

    def open_vps(self):
        self.hosts = self.vps.candidates()
        self.index = 0
        self.error = ""
        self.page = "vps"

    def press(self, key):
        if self.page == "confirm":
            if key == ord("2"):
                self.window.enable()
                self.audit("YOLO увімкнено власником")
                self.page = "home"
            elif key in (ord("0"), 27):
                self.page = "home"
        elif self.page == "vps":
            if key in (ord("0"), 27):
                self.page = "home"
            elif key == ord("4"):
                self.open_vps()
            elif key == ord("6") and self.hosts:
                self.index = (self.index + 1) % len(self.hosts)
            elif key == ord("2") and self.hosts and not self.vps.selected:
                try:
                    self.vps.choose(self.hosts[self.index])
                except (OSError, ValueError):
                    self.error = "Не вдалося зберегти VPS. Онови список."
                else:
                    self.audit("Власник дозволив діагностику VPS")
                    self.page = "home"
            elif key == ord("9") and self.vps.selected:
                try:
                    self.vps.forget()
                except OSError:
                    self.error = "Не вдалося видалити збережений VPS."
                else:
                    self.audit("Власник вимкнув доступ до VPS")
                    self.page = "home"
        elif self.page != "home":
            if key in (ord("0"), 27):
                self.page = "home"
        elif key == ord("1"):
            if self.window.remaining():
                self.window.disable()
                self.audit("YOLO вимкнено власником")
            else:
                self.page = "confirm"
        elif key == ord("2"):
            self.page = "log"
        elif key == ord("3"):
            self.page = "token"
        elif key == ord("4") and self.vps:
            self.open_vps()


def show_menu(window, token, address, audit, recent, vps=None):
    import curses

    menu = Menu(window, audit, vps)

    def draw(screen):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(250)
        while True:
            left = window.remaining()
            state = f"увімкнено · {left // 60:02}:{left % 60:02}" if left else "вимкнено"
            lines = [f"Сервер ● працює  {address}", f"YOLO   {state}", ""]
            if menu.page == "confirm":
                end = datetime.now() + timedelta(minutes=30)
                lines += [f"Дозволити діагностику до {end:%H:%M}?",
                          "Доступ: Wi-Fi та пам’ять телефону.",
                          "[2] Так, увімкнути", "[0] Скасувати"]
            elif menu.page == "vps":
                width = max(1, screen.getmaxyx()[1] - 1)
                if vps.selected:
                    lines += ["Дозволений VPS:", *textwrap.wrap(f"{vps.user}@{vps.selected}", width),
                              "[9] Забути VPS"]
                elif menu.hosts:
                    host = menu.hosts[menu.index]
                    lines += ["Дозволити API діагностику на VPS?", *textwrap.wrap(f"{vps.user}@{host}", width),
                              "[2] Дозволити й запам’ятати"]
                    if len(menu.hosts) > 1:
                        lines.append(f"[6] Наступний ({menu.index + 1}/{len(menu.hosts)})")
                else:
                    lines += ["Адрес у списку SSH поки не видно.",
                              "Для хешованої адреси повтори запит",
                              "клієнта з ціллю й онови список тут."]
                lines += ["[4] Оновити список", "[0] Назад"]
                if menu.error:
                    lines.append(menu.error)
            elif menu.page == "log":
                lines += ["[0] Назад", "Журнал (останні події згори)", *reversed(recent())]
            elif menu.page == "token":
                lines += ["[0] Сховати", "API X-Token"]
                width = max(1, screen.getmaxyx()[1] - 1)
                lines += [token[i:i + width] for i in range(0, len(token), width)]
            else:
                toggle = "Вимкнути зараз" if left else "Увімкнути YOLO на 30 хвилин"
                lines += [f"[1] {toggle}", "[2] Журнал", "[3] Показати API-токен"]
                if vps:
                    lines.append("[4] Мій VPS" if vps.selected else "[4] Підключити знайомий VPS")
                lines.append("Ctrl+C  Зупинити сервер")
            try:
                paint(screen, lines)
                key = screen.getch()
            except curses.error:
                if not sys.stdin.isatty() or not sys.stdout.isatty():
                    return
                time.sleep(0.1)
                continue
            menu.press(key)

    def paint(screen, lines):
        screen.erase()
        height, width = screen.getmaxyx()
        for row, line in enumerate(lines[:height]):
            if width > 1:
                screen.addnstr(row, 0, line, width - 1)
        screen.refresh()


    try:
        curses.wrapper(draw)
    finally:
        window.disable()
