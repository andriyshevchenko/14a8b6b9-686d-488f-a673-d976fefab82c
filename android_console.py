"""Owner controls for the Termux foreground terminal."""

import math
import sys
import threading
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
    def __init__(self, window, audit):
        self.window = window
        self.audit = audit
        self.page = "home"

    def press(self, key):
        if self.page == "confirm":
            if key == ord("2"):
                self.window.enable()
                self.audit("YOLO увімкнено власником")
                self.page = "home"
            elif key in (ord("0"), 27):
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


def show_menu(window, token, address, audit, recent):
    import curses

    menu = Menu(window, audit)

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
            elif menu.page == "log":
                lines += ["[0] Назад", "Журнал (останні події згори)", *reversed(recent())]
            elif menu.page == "token":
                lines += ["[0] Сховати", "API X-Token"]
                width = max(1, screen.getmaxyx()[1] - 1)
                lines += [token[i:i + width] for i in range(0, len(token), width)]
            else:
                toggle = "Вимкнути зараз" if left else "Увімкнути YOLO на 30 хвилин"
                lines += [f"[1] {toggle}", "[2] Журнал", "[3] Показати API-токен", "Ctrl+C  Зупинити сервер"]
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
