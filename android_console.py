"""Owner controls for the Termux foreground terminal."""

import math
import sys
import textwrap
import threading
import time
from dataclasses import dataclass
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


@dataclass(eq=False)
class SshPrompt:
    destination: str
    command: str
    deadline: float
    answer: str | None = None


class SshApprovals:
    """One local decision per request. A keypress applies only to the prompt drawn."""

    def __init__(self):
        self._changed = threading.Condition()
        self._pending = None
        self._closed = False

    def request(self, destination, command, cancelled, timeout=30):
        prompt = SshPrompt(destination, command, elapsed_clock() + timeout)
        with self._changed:
            if self._closed or cancelled():
                return "cancelled"
            if self._pending is not None:
                return "busy"
            self._pending = prompt
            try:
                while True:
                    if self._closed or cancelled():
                        return "cancelled"
                    if elapsed_clock() >= prompt.deadline:
                        return "expired"
                    if prompt.answer is not None:
                        return prompt.answer
                    self._changed.wait(min(0.1, max(0, prompt.deadline - elapsed_clock())))
            finally:
                self._pending = None

    def current(self):
        with self._changed:
            return self._pending

    def decide(self, shown, allow):
        with self._changed:
            if shown is not None and shown is self._pending and shown.answer is None:
                shown.answer = "approved" if allow else "denied"
                self._changed.notify_all()

    def close(self):
        with self._changed:
            self._closed = True
            self._changed.notify_all()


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


def show_menu(window, token, address, audit, recent, approvals):
    import curses

    menu = Menu(window, audit)

    def draw(screen):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(250)
        last_prompt = None
        while True:
            left = window.remaining()
            state = f"увімкнено · {left // 60:02}:{left % 60:02}" if left else "вимкнено"
            lines = [f"Сервер ● працює  {address}", f"YOLO   {state}", ""]
            prompt = approvals.current()
            can_approve = False
            if prompt is not None:
                height, width = screen.getmaxyx()
                width = max(1, width - 1)
                lines = []
                for item in ("SSH-запит", prompt.destination, prompt.command,
                             "[7] Дозволити один раз", "[0] Відхилити"):
                    lines.extend(textwrap.wrap(item, width, break_on_hyphens=False))
                can_approve = len(lines) <= height and width > 1
                if not can_approve:
                    lines = ["Збільш екран для перегляду запиту", "[0] Відхилити"]
            elif menu.page == "confirm":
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
                if prompt is not last_prompt:
                    curses.flushinp()
                    last_prompt = prompt
                paint(screen, lines)
                key = screen.getch()
            except curses.error:
                if not sys.stdin.isatty() or not sys.stdout.isatty():
                    return
                time.sleep(0.1)
                continue
            if prompt is None:
                menu.press(key)
            elif key in (ord("0"), 27):
                approvals.decide(prompt, False)
            elif key == ord("7") and can_approve:
                approvals.decide(prompt, True)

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
        approvals.close()
        window.disable()
