"""Owner controls for the Termux foreground terminal."""

import contextlib
import math
import os
import sys
import tempfile
import textwrap
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path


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
    remember: bool = False


class SshApprovals:
    """Owner decisions for SSH destinations; remembered ones survive restarts.

    The file is the source of truth and is re-read on every check, so a line removed by
    hand or by another server process takes effect at once.
    """

    def __init__(self, store=None, interactive=True, normalize=None):
        self.interactive = interactive  # False: nobody can answer, use the saved list only.
        self._store = Path(store) if store is not None else None
        self._normalize = normalize or (lambda value: value)
        self._unsaved = []  # Remembered in this run, but the file could not be written.
        self._changed = threading.Condition()
        self._pending = None
        self._closed = False

    def _read(self):
        if self._store is None:
            return []
        try:
            lines = self._store.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return []
        saved = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                line = self._normalize(line)
            except ValueError:
                continue
            if line not in saved:
                saved.append(line)
        return saved

    def _current(self):
        saved = self._read()
        return saved + [item for item in self._unsaved if item not in saved]

    def _write(self, items):
        if self._store is None:
            return False
        try:
            self._store.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self._store.parent, prefix=".approved_vps.")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("".join(item + "\n" for item in items))
                os.replace(tmp, self._store)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
            return True
        except OSError:
            return False

    def _remember(self, destination):
        saved = self._read()
        if destination in saved:
            return
        if not self._write(saved + [destination]) and destination not in self._unsaved:
            self._unsaved.append(destination)  # The decision still applies to this run.

    def request(self, destination, command, cancelled, timeout=30):
        prompt = SshPrompt(destination, command, elapsed_clock() + timeout)
        with self._changed:
            if self._closed or cancelled():
                return "cancelled"
            if destination in self._current():
                return "approved"
            if self._pending is not None:
                return "busy"
            self._pending = prompt
            try:
                while True:
                    if self._closed or cancelled():
                        return "cancelled"
                    if prompt.answer is not None:
                        if prompt.answer == "approved" and prompt.remember:
                            self._remember(destination)
                        return prompt.answer
                    if elapsed_clock() >= prompt.deadline:
                        return "expired"
                    self._changed.wait(min(0.1, max(0, prompt.deadline - elapsed_clock())))
            finally:
                self._pending = None

    def current(self):
        with self._changed:
            return self._pending

    def decide(self, shown, allow, remember=False):
        with self._changed:
            if shown is not None and shown is self._pending and shown.answer is None \
                    and not self._closed:
                shown.answer = "approved" if allow else "denied"
                shown.remember = bool(allow and remember)
                self._changed.notify_all()
                return True
            return False

    def saved(self):
        with self._changed:
            return self._current()

    def is_saved(self, destination):
        with self._changed:
            return destination in self._current()

    def forget(self, destination):
        with self._changed:
            found = destination in self._unsaved
            if found:
                self._unsaved.remove(destination)
            saved = self._read()
            if destination in saved:
                saved.remove(destination)
                self._write(saved)
                found = True
            return found

    def close(self):
        with self._changed:
            self._closed = True
            self._changed.notify_all()


class Menu:
    def __init__(self, window, audit, approvals=None):
        self.window = window
        self.audit = audit
        self.approvals = approvals
        self.page = "home"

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
            elif ord("1") <= key <= ord("9"):
                saved = self.approvals.saved()
                index = key - ord("1")
                if index < len(saved) and self.approvals.forget(saved[index]):
                    self.audit(f"VPS забуто: {saved[index]}")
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
        elif key == ord("4") and self.approvals is not None:
            self.page = "vps"


def show_menu(window, token, address, audit, recent, approvals):
    import curses

    menu = Menu(window, audit, approvals)

    def draw(screen):
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        screen.timeout(250)
        last_prompt = None
        while True:
            left = window.remaining()
            state = f"без обмежень · {left // 60:02}:{left % 60:02}" if left else "вимкнено"
            lines = [f"Сервер ● працює  {address}", f"YOLO   {state}", ""]
            prompt = approvals.current()
            can_approve = False
            if prompt is not None:
                height, width = screen.getmaxyx()
                width = max(1, width - 1)
                lines = []
                for item in ("SSH-запит (новий VPS)", prompt.destination, prompt.command,
                             "[7] Дозволити й запам’ятати", "[8] Лише цей раз", "[0] Відхилити"):
                    lines.extend(textwrap.wrap(item, width, break_on_hyphens=False))
                can_approve = len(lines) <= height and width > 1
                if not can_approve:
                    lines = ["Збільш екран для перегляду запиту", "[0] Відхилити"]
            elif menu.page == "confirm":
                end = datetime.now() + timedelta(minutes=30)
                lines += [f"YOLO без обмежень до {end:%H:%M}?",
                          "Будь-які команди на телефоні",
                          "і на будь-якому VPS твоїми ключами,",
                          "без підтверджень.",
                          "[2] Так, увімкнути", "[0] Скасувати"]
            elif menu.page == "vps":
                saved = approvals.saved()
                lines += ["[0] Назад", "Запам’ятані VPS"]
                if not saved:
                    lines += ["Поки немає"]
                lines += [f"[{n}] Забути {item}" for n, item in enumerate(saved[:9], 1)]
                if len(saved) > 9:
                    lines += [f"…ще {len(saved) - 9} у файлі"]
            elif menu.page == "log":
                lines += ["[0] Назад", "Журнал (останні події згори)", *reversed(recent())]
            elif menu.page == "token":
                lines += ["[0] Сховати", "API X-Token"]
                width = max(1, screen.getmaxyx()[1] - 1)
                lines += [token[i:i + width] for i in range(0, len(token), width)]
            else:
                toggle = "Вимкнути зараз" if left else "Увімкнути YOLO на 30 хвилин"
                lines += [f"[1] {toggle}", "[2] Журнал", "[3] Показати API-токен",
                          f"[4] Запам’ятані VPS ({len(approvals.saved())})", "Ctrl+C  Зупинити сервер"]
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
                if approvals.decide(prompt, True, remember=True):
                    audit(f"VPS запам’ятано: {prompt.destination}")
            elif key == ord("8") and can_approve:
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
