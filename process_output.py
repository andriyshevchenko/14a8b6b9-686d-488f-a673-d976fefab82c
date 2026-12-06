"""Bound the memory and time spent draining stdout and stderr."""

import os
import time


if os.name == "nt":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    _peek.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                      wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD]
    _peek.restype = wintypes.BOOL

    def read_available(fd):
        available = wintypes.DWORD()
        if not _peek(msvcrt.get_osfhandle(fd), None, 0, None, ctypes.byref(available), None):
            error = ctypes.get_last_error()
            if error in (109, 232, 233):  # Pipe closed by the child.
                return b""
            raise ctypes.WinError(error)
        if available.value:
            return os.read(fd, min(65536, available.value))
        return None

else:
    def read_available(fd):
        try:
            return os.read(fd, 65536)
        except BlockingIOError:
            return None


class Capture:
    def __init__(self, pipe, limit):
        self.fd = pipe.fileno()
        self.limit = limit
        self.buffer = bytearray()
        self.total = 0
        self.eof = False
        if os.name != "nt":
            os.set_blocking(self.fd, False)

    def drain(self):
        if self.eof:
            return False
        chunk = read_available(self.fd)
        if chunk is None:
            return False
        if not chunk:
            self.eof = True
        self.total += len(chunk)
        self.buffer.extend(chunk[:self.limit - len(self.buffer)])
        return bool(chunk)

    def text(self):
        text = self.buffer.decode("utf-8", errors="replace")
        missing = self.total - len(self.buffer)
        if missing:
            text += f"\n...[truncated {missing} bytes]"
        return text


def collect(proc, timeout, limit, terminate, interruption):
    deadline = time.monotonic() + timeout
    streams = [Capture(pipe, limit) for pipe in (proc.stdout, proc.stderr)]
    error = None
    timed_out = False
    while True:
        progressed = [stream.drain() for stream in streams]
        reason = interruption()
        if reason and error is None and not timed_out:
            error = reason
            terminate(proc)
            deadline = time.monotonic() + 1
        if all(stream.eof for stream in streams) and proc.poll() is not None:
            break
        if time.monotonic() >= deadline:
            if timed_out or error:
                break  # A descendant may still own the write end of a pipe.
            timed_out = True
            terminate(proc)
            deadline = time.monotonic() + 1
        if not any(progressed):
            time.sleep(0.01)
    if error:
        return "", "", False, error
    return streams[0].text(), streams[1].text(), timed_out, None
