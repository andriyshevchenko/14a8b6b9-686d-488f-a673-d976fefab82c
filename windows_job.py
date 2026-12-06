"""Contain a Windows diagnostic and its descendants in a private Job Object."""

import ctypes
import subprocess
from contextlib import contextmanager
from ctypes import wintypes as w


kernel = ctypes.WinDLL("kernel32", use_last_error=True)


def api(name, result, *arguments):
    function = getattr(kernel, name)
    function.restype = result
    function.argtypes = arguments
    return function


class BasicLimits(ctypes.Structure):
    _fields_ = [
        ("ProcessTime", ctypes.c_longlong), ("JobTime", ctypes.c_longlong),
        ("Flags", w.DWORD), ("MinWorkingSet", ctypes.c_size_t),
        ("MaxWorkingSet", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
        ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD),
        ("SchedulingClass", w.DWORD),
    ]


class ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("Basic", BasicLimits), ("IoCounters", ctypes.c_ulonglong * 6),
        ("MemoryLimitsAndPeaks", ctypes.c_size_t * 4),
    ]


class ThreadEntry(ctypes.Structure):
    _fields_ = [
        ("size", w.DWORD), ("usage", w.DWORD), ("thread_id", w.DWORD),
        ("pid", w.DWORD), ("priority", w.LONG), ("delta", w.LONG), ("flags", w.DWORD),
    ]


create_job = api("CreateJobObjectW", w.HANDLE, w.LPVOID, w.LPCWSTR)
set_limits = api("SetInformationJobObject", w.BOOL, w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD)
assign = api("AssignProcessToJobObject", w.BOOL, w.HANDLE, w.HANDLE)
terminate = api("TerminateJobObject", w.BOOL, w.HANDLE, w.UINT)
close = api("CloseHandle", w.BOOL, w.HANDLE)
snapshot = api("CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
thread_first = api("Thread32First", w.BOOL, w.HANDLE, ctypes.POINTER(ThreadEntry))
thread_next = api("Thread32Next", w.BOOL, w.HANDLE, ctypes.POINTER(ThreadEntry))
open_thread = api("OpenThread", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
resume = api("ResumeThread", w.DWORD, w.HANDLE)


def checked(value):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error())
    return value


def resume_primary(pid):
    # Popen releases its primary thread handle. A suspended process has one thread.
    threads = snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
    if threads == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        entry = ThreadEntry()
        entry.size = ctypes.sizeof(entry)
        more = thread_first(threads, ctypes.byref(entry))
        while more:
            if entry.pid == pid:
                thread = checked(open_thread(0x2, False, entry.thread_id))  # THREAD_SUSPEND_RESUME
                try:
                    if resume(thread) == 0xFFFFFFFF:
                        raise ctypes.WinError(ctypes.get_last_error())
                    return
                finally:
                    close(thread)
            more = thread_next(threads, ctypes.byref(entry))
        raise OSError("Suspended diagnostic thread unavailable")
    finally:
        close(threads)


@contextmanager
def spawn(argv):
    job = checked(create_job(None, None))
    try:
        limits = ExtendedLimits()
        limits.Basic.Flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        checked(set_limits(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, creationflags=0x4)  # CREATE_SUSPENDED
        try:
            checked(assign(job, int(proc._handle)))
            resume_primary(proc.pid)
            yield proc, lambda _: checked(terminate(job, 1))
        finally:
            # Assignment may have failed while the initial thread was still suspended.
            terminate(job, 1)
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=3)
            proc.stdout.close()
            proc.stderr.close()
    finally:
        close(job)
