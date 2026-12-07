"""Shared helpers for the benchmark scripts: summaries and machine details."""

import ctypes
import math
import os
import platform
import statistics
import subprocess
import sys


def percentile(samples, fraction):
    """Nearest-rank percentile (no interpolation), as used in the report."""
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def summarise(samples):
    samples = list(samples)
    return {
        "n": len(samples),
        "median": statistics.median(samples),
        "p95": percentile(samples, 0.95),
        "p99": percentile(samples, 0.99),
        "min": min(samples),
        "max": max(samples),
        "mean": statistics.fmean(samples),
        "stdev": statistics.stdev(samples) if len(samples) > 1 else 0.0,
    }


def _windows_cpu_name():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    except OSError:
        return None


def _windows_memory_gb():
    class Status(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                    ("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong),
                    ("page_total", ctypes.c_ulonglong), ("page_free", ctypes.c_ulonglong),
                    ("virtual_total", ctypes.c_ulonglong), ("virtual_free", ctypes.c_ulonglong),
                    ("extended", ctypes.c_ulonglong)]
    status = Status()
    status.length = ctypes.sizeof(Status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return round(status.total / 2**30, 1)


def _windows_on_mains():
    class Power(ctypes.Structure):
        _fields_ = [("ac", ctypes.c_byte), ("battery_flag", ctypes.c_byte),
                    ("battery_percent", ctypes.c_byte), ("saver", ctypes.c_byte),
                    ("battery_seconds", ctypes.c_ulong), ("full_seconds", ctypes.c_ulong)]
    power = Power()
    if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(power)):
        return None
    return {0: False, 1: True}.get(power.ac)


def _node_version():
    try:
        return subprocess.run(["node", "--version"], capture_output=True, text=True,
                              timeout=20, shell=sys.platform == "win32").stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None


def machine_info():
    windows = sys.platform == "win32"
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "cpu": (_windows_cpu_name() if windows else None) or platform.processor(),
        "logical_cpus": os.cpu_count(),
        "ram_gb": _windows_memory_gb() if windows else None,
        "on_mains_power": _windows_on_mains() if windows else None,
        "python": platform.python_version(),
        "node": _node_version(),
    }
