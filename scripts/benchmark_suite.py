"""Reproducible performance benchmark suite for VPN Bypass Manager (Phase 8).

Runs purely read-only checks against an isolated temp registry so live user configs
and active VPN connections are never touched.
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication

from vpn_bypass_manager.core.backup_manager import BackupManager
from vpn_bypass_manager.core.discovery import run_system_discovery
from vpn_bypass_manager.core.registry import DomainRegistry
from vpn_bypass_manager.core.sync_engine import SyncEngine
from vpn_bypass_manager.core.traffic_monitor import TrafficMonitor, query_windows_adapter_metadata
from vpn_bypass_manager.core.verifier import RoutingVerifier
from vpn_bypass_manager.ui.main_window import MainWindow
from vpn_bypass_manager.ui.theme import load_vazirmatn_font


def _ms(t0: float, t1: float) -> float:
    return round((t1 - t0) * 1000.0, 2)


def run_benchmarks() -> dict:
    proc = psutil.Process(os.getpid())
    results: dict = {
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "pid": os.getpid(),
    }

    with tempfile.TemporaryDirectory(prefix="vbm_bench_") as tmp:
        data_dir = Path(tmp) / "data"
        reg = DomainRegistry(data_dir=data_dir)
        reg.settings.setup_completed = True
        reg.migrated_initial = True
        reg.save()

        # 1. Adapter metadata via winreg (zero subprocess)
        t0 = time.perf_counter()
        meta = query_windows_adapter_metadata()
        t1 = time.perf_counter()
        results["winreg_adapter_metadata_ms"] = _ms(t0, t1)
        results["winreg_adapter_count"] = len(meta)

        # 2. TrafficMonitor sampling (10 samples)
        tm = TrafficMonitor()
        tm.set_adapter_metadata(meta)
        _ = tm.sample()  # prime delta baseline
        sample_times = []
        for _i in range(10):
            s0 = time.perf_counter()
            tm.sample()
            s1 = time.perf_counter()
            sample_times.append(_ms(s0, s1))
        results["traffic_sample_avg_ms"] = round(statistics.mean(sample_times), 2)
        results["traffic_sample_max_ms"] = round(max(sample_times), 2)

        # 3. Multi-signal discovery (read-only) + peak Python tracemalloc
        tracemalloc.start()
        d0 = time.perf_counter()
        report = run_system_discovery(reg)
        d1 = time.perf_counter()
        _cur, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        results["discovery_duration_ms"] = _ms(d0, d1)
        results["discovery_peak_py_alloc_mb"] = round(peak / (1024 * 1024), 2)
        results["discovery_clients_checked"] = len(report.clients)
        results["discovery_adapters_found"] = len(report.adapters)

        # 4. Qt Application + MainWindow cold build
        app = QApplication.instance() or QApplication(["vbm-bench"])
        app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        font_family = load_vazirmatn_font(app)

        bm = BackupManager(data_dir)
        se = SyncEngine(reg, bm, adapters=[])
        vf = RoutingVerifier(se)

        rss_before_ui = proc.memory_info().rss / (1024 * 1024)
        u0 = time.perf_counter()
        win = MainWindow(reg, bm, se, vf, font_family=font_family, allow_auto_wizard=False)
        app.processEvents()
        u1 = time.perf_counter()
        results["cold_ui_build_ms"] = _ms(u0, u1)
        win.wait_for_workers(timeout_ms=8000)
        app.processEvents()
        rss_after_ui = proc.memory_info().rss / (1024 * 1024)
        results["rss_before_ui_mb"] = round(rss_before_ui, 2)
        results["rss_after_ui_mb"] = round(rss_after_ui, 2)

        # 5. Page navigation latency (avg across 7 pages x 3 cycles)
        nav_times = []
        for _c in range(3):
            for idx in range(7):
                n0 = time.perf_counter()
                win.switch_page(idx)
                app.processEvents()
                n1 = time.perf_counter()
                nav_times.append(_ms(n0, n1))
        results["page_nav_avg_ms"] = round(statistics.mean(nav_times), 2)
        results["page_nav_max_ms"] = round(max(nav_times), 2)

        # 6. Idle CPU measurement (2 seconds)
        proc.cpu_percent(interval=None)
        deadline = time.perf_counter() + 2.0
        while time.perf_counter() < deadline:
            app.processEvents()
            time.sleep(0.05)
        results["idle_cpu_percent_2s"] = round(proc.cpu_percent(interval=None), 2)
        results["idle_threads"] = proc.num_threads()

        # 7. Warm UI rebuild (graceful shutdown first so QThreads never get destroyed while running)
        c0 = time.perf_counter()
        win.prepare_shutdown()
        win.wait_for_workers(timeout_ms=8000)
        win.close()
        app.processEvents()
        c1 = time.perf_counter()
        results["shutdown_ms"] = _ms(c0, c1)

        w0 = time.perf_counter()
        win2 = MainWindow(reg, bm, se, vf, font_family=font_family, allow_auto_wizard=False)
        app.processEvents()
        w1 = time.perf_counter()
        results["warm_ui_build_ms"] = _ms(w0, w1)
        win2.prepare_shutdown()
        win2.wait_for_workers(timeout_ms=8000)
        win2.close()
        app.processEvents()

        results["final_rss_mb"] = round(proc.memory_info().rss / (1024 * 1024), 2)
        win.deleteLater()
        win2.deleteLater()
        app.processEvents()

    return results


if __name__ == "__main__":
    data = run_benchmarks()
    print(json.dumps(data, indent=2, ensure_ascii=False))
