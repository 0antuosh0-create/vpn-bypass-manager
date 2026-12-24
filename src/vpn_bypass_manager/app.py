"""Application entry point with safe, shutdown-aware exception logging."""

from __future__ import annotations

import logging
import sys
import traceback
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QMessageBox


def _install_excepthook(logger: logging.Logger, show_dialogs: bool = True) -> None:
    handling = False

    def _hook(exc_type, exc_value, exc_tb) -> None:  # type: ignore[no-untyped-def]
        nonlocal handling
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        details = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logger.critical("Unhandled exception:\n%s", details)
        if not show_dialogs or handling:
            return
        app = QApplication.instance()
        if app is not None and not app.closingDown():
            handling = True
            try:
                QMessageBox.critical(
                    None,
                    "خطای غیرمنتظره",
                    f"خطای غیرمنتظره‌ای رخ داد و در گزارش برنامه ثبت شد:\n{exc_value}",
                )
            finally:
                handling = False

    sys.excepthook = _hook


def _close_logger_handlers(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        try:
            handler.flush()
            handler.close()
        except OSError:
            pass
        logger.removeHandler(handler)


def main(data_dir: Path | None = None, argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # Strictly scoped elevated UAC helper mode (no GUI window)
    if "--elevated-restart-v2rayn" in args:
        idx = args.index("--elevated-restart-v2rayn")
        target_dir = Path(args[idx + 1]) if idx + 1 < len(args) else Path("")
        result_file: Path | None = None
        if "--result-file" in args:
            ridx = args.index("--result-file")
            if ridx + 1 < len(args):
                result_file = Path(args[ridx + 1])
        exceptions_file: Path | None = None
        if "--exceptions-file" in args:
            eidx = args.index("--exceptions-file")
            if eidx + 1 < len(args):
                exceptions_file = Path(args[eidx + 1])
        exe_name = "v2rayN.exe"
        if "--exe-name" in args:
            xidx = args.index("--exe-name")
            if xidx + 1 < len(args):
                exe_name = args[xidx + 1]
        display_name = "PattN" if exe_name == "PattN.exe" else "v2rayN"
        extra_cores = ("aether.exe", "p-xray-p.exe") if exe_name == "PattN.exe" else ()
        from vpn_bypass_manager.adapters.elevation import restart_v2rayn_elevated_worker

        ok, _msg = restart_v2rayn_elevated_worker(
            target_dir,
            result_file=result_file,
            exceptions_file=exceptions_file,
            exe_name=exe_name,
            display_name=display_name,
            extra_core_imgs=extra_cores,
        )
        return 0 if ok else 1

    smoke_check = "--smoke-check" in args
    qt_args = [sys.argv[0]] + [a for a in args if a != "--smoke-check"]

    app = QApplication.instance() or QApplication(qt_args)
    app.setLayoutDirection(Qt.LayoutDirection.RightToLeft)

    startup = QLabel("در حال آماده‌سازی مدیریت استثناهای VPN…")
    startup.setWindowFlags(Qt.WindowType.SplashScreen)
    startup.setAlignment(Qt.AlignmentFlag.AlignCenter)
    startup.setStyleSheet("background: #181B21; color: #ECEFF4; padding: 24px; font-size: 15px;")
    if not smoke_check:
        startup.show()
        app.processEvents()

    from vpn_bypass_manager.core.backup_manager import BackupManager
    from vpn_bypass_manager.core.logger import setup_logger
    from vpn_bypass_manager.core.registry import DomainRegistry
    from vpn_bypass_manager.core.sync_engine import SyncEngine
    from vpn_bypass_manager.core.verifier import RoutingVerifier
    from vpn_bypass_manager.ui.main_window import MainWindow
    from vpn_bypass_manager.ui.theme import load_vazirmatn_font

    registry = DomainRegistry(data_dir=data_dir)
    logger = setup_logger(registry.data_dir / "logs")
    prev_hook = sys.excepthook
    _install_excepthook(logger, show_dialogs=not smoke_check)
    try:
        backup_manager = BackupManager(registry.data_dir)
        sync_engine = SyncEngine(registry, backup_manager)
        verifier = RoutingVerifier(sync_engine)

        font_family = load_vazirmatn_font(app)
        window = MainWindow(
            registry=registry,
            backup_manager=backup_manager,
            sync_engine=sync_engine,
            verifier=verifier,
            font_family=font_family,
            allow_auto_wizard=not smoke_check,
        )
        window.show()
        window.raise_()
        window.activateWindow()
        startup.close()

        if registry.load_warning and not smoke_check:
            QMessageBox.warning(window, "هشدار بازیابی فایل تنظیمات", registry.load_warning)

        if smoke_check:
            window.prepare_shutdown()
            window.wait_for_workers(timeout_ms=15000)
            app.processEvents()
            window.wait_for_workers(timeout_ms=5000)
            window.close()
            app.processEvents()
            return 0
        return app.exec()
    finally:
        sys.excepthook = prev_hook
        _close_logger_handlers(logger)
