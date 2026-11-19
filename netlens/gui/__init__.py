"""NetLens graphical interface (PySide6)."""
from __future__ import annotations

import sys
import traceback


def main(argv: list[str] | None = None) -> int:
    from PySide6.QtWidgets import QApplication, QMessageBox

    from .theme import apply_theme
    from .window import MainWindow, app_icon

    argv = sys.argv if argv is None else argv
    app = QApplication.instance() or QApplication(argv)
    app.setApplicationName("NetLens")
    app.setOrganizationName("NetLens")
    app.setWindowIcon(app_icon())
    win = MainWindow()
    apply_theme(app, win.a_dark.isChecked())

    def hook(t, e, tb):
        msg = "".join(traceback.format_exception(t, e, tb))
        sys.stderr.write(msg) if sys.stderr else None
        box = QMessageBox(QMessageBox.Critical, "NetLens", f"Unexpected error: {e}", parent=win)
        box.setDetailedText(msg)
        box.exec()

    sys.excepthook = hook
    win.show()
    files = [a for a in argv[1:] if not a.startswith("-")]
    if "--live" in argv:
        from PySide6.QtCore import QTimer
        QTimer.singleShot(300, win.start_live)
    elif files:
        win.open_path(files[0])
    return app.exec()
