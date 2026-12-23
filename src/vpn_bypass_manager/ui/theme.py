"""Restrained, professional Windows networking utility theme (Dark & Light, architectural radii)."""

from __future__ import annotations

import os
from pathlib import Path
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication


def load_vazirmatn_font(app: QApplication) -> str:
    """Load Vazirmatn TTF files from Windows user fonts if available, return best family name."""
    local_fonts = Path(os.environ.get("LOCALAPPDATA") or "") / "Microsoft" / "Windows" / "Fonts"
    preferred_files = [
        "Vazirmatn-UI-Regular.ttf",
        "Vazirmatn-UI-Medium.ttf",
        "Vazirmatn-UI-SemiBold.ttf",
        "Vazirmatn-UI-Bold.ttf",
        "Vazirmatn-Regular.ttf",
        "Vazirmatn-Medium.ttf",
        "Vazirmatn-SemiBold.ttf",
        "Vazirmatn-Bold.ttf",
    ]
    loaded_families: list[str] = []
    available = set(QFontDatabase.families())
    if not ({"Vazirmatn UI", "Vazirmatn"} & available) and local_fonts.exists():
        for fname in preferred_files:
            fpath = local_fonts / fname
            if fpath.exists():
                fid = QFontDatabase.addApplicationFont(str(fpath))
                if fid != -1:
                    loaded_families.extend(QFontDatabase.applicationFontFamilies(fid))

    if loaded_families:
        available.update(loaded_families)
    for candidate in ("Vazirmatn UI", "Vazirmatn", "Vazir", *loaded_families, "Segoe UI", "Tahoma"):
        if candidate in available:
            font = QFont(candidate, 10)
            font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
            font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, 0.0)
            app.setFont(font)
            return candidate
    return app.font().family()


_PALETTES = {
    "dark": {
        "bg": "#14161B",
        "sidebar": "#181B21",
        "topbar": "#181B21",
        "surface": "#1E222A",
        "surface_alt": "#242933",
        "border": "#2E3440",
        "border_strong": "#3F4756",
        "text": "#ECF0F5",
        "text_secondary": "#B6BFCC",
        "muted": "#8791A3",
        "accent": "#2E9683",
        "accent_hover": "#36AA95",
        "accent_soft": "#192B29",
        "accent_border": "#2E6D61",
        "accent_text": "#FFFFFF",
        "vpn": "#4F8FD4",
        "vpn_bg": "#1A2533",
        "vpn_border": "#315073",
        "danger": "#CC5252",
        "danger_hover": "#DB6161",
        "ok_bg": "#172A25",
        "ok_fg": "#69CCB2",
        "ok_border": "#285248",
        "warn_bg": "#2B2418",
        "warn_fg": "#E0B265",
        "warn_border": "#59482A",
        "err_bg": "#2D1C1F",
        "err_fg": "#E58A8A",
        "err_border": "#5C3338",
        "info_bg": "#182433",
        "info_fg": "#7FB6F0",
        "info_border": "#2C4A6E",
        "neutral_bg": "#252B36",
        "neutral_fg": "#A2ACB9",
        "neutral_border": "#353E4D",
        "row_hover": "#252A34",
        "selection": "#1F3532",
        "scrollbar": "#373F4E",
        "scrollbar_hover": "#495367",
        "focus": "#3FA895",
        "icon_muted": "#8791A3",
        "icon_active": "#ECF0F5",
        "physical": "#909BAD",
    },
    "light": {
        "bg": "#F3F4F6",
        "sidebar": "#ECEEF2",
        "topbar": "#FAFAFB",
        "surface": "#FFFFFF",
        "surface_alt": "#F6F7F9",
        "border": "#DCE0E6",
        "border_strong": "#C3C9D4",
        "text": "#181B22",
        "text_secondary": "#3E4654",
        "muted": "#5E6878",
        "accent": "#1B6F60",
        "accent_hover": "#155A4E",
        "accent_soft": "#E6F1EE",
        "accent_border": "#88B7AD",
        "accent_text": "#FFFFFF",
        "vpn": "#2362AA",
        "vpn_bg": "#ECF2F9",
        "vpn_border": "#A0BBD9",
        "danger": "#B23C3C",
        "danger_hover": "#C54646",
        "ok_bg": "#E7F4F0",
        "ok_fg": "#17634F",
        "ok_border": "#A5CFC3",
        "warn_bg": "#F9F3E5",
        "warn_fg": "#7D530E",
        "warn_border": "#DBC69C",
        "err_bg": "#F8ECEC",
        "err_fg": "#9A2D2D",
        "err_border": "#DAB3B3",
        "info_bg": "#ECF2F9",
        "info_fg": "#1F5592",
        "info_border": "#A7BFDA",
        "neutral_bg": "#ECEFF4",
        "neutral_fg": "#4E5768",
        "neutral_border": "#D0D5DF",
        "row_hover": "#F1F3F7",
        "selection": "#E0EEEC",
        "scrollbar": "#C4C9D4",
        "scrollbar_hover": "#A5ACB9",
        "focus": "#1B6F60",
        "icon_muted": "#5E6878",
        "icon_active": "#181B22",
        "physical": "#6E7787",
    },
}


def get_palette(theme_name: str) -> dict[str, str]:
    return dict(_PALETTES.get(theme_name, _PALETTES["dark"]))


def build_stylesheet(theme_name: str, font_family: str = "Vazirmatn UI") -> str:
    p = get_palette(theme_name)
    return f"""
    QMainWindow, QDialog {{
        background-color: {p['bg']};
        color: {p['text']};
        font-family: "{font_family}", "Vazirmatn", "Segoe UI", Tahoma;
        font-size: 12.5px;
    }}
    QWidget {{
        color: {p['text']};
        font-family: "{font_family}", "Vazirmatn", "Segoe UI", Tahoma;
        font-size: 12.5px;
    }}
    QFrame#Sidebar {{
        background-color: {p['sidebar']};
        border-left: 1px solid {p['border']};
    }}
    QFrame#TopBar {{
        background-color: {p['topbar']};
        border-bottom: 1px solid {p['border']};
    }}
    QFrame#Panel, QGroupBox {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#SubPanel {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 6px;
    }}
    QFrame#HeroStrip {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#VDivider {{
        background-color: {p['border']};
        border: none;
    }}
    QFrame#MetricTile {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#ToastCard {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border_strong']};
        border-radius: 6px;
    }}
    QLabel#ToastText {{
        color: {p['text']};
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#ToastClose {{
        background-color: transparent;
        border: none;
        color: {p['muted']};
        font-size: 15px;
        padding: 0px;
        min-height: 0px;
    }}
    QPushButton#ToastClose:hover {{
        color: {p['text']};
    }}
    QFrame#ModeCard {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 6px;
    }}
    QFrame#ModeCard[selected="direct"] {{
        background-color: {p['surface']};
        border: 1px solid {p['accent_border']};
        border-right: 3px solid {p['accent']};
        border-radius: 6px;
    }}
    QFrame#ModeCard[selected="vpn"] {{
        background-color: {p['surface']};
        border: 1px solid {p['vpn_border']};
        border-right: 3px solid {p['vpn']};
        border-radius: 6px;
    }}
    QFrame#EmptyState {{
        background-color: {p['surface_alt']};
        border: 1px dashed {p['border_strong']};
        border-radius: 6px;
    }}
    QFrame#WarningBanner {{
        background-color: {p['warn_bg']};
        border: 1px solid {p['warn_border']};
        border-radius: 4px;
    }}
    QFrame#SuccessBanner {{
        background-color: {p['ok_bg']};
        border: 1px solid {p['ok_border']};
        border-radius: 4px;
    }}
    QFrame#ErrorBanner {{
        background-color: {p['err_bg']};
        border: 1px solid {p['err_border']};
        border-radius: 4px;
    }}
    QFrame#InfoBanner {{
        background-color: {p['info_bg']};
        border: 1px solid {p['info_border']};
        border-radius: 4px;
    }}
    QFrame#Divider {{
        background-color: {p['border']};
        border: none;
    }}
    QLabel#BrandTitle {{
        font-size: 12.5px;
        font-weight: 700;
        color: {p['text']};
    }}
    QLabel#PageTitle {{
        font-size: 18px;
        font-weight: 700;
        color: {p['text']};
    }}
    QLabel#SectionTitle {{
        font-size: 12.5px;
        font-weight: 700;
        color: {p['text']};
    }}
    QLabel#MetricLabel {{
        color: {p['muted']};
        font-size: 11px;
        font-weight: 500;
    }}
    QLabel#MetricValue {{
        font-size: 18px;
        font-weight: 700;
        color: {p['text']};
    }}
    QLabel#HeroValue {{
        font-size: 14px;
        font-weight: 600;
        color: {p['text']};
    }}
    QLabel#NavGroupLabel {{
        color: {p['muted']};
        font-size: 10px;
        font-weight: 600;
        padding: 8px 10px 2px 10px;
    }}
    QLabel#Muted {{
        color: {p['muted']};
        font-size: 11px;
    }}
    QLabel#SecondaryText {{
        color: {p['text_secondary']};
        font-size: 12px;
    }}
    QLabel#ErrorText {{
        color: {p['err_fg']};
        font-size: 11.5px;
    }}
    QLabel#WarningText {{
        color: {p['warn_fg']};
        font-size: 11.5px;
    }}
    QLabel#OkText {{
        color: {p['ok_fg']};
        font-size: 11.5px;
    }}
    QLabel#InfoText {{
        color: {p['info_fg']};
        font-size: 11.5px;
    }}
    QLabel#MonoLabel {{
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 11px;
        color: {p['text_secondary']};
    }}
    QPushButton {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        padding: 4px 11px;
        color: {p['text']};
        font-size: 12px;
        font-weight: 500;
        min-height: 22px;
    }}
    QPushButton:hover {{
        background-color: {p['row_hover']};
        border-color: {p['muted']};
    }}
    QPushButton:pressed {{
        background-color: {p['neutral_bg']};
    }}
    QPushButton:disabled {{
        color: {p['muted']};
        background-color: {p['bg']};
        border-color: {p['border']};
    }}
    QPushButton#PrimaryButton {{
        background-color: {p['accent']};
        border: 1px solid {p['accent']};
        color: {p['accent_text']};
        font-weight: 600;
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {p['accent_hover']};
        border-color: {p['accent_hover']};
    }}
    QPushButton#PrimaryButton:disabled {{
        background-color: {p['neutral_bg']};
        border-color: {p['border']};
        color: {p['muted']};
    }}
    QPushButton#VpnButton {{
        background-color: {p['vpn']};
        border: 1px solid {p['vpn']};
        color: #FFFFFF;
        font-weight: 600;
    }}
    QPushButton#VpnButton:hover {{
        background-color: {p['vpn_border']};
    }}
    QPushButton#DangerButton {{
        background-color: transparent;
        border: 1px solid {p['err_border']};
        color: {p['err_fg']};
    }}
    QPushButton#DangerButton:hover {{
        background-color: {p['err_bg']};
        border-color: {p['danger']};
    }}
    QPushButton#GhostButton {{
        background-color: transparent;
        border: 1px solid {p['border']};
        border-radius: 4px;
        color: {p['text_secondary']};
        padding: 3px 9px;
    }}
    QPushButton#GhostButton:hover {{
        background-color: {p['surface_alt']};
        border-color: {p['border_strong']};
        color: {p['text']};
    }}
    QPushButton:focus {{
        border: 1px solid {p['focus']};
    }}
    QLineEdit, QPlainTextEdit, QComboBox {{
        background-color: {p['bg']};
        border: 1px solid {p['border_strong']};
        border-radius: 4px;
        padding: 4px 9px;
        color: {p['text']};
        font-size: 12px;
        selection-background-color: {p['selection']};
    }}
    QPlainTextEdit#LogViewer {{
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 11px;
        background-color: {p['bg']};
        border: 1px solid {p['border']};
        border-radius: 4px;
        padding: 8px;
        color: {p['text_secondary']};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{
        border: 1px solid {p['focus']};
    }}
    QComboBox {{
        padding: 4px 10px 4px 26px;
    }}
    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: center left;
        border: none;
        width: 22px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['surface']};
        border: 1px solid {p['border_strong']};
        selection-background-color: {p['selection']};
        color: {p['text']};
    }}
    QTableWidget {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        gridline-color: {p['border']};
        alternate-background-color: {p['surface_alt']};
        selection-background-color: {p['selection']};
        selection-color: {p['text']};
        font-size: 12px;
        outline: 0;
    }}
    QTableWidget::item {{
        padding: 4px 8px;
        border-bottom: 1px solid {p['border']};
    }}
    QHeaderView::section {{
        background-color: {p['surface_alt']};
        color: {p['muted']};
        border: none;
        border-bottom: 1px solid {p['border_strong']};
        padding: 6px 8px;
        font-weight: 600;
        font-size: 11px;
    }}
    QCheckBox {{
        spacing: 8px;
        font-size: 12px;
    }}
    QCheckBox::indicator {{
        width: 14px;
        height: 14px;
        border: 1px solid {p['border_strong']};
        border-radius: 3px;
        background-color: {p['bg']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border-color: {p['accent']};
    }}
    QScrollArea {{
        border: none;
        background: transparent;
    }}
    QScrollArea > QWidget > QWidget {{
        background: transparent;
    }}
    QWidget#ScrollBody {{
        background-color: transparent;
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: {p['scrollbar']};
        border-radius: 3px;
        min-height: 24px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p['scrollbar_hover']};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:horizontal {{
        background: {p['scrollbar']};
        border-radius: 3px;
        min-width: 24px;
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}
    QProgressBar {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 2px;
    }}
    QProgressBar::chunk {{
        background-color: {p['accent']};
        border-radius: 1px;
    }}
    QToolTip {{
        background-color: {p['surface']};
        color: {p['text']};
        border: 1px solid {p['border_strong']};
        padding: 4px 8px;
        font-size: 11px;
    }}
    QLabel[badge="ok"] {{
        background-color: {p['ok_bg']};
        color: {p['ok_fg']};
        border: 1px solid {p['ok_border']};
        border-radius: 3px;
        padding: 1px 7px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="warn"] {{
        background-color: {p['warn_bg']};
        color: {p['warn_fg']};
        border: 1px solid {p['warn_border']};
        border-radius: 3px;
        padding: 1px 7px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="err"] {{
        background-color: {p['err_bg']};
        color: {p['err_fg']};
        border: 1px solid {p['err_border']};
        border-radius: 3px;
        padding: 1px 7px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="info"] {{
        background-color: {p['info_bg']};
        color: {p['info_fg']};
        border: 1px solid {p['info_border']};
        border-radius: 3px;
        padding: 1px 7px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="neutral"] {{
        background-color: {p['neutral_bg']};
        color: {p['neutral_fg']};
        border: 1px solid {p['neutral_border']};
        border-radius: 3px;
        padding: 1px 7px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[dot="ok"] {{
        background-color: {p['ok_fg']};
        border-radius: 3px;
    }}
    QLabel[dot="warn"] {{
        background-color: {p['warn_fg']};
        border-radius: 3px;
    }}
    QLabel[dot="err"] {{
        background-color: {p['err_fg']};
        border-radius: 3px;
    }}
    QLabel[dot="info"] {{
        background-color: {p['info_fg']};
        border-radius: 3px;
    }}
    QLabel[dot="neutral"] {{
        background-color: {p['muted']};
        border-radius: 3px;
    }}
    """
