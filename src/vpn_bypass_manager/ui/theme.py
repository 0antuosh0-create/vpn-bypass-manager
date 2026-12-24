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
        "bg": "#0E1015",
        "sidebar": "#13161D",
        "topbar": "#13161D",
        "surface": "#181C24",
        "surface_alt": "#1F242E",
        "border": "#262B36",
        "border_strong": "#373E4E",
        "border_hover": "#454E61",
        "hairline": "#232833",
        "lane": "#12151C",
        "text": "#F1F5F9",
        "text_secondary": "#B9C3D1",
        "muted": "#8A96A8",
        "accent": "#2DD4BF",
        "accent_hover": "#5EEAD4",
        "accent_pressed": "#1FB6A3",
        "accent_soft": "#122926",
        "accent_border": "#1F5B54",
        "accent_text": "#06201C",
        "vpn": "#38BDF8",
        "vpn_hover": "#5FCBFA",
        "vpn_bg": "#112230",
        "vpn_border": "#214A68",
        "danger": "#E05D5D",
        "danger_hover": "#EA7070",
        "ok_bg": "#102822",
        "ok_fg": "#5EEAD4",
        "ok_border": "#1E5248",
        "warn_bg": "#2B2112",
        "warn_fg": "#F0BA63",
        "warn_border": "#59431F",
        "err_bg": "#2C181C",
        "err_fg": "#F08A8A",
        "err_border": "#5B2C34",
        "info_bg": "#122234",
        "info_fg": "#7DD3FC",
        "info_border": "#24496B",
        "neutral_bg": "#1F2530",
        "neutral_fg": "#A2AEBF",
        "neutral_border": "#2E3645",
        "row_hover": "#212631",
        "selection": "#15302D",
        "scrollbar": "#303746",
        "scrollbar_hover": "#434C60",
        "focus": "#2DD4BF",
        "icon_muted": "#8A96A8",
        "icon_active": "#F1F5F9",
        "physical": "#7C889C",
        "inferred": "#E5B45D",
    },
    "light": {
        "bg": "#F4F5F7",
        "sidebar": "#ECEEF2",
        "topbar": "#FFFFFF",
        "surface": "#FFFFFF",
        "surface_alt": "#F7F8FA",
        "border": "#E1E5EC",
        "border_strong": "#C8CFD9",
        "border_hover": "#A9B2C0",
        "hairline": "#E8EBF0",
        "lane": "#EEF0F4",
        "text": "#111827",
        "text_secondary": "#374151",
        "muted": "#5A6577",
        "accent": "#0F766E",
        "accent_hover": "#0D635C",
        "accent_pressed": "#0B5F58",
        "accent_soft": "#E6F4F1",
        "accent_border": "#88C2B9",
        "accent_text": "#FFFFFF",
        "vpn": "#0284C7",
        "vpn_hover": "#0369A1",
        "vpn_bg": "#E9F4FB",
        "vpn_border": "#93C8E8",
        "danger": "#B91C1C",
        "danger_hover": "#DC2626",
        "ok_bg": "#E6F4F1",
        "ok_fg": "#0F6B62",
        "ok_border": "#99CBC3",
        "warn_bg": "#FBF3E2",
        "warn_fg": "#8A5300",
        "warn_border": "#DFC08A",
        "err_bg": "#FBEAEA",
        "err_fg": "#991B1B",
        "err_border": "#DDB0B0",
        "info_bg": "#EAF4FB",
        "info_fg": "#075985",
        "info_border": "#9BC8E4",
        "neutral_bg": "#ECEFF4",
        "neutral_fg": "#475569",
        "neutral_border": "#D1D7E0",
        "row_hover": "#F1F3F6",
        "selection": "#E0F2EF",
        "scrollbar": "#C5CBD6",
        "scrollbar_hover": "#A5AEBC",
        "focus": "#0F766E",
        "icon_muted": "#5A6577",
        "icon_active": "#111827",
        "physical": "#64748B",
        "inferred": "#B45309",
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
    QFrame#MetricTile:hover {{
        border-color: {p['border_strong']};
    }}
    QFrame#MetricAccent {{
        background-color: transparent;
        border: none;
    }}
    QFrame#MetricAccent[level="ok"] {{
        background-color: {p['ok_fg']};
        border-radius: 1px;
    }}
    QFrame#MetricAccent[level="info"] {{
        background-color: {p['vpn']};
        border-radius: 1px;
    }}
    QFrame#MetricAccent[level="warn"] {{
        background-color: {p['warn_fg']};
        border-radius: 1px;
    }}
    QFrame#ClientCard {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#ClientCard:hover {{
        border-color: {p['border_strong']};
    }}
    QFrame#ClientCard[state="connected"] {{
        border: 1px solid {p['accent_border']};
        border-right: 3px solid {p['accent']};
    }}
    QFrame#ClientCard[state="running"] {{
        border: 1px solid {p['vpn_border']};
        border-right: 3px solid {p['vpn']};
    }}
    QFrame#InspectorDrawer {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#InspectorFooter {{
        background-color: {p['surface']};
        border-top: 1px solid {p['hairline']};
        border-bottom-left-radius: 8px;
        border-bottom-right-radius: 8px;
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
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#ModeCard:hover {{
        border-color: {p['border_strong']};
    }}
    QFrame#ModeCard[selected="direct"] {{
        background-color: {p['surface']};
        border: 1px solid {p['accent_border']};
        border-right: 3px solid {p['accent']};
        border-radius: 8px;
    }}
    QFrame#ModeCard[selected="vpn"] {{
        background-color: {p['surface']};
        border: 1px solid {p['vpn_border']};
        border-right: 3px solid {p['vpn']};
        border-radius: 8px;
    }}
    QFrame#EmptyState {{
        background-color: {p['surface_alt']};
        border: 1px dashed {p['border_strong']};
        border-radius: 8px;
    }}
    QFrame#WarningBanner {{
        background-color: {p['warn_bg']};
        border: 1px solid {p['warn_border']};
        border-radius: 6px;
    }}
    QFrame#SuccessBanner {{
        background-color: {p['ok_bg']};
        border: 1px solid {p['ok_border']};
        border-radius: 6px;
    }}
    QFrame#ErrorBanner {{
        background-color: {p['err_bg']};
        border: 1px solid {p['err_border']};
        border-radius: 6px;
    }}
    QFrame#InfoBanner {{
        background-color: {p['info_bg']};
        border: 1px solid {p['info_border']};
        border-radius: 6px;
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
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 5px 14px;
        color: {p['text']};
        font-size: 12px;
        font-weight: 500;
        min-height: 22px;
    }}
    QPushButton:hover {{
        background-color: {p['row_hover']};
        border-color: {p['border_strong']};
    }}
    QPushButton:pressed {{
        background-color: {p['neutral_bg']};
        border-color: {p['border_hover']};
    }}
    QPushButton:disabled {{
        color: {p['muted']};
        background-color: {p['bg']};
        border-color: {p['border']};
    }}
    QPushButton[compact="true"] {{
        padding: 3px 10px;
        font-size: 11.5px;
        min-height: 18px;
        border-radius: 5px;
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
    QPushButton#PrimaryButton:pressed {{
        background-color: {p['accent_pressed']};
        border-color: {p['accent_pressed']};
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
        background-color: {p['vpn_hover']};
        border-color: {p['vpn_hover']};
    }}
    QPushButton#VpnButton:pressed {{
        background-color: {p['vpn_border']};
        border-color: {p['vpn_border']};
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
    QPushButton#DangerButton:pressed {{
        background-color: {p['err_bg']};
        border-color: {p['danger']};
        color: {p['danger']};
    }}
    QPushButton#GhostButton {{
        background-color: transparent;
        border: 1px solid {p['border']};
        border-radius: 6px;
        color: {p['text_secondary']};
        padding: 4px 10px;
        min-height: 20px;
    }}
    QPushButton#GhostButton:hover {{
        background-color: {p['surface_alt']};
        border-color: {p['border_hover']};
        color: {p['text']};
    }}
    QPushButton#GhostButton:pressed {{
        background-color: {p['neutral_bg']};
        border-color: {p['border_hover']};
    }}
    QPushButton:focus {{
        border: 1px solid {p['focus']};
    }}
    QLineEdit, QPlainTextEdit, QComboBox {{
        background-color: {p['bg']};
        border: 1px solid {p['border_strong']};
        border-radius: 6px;
        padding: 5px 10px;
        color: {p['text']};
        font-size: 12px;
        selection-background-color: {p['selection']};
    }}
    QLineEdit:hover, QComboBox:hover {{
        border-color: {p['border_hover']};
    }}
    QLineEdit, QComboBox {{
        min-height: 20px;
    }}
    QPlainTextEdit#LogViewer {{
        font-family: "Cascadia Mono", "Consolas", monospace;
        font-size: 11px;
        background-color: {p['bg']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 10px;
        color: {p['text_secondary']};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{
        border: 1px solid {p['focus']};
    }}
    QComboBox {{
        padding: 5px 10px 5px 28px;
    }}
    QComboBox::drop-down {{
        subcontrol-origin: padding;
        subcontrol-position: center left;
        border: none;
        width: 24px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['surface']};
        border: 1px solid {p['border_strong']};
        border-radius: 6px;
        selection-background-color: {p['selection']};
        color: {p['text']};
        padding: 4px;
    }}
    QTableWidget {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        gridline-color: {p['hairline']};
        alternate-background-color: {p['surface_alt']};
        selection-background-color: {p['selection']};
        selection-color: {p['text']};
        font-size: 12px;
        outline: 0;
    }}
    QTableWidget::item {{
        padding: 5px 10px;
        border-bottom: 1px solid {p['hairline']};
    }}
    QTableWidget::item:hover {{
        background-color: {p['row_hover']};
    }}
    QTableWidget::item:selected {{
        background-color: {p['selection']};
        color: {p['text']};
    }}
    QHeaderView::section {{
        background-color: {p['surface_alt']};
        color: {p['muted']};
        border: none;
        border-bottom: 1px solid {p['border_strong']};
        padding: 7px 10px;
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
    QCheckBox::indicator:hover {{
        border-color: {p['focus']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border-color: {p['accent']};
    }}
    QCheckBox::indicator:checked:hover {{
        background-color: {p['accent_hover']};
        border-color: {p['accent_hover']};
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
        border-radius: 6px;
        padding: 4px 8px;
        font-size: 11px;
    }}
    QLabel[badge="ok"] {{
        background-color: {p['ok_bg']};
        color: {p['ok_fg']};
        border: 1px solid {p['ok_border']};
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="warn"] {{
        background-color: {p['warn_bg']};
        color: {p['warn_fg']};
        border: 1px solid {p['warn_border']};
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="err"] {{
        background-color: {p['err_bg']};
        color: {p['err_fg']};
        border: 1px solid {p['err_border']};
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="info"] {{
        background-color: {p['info_bg']};
        color: {p['info_fg']};
        border: 1px solid {p['info_border']};
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 600;
    }}
    QLabel[badge="neutral"] {{
        background-color: {p['neutral_bg']};
        color: {p['neutral_fg']};
        border: 1px solid {p['neutral_border']};
        border-radius: 4px;
        padding: 2px 8px;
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
