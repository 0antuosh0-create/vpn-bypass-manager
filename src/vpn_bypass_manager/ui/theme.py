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
        "bg": "#0C0D0F",
        "sidebar": "#101114",
        "topbar": "#101114",
        "surface": "#141619",
        "surface_alt": "#191B1F",
        "border": "#22252A",
        "border_strong": "#2E3239",
        "border_hover": "#3E434D",
        "hairline": "#1C1E23",
        "lane": "#0F1013",
        "text": "#F2F3F5",
        "text_secondary": "#B4B9C3",
        "muted": "#7A808C",
        "accent": "#3B9E7E",
        "accent_hover": "#4AB392",
        "accent_pressed": "#2E8267",
        "accent_soft": "#13201C",
        "accent_border": "#234237",
        "accent_text": "#FFFFFF",
        "vpn": "#5B8FC9",
        "vpn_hover": "#6DA0D8",
        "vpn_bg": "#131B24",
        "vpn_border": "#25364A",
        "danger": "#CC6B6B",
        "danger_hover": "#D87C7C",
        "ok_bg": "#111E1A",
        "ok_fg": "#5AB394",
        "ok_border": "#213B32",
        "warn_bg": "#1F1A12",
        "warn_fg": "#C99A4E",
        "warn_border": "#3E321D",
        "err_bg": "#211516",
        "err_fg": "#D07676",
        "err_border": "#422729",
        "info_bg": "#131A22",
        "info_fg": "#7EA6D0",
        "info_border": "#263547",
        "neutral_bg": "#1A1D22",
        "neutral_fg": "#959BA6",
        "neutral_border": "#282C33",
        "row_hover": "#1A1D22",
        "selection": "#162420",
        "scrollbar": "#2B2F36",
        "scrollbar_hover": "#3D424C",
        "focus": "#3B9E7E",
        "icon_muted": "#7A808C",
        "icon_active": "#F2F3F5",
        "physical": "#686F7C",
        "inferred": "#B58D4C",
    },
    "light": {
        "bg": "#FAFAFA",
        "sidebar": "#F4F4F5",
        "topbar": "#FFFFFF",
        "surface": "#FFFFFF",
        "surface_alt": "#F5F5F6",
        "border": "#E5E7EB",
        "border_strong": "#D1D5DB",
        "border_hover": "#9CA3AF",
        "hairline": "#EFEFF1",
        "lane": "#F3F3F4",
        "text": "#171717",
        "text_secondary": "#404040",
        "muted": "#6B7280",
        "accent": "#1E7A5F",
        "accent_hover": "#17634C",
        "accent_pressed": "#13523F",
        "accent_soft": "#ECF5F1",
        "accent_border": "#A8D0C2",
        "accent_text": "#FFFFFF",
        "vpn": "#2F669E",
        "vpn_hover": "#255482",
        "vpn_bg": "#F0F5FA",
        "vpn_border": "#B8CFE6",
        "danger": "#B44343",
        "danger_hover": "#993434",
        "ok_bg": "#EEF6F2",
        "ok_fg": "#1D6B53",
        "ok_border": "#BDDACC",
        "warn_bg": "#FBF6EB",
        "warn_fg": "#8A5E1A",
        "warn_border": "#E4D1AA",
        "err_bg": "#FBF1F1",
        "err_fg": "#9A3434",
        "err_border": "#E5C1C1",
        "info_bg": "#F1F5FA",
        "info_fg": "#285785",
        "info_border": "#C2D4E6",
        "neutral_bg": "#F1F2F4",
        "neutral_fg": "#525866",
        "neutral_border": "#E1E4E8",
        "row_hover": "#F4F5F6",
        "selection": "#E8F2EE",
        "scrollbar": "#D4D7DD",
        "scrollbar_hover": "#B0B6C0",
        "focus": "#1E7A5F",
        "icon_muted": "#6B7280",
        "icon_active": "#171717",
        "physical": "#7A828F",
        "inferred": "#9B7128",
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
    QFrame#ClientCard {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
    }}
    QFrame#ClientCard:hover {{
        border-color: {p['border_strong']};
    }}
    QFrame#ClientCard[state="connected"] {{
        border-color: {p['border_strong']};
    }}
    QFrame#ClientCard[state="running"] {{
        border-color: {p['border']};
    }}
    QFrame#InspectorDrawer {{
        background-color: {p['surface']};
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
        border: 1px solid {p['border_strong']};
        border-right: 2px solid {p['accent']};
        border-radius: 8px;
    }}
    QFrame#ModeCard[selected="vpn"] {{
        background-color: {p['surface']};
        border: 1px solid {p['border_strong']};
        border-right: 2px solid {p['vpn']};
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
        background-color: transparent;
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 5px 14px;
        color: {p['text_secondary']};
        font-size: 12px;
        font-weight: 500;
        min-height: 22px;
    }}
    QPushButton:hover {{
        background-color: {p['surface_alt']};
        border-color: {p['border_strong']};
        color: {p['text']};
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
        border: 1px solid transparent;
        border-radius: 6px;
        color: {p['muted']};
        padding: 4px 10px;
        min-height: 20px;
    }}
    QPushButton#GhostButton:hover {{
        background-color: {p['surface_alt']};
        border-color: {p['border']};
        color: {p['text']};
    }}
    QPushButton#GhostButton:pressed {{
        background-color: {p['neutral_bg']};
        border-color: {p['border_strong']};
    }}
    QFrame#SegmentedBar {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 7px;
    }}
    QPushButton#SegBtn {{
        background-color: transparent;
        border: 1px solid transparent;
        border-radius: 5px;
        padding: 4px 14px;
        min-height: 20px;
        color: {p['muted']};
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#SegBtn:hover {{
        color: {p['text']};
        background-color: transparent;
    }}
    QPushButton#SegBtn:checked {{
        background-color: {p['surface']};
        border: 1px solid {p['border_strong']};
        color: {p['text']};
        font-weight: 600;
    }}
    QPushButton#FilterChip {{
        background-color: transparent;
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 4px 14px;
        min-height: 20px;
        min-width: 108px;
        color: {p['muted']};
        font-size: 11px;
        font-weight: 500;
    }}
    QPushButton#FilterChip:hover {{
        border-color: {p['border_strong']};
        color: {p['text']};
        background-color: {p['surface_alt']};
    }}
    QPushButton#FilterChip:checked {{
        background-color: {p['accent_soft']};
        border: 1px solid {p['accent_border']};
        color: {p['accent']};
        font-weight: 600;
    }}
    QListWidget#ServerList {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        padding: 3px;
        outline: 0;
    }}
    QListWidget#ServerList::item {{
        border: 1px solid transparent;
        border-radius: 6px;
        padding: 0px;
        margin: 1px 0px;
    }}
    QListWidget#ServerList::item:hover {{
        background-color: {p['row_hover']};
    }}
    QListWidget#ServerList::item:selected {{
        background-color: {p['selection']};
        border: 1px solid {p['accent_border']};
    }}
    QPushButton#GroupChip {{
        background-color: transparent;
        border: 1px solid {p['border']};
        border-radius: 5px;
        padding: 2px 9px;
        min-height: 18px;
        color: {p['muted']};
        font-size: 10.5px;
        font-weight: 500;
    }}
    QPushButton#GroupChip:hover {{
        border-color: {p['border_strong']};
        color: {p['text']};
        background-color: {p['surface_alt']};
    }}
    QPushButton#GroupChip:checked {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border_strong']};
        color: {p['text']};
        font-weight: 600;
    }}
    QPushButton#QuickChip {{
        background-color: transparent;
        border: 1px dashed {p['border_strong']};
        border-radius: 5px;
        padding: 1px 8px;
        min-height: 16px;
        color: {p['muted']};
        font-size: 10.5px;
    }}
    QPushButton#QuickChip:hover {{
        border-style: solid;
        border-color: {p['accent_border']};
        color: {p['accent']};
        background-color: {p['accent_soft']};
    }}
    QPushButton#DisclosureBtn {{
        background-color: transparent;
        border: none;
        padding: 2px 0px;
        min-height: 18px;
        color: {p['muted']};
        font-size: 11px;
        font-weight: 500;
        text-align: right;
    }}
    QPushButton#DisclosureBtn:hover {{
        color: {p['text']};
    }}
    QPushButton#HelpBtn {{
        background-color: transparent;
        border: 1px solid {p['border']};
        border-radius: 13px;
        min-width: 26px;
        max-width: 26px;
        min-height: 26px;
        max-height: 26px;
        padding: 0px;
        color: {p['muted']};
        font-size: 12.5px;
        font-weight: 700;
    }}
    QPushButton#HelpBtn:hover {{
        background-color: {p['surface_alt']};
        border-color: {p['border_strong']};
        color: {p['text']};
    }}
    QFrame#RouteTesterBar {{
        background-color: {p['surface_alt']};
        border: 1px solid {p['border']};
        border-radius: 7px;
    }}
    QFrame#GroupHeaderRow {{
        background-color: {p['surface_alt']};
        border-bottom: 1px solid {p['hairline']};
        border-radius: 4px;
    }}
    QLabel#GroupHeaderLabel {{
        color: {p['muted']};
        font-size: 10.5px;
        font-weight: 600;
    }}
    QPushButton:focus {{
        border: 1px solid {p['focus']};
    }}
    QLineEdit, QPlainTextEdit, QComboBox {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 5px 10px;
        color: {p['text']};
        font-size: 12px;
        selection-background-color: {p['selection']};
    }}
    QLineEdit:hover, QComboBox:hover {{
        border-color: {p['border_strong']};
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
        border: 1px solid transparent;
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 500;
    }}
    QLabel[badge="warn"] {{
        background-color: {p['warn_bg']};
        color: {p['warn_fg']};
        border: 1px solid transparent;
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 500;
    }}
    QLabel[badge="err"] {{
        background-color: {p['err_bg']};
        color: {p['err_fg']};
        border: 1px solid transparent;
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 500;
    }}
    QLabel[badge="info"] {{
        background-color: {p['info_bg']};
        color: {p['info_fg']};
        border: 1px solid transparent;
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 500;
    }}
    QLabel[badge="neutral"] {{
        background-color: {p['neutral_bg']};
        color: {p['neutral_fg']};
        border: 1px solid transparent;
        border-radius: 4px;
        padding: 2px 8px;
        font-size: 10.5px;
        font-weight: 500;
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
