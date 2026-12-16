"""NEXORIS design tokens and the Qt stylesheet derived from them.

The same tokens are used by the KDE colour scheme, the Konsole profile and the
wallpaper (config/branding), so the whole desktop reads as one system.
"""

from __future__ import annotations

TOKENS = {
    "bg0": "#07090D",      # window background (near black)
    "bg1": "#0C1016",      # sidebar / panels
    "bg2": "#121821",      # cards
    "bg3": "#1A2230",      # inputs, hover
    "border": "#222C3B",
    "text": "#E6EDF5",
    "muted": "#8A97AA",
    "cyan": "#00D4FF",     # primary accent
    "blue": "#2F7BFF",     # secondary accent
    "purple": "#8B5CF6",   # highlight
    "ok": "#22C55E",
    "warn": "#F5A524",
    "bad": "#F04452",
}

RISK_COLORS = {"passive": TOKENS["ok"], "active": TOKENS["cyan"], "intrusive": TOKENS["warn"], "exploit": TOKENS["bad"]}
SEVERITY_COLORS = {"info": TOKENS["muted"], "low": TOKENS["ok"], "medium": TOKENS["warn"],
                   "high": "#FF7A33", "critical": TOKENS["bad"]}

FONT_STACK = '"Inter", "Noto Sans", "DejaVu Sans", sans-serif'
MONO_STACK = '"JetBrains Mono", "DejaVu Sans Mono", monospace'


def stylesheet() -> str:
    t = TOKENS
    return f"""
    * {{ font-family: {FONT_STACK}; font-size: 10pt; color: {t['text']}; }}
    QMainWindow, QWidget#Page {{ background: {t['bg0']}; }}
    QWidget#Sidebar {{ background: {t['bg1']}; border-right: 1px solid {t['border']}; }}
    QLabel#Brand {{ font-size: 15pt; font-weight: 700; letter-spacing: 3px; color: {t['text']}; }}
    QLabel#BrandSub {{ color: {t['muted']}; font-size: 8pt; letter-spacing: 1px; }}
    QListWidget#Nav {{ background: transparent; border: none; outline: none; }}
    QListWidget#Nav::item {{ padding: 9px 14px; border-radius: 8px; margin: 2px 8px; color: {t['muted']}; }}
    QListWidget#Nav::item:hover {{ background: {t['bg3']}; color: {t['text']}; }}
    QListWidget#Nav::item:selected {{ background: {t['bg3']}; color: {t['cyan']};
        border-left: 3px solid {t['cyan']}; }}
    QLabel#PageTitle {{ font-size: 18pt; font-weight: 700; }}
    QLabel#PageSubtitle {{ color: {t['muted']}; }}
    QLabel#Muted {{ color: {t['muted']}; }}
    QLabel#CardTitle {{ color: {t['muted']}; font-size: 8pt; font-weight: 600; letter-spacing: 1px; }}
    QLabel#CardValue {{ font-size: 17pt; font-weight: 700; }}
    QFrame#Card {{ background: {t['bg2']}; border: 1px solid {t['border']}; border-radius: 12px; }}
    QFrame#Banner {{ background: {t['bg2']}; border: 1px solid {t['purple']}; border-radius: 10px; }}
    QProgressBar {{ background: {t['bg3']}; border: none; border-radius: 4px; height: 8px; max-height: 8px; }}
    QProgressBar::chunk {{ border-radius: 4px; background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 {t['blue']}, stop:1 {t['cyan']}); }}
    QLineEdit, QComboBox, QPlainTextEdit, QTextEdit, QDateEdit, QSpinBox {{
        background: {t['bg3']}; border: 1px solid {t['border']}; border-radius: 8px; padding: 6px 8px;
        selection-background-color: {t['blue']}; }}
    QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {{ border: 1px solid {t['cyan']}; }}
    QPlainTextEdit#Console {{ font-family: {MONO_STACK}; font-size: 9pt; background: {t['bg0']}; }}
    QPushButton {{ background: {t['bg3']}; border: 1px solid {t['border']}; border-radius: 8px; padding: 7px 14px; }}
    QPushButton:hover {{ border-color: {t['cyan']}; }}
    QPushButton:disabled {{ color: {t['muted']}; border-color: {t['bg3']}; }}
    QPushButton#Primary {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {t['blue']}, stop:1 {t['cyan']});
        color: #001018; font-weight: 700; border: none; }}
    QPushButton#Danger {{ border-color: {t['bad']}; color: {t['bad']}; }}
    QTableWidget, QTreeWidget, QListWidget {{ background: {t['bg2']}; border: 1px solid {t['border']};
        border-radius: 10px; gridline-color: {t['border']}; alternate-background-color: {t['bg1']}; }}
    QListWidget {{ padding: 4px; }}
    QTableWidget::item:selected, QListWidget::item:selected, QTreeWidget::item:selected {{
        background: {t['bg3']}; color: {t['cyan']}; }}
    QHeaderView::section {{ background: {t['bg1']}; color: {t['muted']}; border: none;
        border-bottom: 1px solid {t['border']}; padding: 6px; font-weight: 600; }}
    QScrollBar:vertical {{ background: transparent; width: 10px; }}
    QScrollBar::handle:vertical {{ background: {t['bg3']}; border-radius: 5px; min-height: 30px; }}
    QScrollBar:horizontal {{ background: transparent; height: 10px; }}
    QScrollBar::handle:horizontal {{ background: {t['bg3']}; border-radius: 5px; min-width: 30px; }}
    QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
    QListWidget#Categories::item {{ padding: 7px 10px; border-radius: 6px; margin: 1px 4px; }}
    QTabWidget::pane {{ border: 1px solid {t['border']}; border-radius: 10px; }}
    QTabBar::tab {{ background: transparent; color: {t['muted']}; padding: 8px 14px; }}
    QTabBar::tab:selected {{ color: {t['cyan']}; border-bottom: 2px solid {t['cyan']}; }}
    QToolTip {{ background: {t['bg2']}; border: 1px solid {t['border']}; color: {t['text']}; }}
    QSplitter::handle {{ background: {t['bg0']}; }}
    """
