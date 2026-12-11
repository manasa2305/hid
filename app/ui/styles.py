"""
Premium cybersecurity theme for the HID Authenticator desktop app.
Deep midnight navy with electric cyan accents.
"""

COLORS = {
    "bg_main": "#0B1120",
    "bg_sidebar": "#101827",
    "bg_card": "#151F30",
    "bg_elevated": "#1B293B",
    "bg_input": "#0F1A2E",
    "bg_hover": "#1E2D44",
    "bg_selected": "#152238",

    "border": "#1E2D44",
    "border_light": "#2A3A52",
    "border_active": "#00D9FF",

    "accent_cyan": "#00D9FF",
    "accent_blue": "#5B8CFF",
    "accent_green": "#35D07F",
    "accent_orange": "#FFB547",
    "accent_red": "#FF5364",
    "accent_purple": "#A78BFA",

    "text_primary": "#F1F5FC",
    "text_secondary": "#91A3BA",
    "text_muted": "#5A6B82",
    "text_inverse": "#0B1120",

    "status_safe": "#35D07F",
    "status_warn": "#FFB547",
    "status_danger": "#FF5364",
    "status_info": "#5B8CFF",

    "button_primary": "#00D9FF",
    "button_primary_hover": "#33E1FF",
    "button_approve": "#35D07F",
    "button_approve_hover": "#45E08F",
    "button_danger": "#FF5364",
    "button_danger_hover": "#FF7A87",

    # Legacy aliases for backward compatibility
    "bg_primary": "#0B1120",
    "bg_secondary": "#101827",
    "bg_tertiary": "#1B293B",
    "accent_blue_legacy": "#5B8CFF",
}

FONT_FAMILY = "'Segoe UI', 'Inter', 'SF Pro Display', system-ui, sans-serif"
FONT_MONO = "'Cascadia Code', 'JetBrains Mono', 'Consolas', monospace"

STYLESHEET = f"""
/* === Global === */
QMainWindow {{
    background-color: {COLORS['bg_main']};
    color: {COLORS['text_primary']};
}}

QWidget {{
    color: {COLORS['text_primary']};
    font-family: {FONT_FAMILY};
    font-size: 13px;
    outline: none;
}}

QWidget#sidebar {{
    background-color: {COLORS['bg_sidebar']};
    border-right: 1px solid {COLORS['border']};
}}

QWidget#pageContent {{
    background-color: {COLORS['bg_main']};
}}

/* === Cards === */
QFrame#card {{
    background-color: {COLORS['bg_card']};
    border: 1px solid {COLORS['border']};
    border-radius: 10px;
}}

QFrame#card_elevated {{
    background-color: {COLORS['bg_elevated']};
    border: 1px solid {COLORS['border_light']};
    border-radius: 10px;
}}

QFrame#hero_card {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #0D1F3C, stop:0.5 #0F2847, stop:1 #0D1F3C);
    border: 1px solid {COLORS['border_light']};
    border-radius: 12px;
}}

QFrame#sidebar_separator {{
    background-color: {COLORS['border']};
    max-height: 1px;
}}

/* === Labels === */
QLabel {{
    color: {COLORS['text_primary']};
    background: transparent;
}}

QLabel#heading {{
    font-size: 20px;
    font-weight: 700;
    color: {COLORS['text_primary']};
}}

QLabel#subheading {{
    font-size: 13px;
    color: {COLORS['text_secondary']};
}}

QLabel#muted {{
    color: {COLORS['text_muted']};
    font-size: 12px;
}}

QLabel#page_title {{
    font-size: 22px;
    font-weight: 700;
    color: {COLORS['text_primary']};
}}

QLabel#page_subtitle {{
    font-size: 13px;
    color: {COLORS['text_secondary']};
}}

QLabel#metric_value {{
    font-size: 28px;
    font-weight: 700;
}}

QLabel#metric_label {{
    font-size: 11px;
    font-weight: 600;
    color: {COLORS['text_muted']};
    text-transform: uppercase;
    letter-spacing: 1px;
}}

QLabel#section_title {{
    font-size: 14px;
    font-weight: 600;
    color: {COLORS['text_secondary']};
}}

/* === Status Labels === */
QLabel#statusSafe {{
    color: {COLORS['accent_green']};
    font-weight: bold;
}}

QLabel#statusWarn {{
    color: {COLORS['accent_orange']};
    font-weight: bold;
}}

QLabel#statusDanger {{
    color: {COLORS['accent_red']};
    font-weight: bold;
}}

/* === Buttons === */
QPushButton {{
    background-color: {COLORS['bg_elevated']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border_light']};
    border-radius: 8px;
    padding: 8px 18px;
    font-size: 13px;
    font-weight: 500;
    min-height: 20px;
}}

QPushButton:hover {{
    background-color: {COLORS['bg_hover']};
    border-color: {COLORS['accent_cyan']};
}}

QPushButton:pressed {{
    background-color: {COLORS['bg_selected']};
}}

QPushButton#primary {{
    background-color: {COLORS['button_primary']};
    border-color: {COLORS['button_primary']};
    color: {COLORS['text_inverse']};
    font-weight: 700;
}}

QPushButton#primary:hover {{
    background-color: {COLORS['button_primary_hover']};
}}

QPushButton#approve {{
    background-color: {COLORS['button_approve']};
    border-color: {COLORS['button_approve']};
    color: {COLORS['text_inverse']};
    font-weight: 700;
}}

QPushButton#approve:hover {{
    background-color: {COLORS['button_approve_hover']};
}}

QPushButton#danger {{
    background-color: {COLORS['button_danger']};
    border-color: {COLORS['button_danger']};
    color: white;
    font-weight: 700;
}}

QPushButton#danger:hover {{
    background-color: {COLORS['button_danger_hover']};
}}

QPushButton#sidebar_btn {{
    background-color: transparent;
    color: {COLORS['text_secondary']};
    border: none;
    border-radius: 8px;
    padding: 10px 16px;
    font-size: 13px;
    font-weight: 500;
    text-align: left;
}}

QPushButton#sidebar_btn:hover {{
    background-color: {COLORS['bg_hover']};
    color: {COLORS['text_primary']};
}}

QPushButton#sidebar_btn_active {{
    background-color: {COLORS['bg_selected']};
    color: {COLORS['accent_cyan']};
    border: none;
    border-radius: 8px;
    padding: 10px 16px;
    font-size: 13px;
    font-weight: 600;
    text-align: left;
    border-left: 3px solid {COLORS['accent_cyan']};
}}

QPushButton#icon_btn {{
    background-color: transparent;
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
    padding: 6px;
    min-width: 32px;
    min-height: 32px;
    max-width: 32px;
    max-height: 32px;
}}

QPushButton#icon_btn:hover {{
    background-color: {COLORS['bg_hover']};
    border-color: {COLORS['accent_cyan']};
}}

/* === Inputs === */
QLineEdit {{
    background-color: {COLORS['bg_input']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
    padding: 9px 14px;
    font-size: 13px;
    selection-background-color: {COLORS['accent_blue']};
}}

QLineEdit:focus {{
    border-color: {COLORS['accent_cyan']};
}}

QLineEdit::placeholder {{
    color: {COLORS['text_muted']};
}}

/* === Tables === */
QTableWidget {{
    background-color: {COLORS['bg_card']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border']};
    border-radius: 10px;
    gridline-color: {COLORS['border']};
    selection-background-color: {COLORS['bg_selected']};
    alternate-background-color: {COLORS['bg_elevated']};
}}

QTableWidget::item {{
    padding: 8px 12px;
    border-bottom: 1px solid {COLORS['border']};
}}

QTableWidget::item:selected {{
    background-color: {COLORS['bg_selected']};
    color: {COLORS['text_primary']};
}}

QHeaderView::section {{
    background-color: {COLORS['bg_elevated']};
    color: {COLORS['text_muted']};
    border: none;
    border-bottom: 1px solid {COLORS['border_light']};
    padding: 10px 12px;
    font-weight: 600;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}}

/* === Scrollbars === */
QScrollBar:vertical {{
    background-color: transparent;
    width: 8px;
    border: none;
    margin: 4px 0;
}}

QScrollBar::handle:vertical {{
    background-color: {COLORS['border']};
    border-radius: 4px;
    min-height: 24px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {COLORS['border_light']};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0;
}}

QScrollBar:horizontal {{
    background-color: transparent;
    height: 8px;
    border: none;
}}

QScrollBar::handle:horizontal {{
    background-color: {COLORS['border']};
    border-radius: 4px;
    min-width: 24px;
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0;
}}

QScrollArea {{
    border: none;
    background: transparent;
}}

/* === Combo Box === */
QComboBox {{
    background-color: {COLORS['bg_input']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border']};
    border-radius: 8px;
    padding: 8px 14px;
    min-height: 20px;
}}

QComboBox:hover {{
    border-color: {COLORS['border_light']};
}}

QComboBox::drop-down {{
    border: none;
    width: 28px;
}}

QComboBox QAbstractItemView {{
    background-color: {COLORS['bg_elevated']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border_light']};
    selection-background-color: {COLORS['bg_selected']};
    outline: none;
    padding: 4px;
}}

/* === Text Edit === */
QTextEdit, QPlainTextEdit {{
    background-color: {COLORS['bg_input']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border']};
    border-radius: 10px;
    padding: 10px;
    font-family: {FONT_MONO};
    font-size: 12px;
}}

/* === Progress Bar === */
QProgressBar {{
    background-color: {COLORS['bg_elevated']};
    border: none;
    border-radius: 4px;
    height: 6px;
    text-align: center;
    color: transparent;
}}

QProgressBar::chunk {{
    background-color: {COLORS['accent_cyan']};
    border-radius: 3px;
}}

/* === Tooltip === */
QToolTip {{
    background-color: {COLORS['bg_elevated']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border_light']};
    padding: 8px 12px;
    border-radius: 6px;
    font-size: 12px;
}}

/* === Splitter === */
QSplitter::handle {{
    background-color: {COLORS['border']};
    height: 1px;
}}

/* === Menu === */
QMenu {{
    background-color: {COLORS['bg_elevated']};
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border_light']};
    border-radius: 8px;
    padding: 6px;
}}

QMenu::item {{
    padding: 8px 20px;
    border-radius: 4px;
}}

QMenu::item:selected {{
    background-color: {COLORS['bg_selected']};
}}

QMenu::separator {{
    height: 1px;
    background-color: {COLORS['border']};
    margin: 4px 8px;
}}

/* === Group Box === */
QGroupBox {{
    color: {COLORS['text_primary']};
    border: 1px solid {COLORS['border']};
    border-radius: 10px;
    margin-top: 16px;
    padding-top: 24px;
    font-weight: 600;
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 0 10px;
    color: {COLORS['text_secondary']};
}}
"""
