import sys
import os
import random
import shutil
import threading
from datetime import datetime
from collections import deque, defaultdict

from PySide6.QtWidgets import (
    QApplication, QWidget, QMainWindow, QStackedWidget,
    QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QLineEdit, QPushButton, QFrame,
    QListWidget, QListWidgetItem, QTextEdit, QScrollArea,
    QFileDialog, QMessageBox
)
from PySide6.QtCore import Qt, QTimer, QObject, Signal
from PySide6.QtGui import QFont, QPainter, QColor, QPixmap, QShortcut, QKeySequence

# Hardware-accelerated UI charting (used by the Network Sniffer page)
import pyqtgraph as pg

# --- BACKEND LOGIC (kept as separate, non-GUI modules) ---
from password_backend import PasswordBreachChecker
from email_backend import EmailBreachChecker

# Network Sniffer backend: NetworkSnifferUI is the pure packet-capture
# engine (callback-based — the exact DarkTrace design), plus the CSV
# logger it writes to. The dashboard widget below (SnifferPage) wraps
# it in a Qt-signal bridge (SignalBus) so callbacks from the sniffing
# thread can safely update the GUI on the main thread.
from sniffer import NetworkSnifferUI, log_to_csv, FILE_NAME


# ==============================================================================
# SIGNAL BUS COMMUNICATION SYSTEM
# Bridges the background sniffing thread (which calls gui_callback
# directly from a non-Qt thread) back onto the Qt main thread safely.
# ==============================================================================
class SignalBus(QObject):
    packet_signal = Signal(dict)




# ==============================================================================
# SHARED HELPER: "BACK TO DASHBOARD" BUTTON
# ==============================================================================
def attach_back_button(page_widget, go_back_callback):
    """
    Adds a floating '← DASHBOARD' button to the top-right corner of any
    page widget. Used identically across the Sniffer, Identity, and
    Password pages so navigation behaves the same way everywhere.
    Re-positions itself automatically on resize.
    """
    back_btn = QPushButton("←  DASHBOARD", page_widget)
    back_btn.setObjectName("BackToHubBtn")
    back_btn.setCursor(Qt.PointingHandCursor)
    back_btn.setStyleSheet("""
        QPushButton#BackToHubBtn {
            background-color: rgba(9, 19, 26, 0.92);
            color: #00f0ff;
            border: 1px solid #00f0ff;
            border-radius: 6px;
            padding: 6px 14px;
            font-family: 'Segoe UI';
            font-weight: bold;
            font-size: 10pt;
        }
        QPushButton#BackToHubBtn:hover {
            background-color: rgba(0, 240, 255, 0.18);
        }
    """)
    back_btn.adjustSize()

    def reposition():
        back_btn.move(page_widget.width() - back_btn.width() - 18, 18)
        back_btn.raise_()

    reposition()
    back_btn.show()
    back_btn.clicked.connect(go_back_callback)

    original_resize = page_widget.resizeEvent
    def new_resize_event(event):
        reposition()
        if callable(original_resize):
            original_resize(event)
    page_widget.resizeEvent = new_resize_event

    # Escape key as a backup return path
    shortcut = QShortcut(QKeySequence(Qt.Key_Escape), page_widget)
    shortcut.activated.connect(go_back_callback)

    # Keep references alive
    page_widget._back_btn = back_btn
    page_widget._back_shortcut = shortcut
    return back_btn


# ==============================================================================
# CYBERA INTERACTIVE TOOL CARD (Hub page)
# ==============================================================================
class ToolCard(QFrame):
    def __init__(self, title, description, icon_text, click_callback):
        super().__init__()
        self.click_callback = click_callback
        self.setFixedSize(240, 280)
        self.setObjectName("ToolCard")

        self.setStyleSheet("""
            QFrame#ToolCard {
                background-color: rgba(9, 19, 26, 0.9);
                border: 2px solid #1a3a4a;
                border-radius: 8px;
            }
            QFrame#ToolCard:hover {
                border: 2px solid #00f0ff;
                background-color: rgba(19, 39, 51, 0.9);
            }
            QLabel { color: #8ad1f0; background: transparent; }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 20, 15, 20)
        layout.setAlignment(Qt.AlignCenter)

        self.pic_label = QLabel(icon_text)
        self.pic_label.setFont(QFont("Segoe UI", 48))
        self.pic_label.setAlignment(Qt.AlignCenter)

        self.title_label = QLabel(title)
        self.title_label.setFont(QFont("Segoe UI", 13, QFont.Bold))
        self.title_label.setStyleSheet("color: #00f0ff;")
        self.title_label.setAlignment(Qt.AlignCenter)

        self.desc_label = QLabel(description)
        self.desc_label.setFont(QFont("Segoe UI", 9))
        self.desc_label.setWordWrap(True)
        self.desc_label.setAlignment(Qt.AlignCenter)

        layout.addWidget(self.pic_label)
        layout.addSpacing(10)
        layout.addWidget(self.title_label)
        layout.addWidget(self.desc_label)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.click_callback()


# ==============================================================================
# HUB PAGE (formerly CyberaPortal)
# ==============================================================================
class HubPage(QWidget):
    def __init__(self, open_sniffer_cb, open_identity_cb, open_password_cb):
        super().__init__()
        self.animation_timer = QTimer(self)
        self.animation_timer.timeout.connect(self.update_animation)
        self.animation_timer.start(50)
        self.streams = []
        self.dragon_pixmap = QPixmap("image_708128.png")
        self.init_ui(open_sniffer_cb, open_identity_cb, open_password_cb)

    def init_ui(self, open_sniffer_cb, open_identity_cb, open_password_cb):
        self.setStyleSheet("QLabel#hub_text { color: #8ad1f0; font-family: 'Segoe UI', sans-serif; background: transparent; }")

        master_layout = QVBoxLayout(self)
        master_layout.setAlignment(Qt.AlignCenter)

        header = QLabel("⚡ CYBERA DEEP COMMAND MAIN ENGINE")
        header.setObjectName("hub_text")
        header.setFont(QFont("Segoe UI", 24, QFont.Bold))
        header.setStyleSheet("color: #00f0ff; letter-spacing: 2px;")
        header.setAlignment(Qt.AlignCenter)
        master_layout.addWidget(header)

        subheader = QLabel("Select an automated security protocol to mount standalone module console")
        subheader.setObjectName("hub_text")
        subheader.setFont(QFont("Segoe UI", 11))
        subheader.setStyleSheet("color: #5294b3;")
        subheader.setAlignment(Qt.AlignCenter)
        master_layout.addWidget(subheader)

        master_layout.addSpacing(40)

        grid_layout = QHBoxLayout()
        grid_layout.setSpacing(30)
        grid_layout.setAlignment(Qt.AlignCenter)

        self.card_sniffer = ToolCard("NETWORK SNIFFER", "Passive promiscuous telemetry packet analyzer engine.", "📡", open_sniffer_cb)
        self.card_identity = ToolCard("IDENTITY SCANNER", "OSINT leaks lookup validation across public data arrays.", "📧", open_identity_cb)
        self.card_password = ToolCard("PASSWORD ARMOR", "k-Anonymity cryptographic breach sequence tracking tool.", "🔒", open_password_cb)

        grid_layout.addWidget(self.card_sniffer)
        grid_layout.addWidget(self.card_identity)
        grid_layout.addWidget(self.card_password)

        master_layout.addLayout(grid_layout)
        self.setLayout(master_layout)

    def update_animation(self):
        if not self.streams and self.width() > 0:
            for _ in range(45):
                self.streams.append({
                    'x': random.randint(0, self.width()), 'y': random.randint(-self.height(), 0),
                    'speed': random.randint(3, 8), 'length': random.randint(50, 150), 'opacity': random.randint(15, 60)
                })
        for stream in self.streams:
            stream['y'] += stream['speed']
            if stream['y'] > self.height():
                stream['y'] = random.randint(-150, 0)
                stream['x'] = random.randint(0, self.width())
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#060b11"))
        if not self.dragon_pixmap.isNull():
            scaled = self.dragon_pixmap.scaledToWidth(550, Qt.SmoothTransformation)
            painter.setOpacity(0.04)
            painter.drawPixmap(self.width() - scaled.width() - 30, self.height() - scaled.height() - 30, scaled)
            painter.setOpacity(1.0)
        for stream in self.streams:
            painter.setPen(QColor(0, 240, 255, stream['opacity']))
            painter.drawLine(stream['x'], stream['y'], stream['x'], stream['y'] + stream['length'])


# ==============================================================================
# IDENTITY SCANNER PAGE (formerly IdentityShieldUI)
# ==============================================================================
class IdentityPage(QWidget):
    def __init__(self, go_back_cb):
        super().__init__()
        self.checker_backend = EmailBreachChecker()

        self.animation_timer = QTimer(self)
        self.animation_timer.timeout.connect(self.update_animation)
        self.animation_timer.start(50)
        self.streams = []
        self.dragon_pixmap = QPixmap("image_708128.png")
        self.init_ui()
        attach_back_button(self, go_back_cb)

    def init_ui(self):
        self.setStyleSheet("""
            QWidget { color: #ded4c3; font-family: 'Segoe UI', sans-serif; }
            QLineEdit { background-color: #171412; border: 1px solid #52473c; border-radius: 5px; padding: 10px; font-size: 15px; color: #ffffff; }
            QLineEdit:focus { border: 1px solid #b8412a; }
            QPushButton { background-color: #b8412a; color: #ffffff; font-weight: bold; border: none; border-radius: 5px; padding: 10px; font-size: 14px; }
            QPushButton:hover { background-color: #cf4d34; }
            QFrame#card { background-color: rgba(23, 20, 18, 0.95); border: 1px solid #52473c; border-radius: 6px; }
            QListWidget { background-color: rgba(23, 20, 18, 0.85); border: 1px solid #423a31; border-radius: 6px; padding: 5px; }
        """)

        master_layout = QHBoxLayout(self)
        master_layout.setContentsMargins(20, 20, 20, 20)
        master_layout.setSpacing(25)

        # ================= LEFT SIDEBAR PANEL (SESSION HISTORY LOG) =================
        sidebar_widget = QWidget()
        sidebar_widget.setFixedWidth(300)
        sidebar_layout = QVBoxLayout(sidebar_widget)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)

        sidebar_title = QLabel("📋 IDENTITY SESSION LOG")
        sidebar_title.setFont(QFont("Segoe UI", 11, QFont.Bold))
        sidebar_title.setStyleSheet("color: #ded4c3; background: transparent;")
        sidebar_layout.addWidget(sidebar_title)

        self.history_log = QListWidget()
        sidebar_layout.addWidget(self.history_log)
        master_layout.addWidget(sidebar_widget)

        # ================= RIGHT SIDE PANEL (CENTRAL CONTROL) =================
        central_container = QWidget()
        main_grid = QGridLayout(central_container)
        work_panel = QWidget()
        work_panel.setFixedWidth(580)
        panel_layout = QVBoxLayout(work_panel)
        panel_layout.setSpacing(15)

        title_label = QLabel("🛡️ IDENTITY GUARD OS")
        title_label.setFont(QFont("Segoe UI", 22, QFont.Bold))
        title_label.setStyleSheet("color: #ded4c3; letter-spacing: 1px; background: transparent;")
        panel_layout.addWidget(title_label)

        content_frame = QFrame()
        content_frame.setStyleSheet("background-color: rgba(28, 24, 22, 0.9); border: 1px solid #52473c; border-radius: 6px;")
        email_layout = QVBoxLayout(content_frame)
        email_layout.setContentsMargins(20, 20, 20, 20)
        email_layout.setSpacing(15)

        email_layout.addWidget(QLabel("Audit Identity Profile (Email Address):"))
        self.email_input = QLineEdit()
        self.email_input.setPlaceholderText("Enter email address and press Enter...")
        self.email_input.returnPressed.connect(self.run_email_scan)
        email_layout.addWidget(self.email_input)

        self.email_scan_btn = QPushButton("Scan Threat Registries")
        self.email_scan_btn.clicked.connect(self.run_email_scan)
        email_layout.addWidget(self.email_scan_btn)

        self.email_card = QFrame()
        self.email_card.setObjectName("card")
        ec_layout = QVBoxLayout(self.email_card)
        self.email_status = QLabel("Status: Ready to Monitor")
        self.email_status.setFont(QFont("Segoe UI", 13, QFont.Bold))
        self.email_desc = QLabel("Discovers corporate networks where your details were leaked.")
        self.email_desc.setWordWrap(True)
        ec_layout.addWidget(self.email_status)
        ec_layout.addWidget(self.email_desc)
        email_layout.addWidget(self.email_card)

        panel_layout.addWidget(content_frame)
        main_grid.addWidget(work_panel, 0, 0, Qt.AlignCenter)
        master_layout.addWidget(central_container, 1)
        self.setLayout(master_layout)

    def update_animation(self):
        if not self.streams and self.width() > 0:
            for _ in range(40):
                self.streams.append({
                    'x': random.randint(0, self.width()), 'y': random.randint(-self.height(), 0),
                    'speed': random.randint(3, 8), 'length': random.randint(50, 150), 'opacity': random.randint(20, 70)
                })
        for stream in self.streams:
            stream['y'] += stream['speed']
            if stream['y'] > self.height():
                stream['y'] = random.randint(-150, 0)
                stream['x'] = random.randint(0, self.width())
                stream['speed'] = random.randint(3, 8)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#1f1a17"))
        if not self.dragon_pixmap.isNull():
            scaled = self.dragon_pixmap.scaledToWidth(550, Qt.SmoothTransformation)
            painter.setOpacity(0.08)
            painter.drawPixmap(self.width() - scaled.width() - 30, self.height() - scaled.height() - 30, scaled)
            painter.setOpacity(1.0)
        for stream in self.streams:
            painter.setPen(QColor(184, 65, 42, stream['opacity']))
            painter.drawLine(stream['x'], stream['y'], stream['x'], stream['y'] + stream['length'])

    def run_email_scan(self):
        email = self.email_input.text().strip()
        if not email or "@" not in email:
            self.email_status.setText("⚠️ Invalid Address Format")
            self.email_status.setStyleSheet("color: #cca67a; background: transparent;")
            self.email_desc.setText("Please enter a valid email context (e.g., user@domain.com).")
            self.email_card.setStyleSheet("QFrame#card { border: 1px solid #52473c; background-color: rgba(23, 20, 18, 0.95); }")
            return

        self.email_status.setText("Scanning global communication vectors...")
        self.email_status.setStyleSheet("color: #ded4c3; background: transparent;")
        QApplication.processEvents()

        try:
            leaks = self.checker_backend.check_email_breach(email)

            if leaks:
                self.email_status.setText("❌ EXPOSED COMPROMISE DETECTED")
                self.email_status.setStyleSheet("color: #ff5533; background: transparent;")
                sources_str = ", ".join(leaks[:6]) + ("..." if len(leaks) > 6 else "")
                self.email_desc.setText(f"Identity exposed in {len(leaks)} separate leaks.\nAffected databases: {sources_str}")
                self.email_card.setStyleSheet("QFrame#card { border: 2px solid #ff5533; background-color: rgba(43, 22, 18, 0.95); }")
                self.history_log.insertItem(0, QListWidgetItem(f"📧 {email} : ❌ Leaked ({len(leaks)}x)"))
            else:
                self.email_status.setText("✅ PROFILE IDENTIFICATION CLEAN")
                self.email_status.setStyleSheet("color: #a3cc7a; background: transparent;")
                self.email_desc.setText("No public match discovered linked to data breaches.")
                self.email_card.setStyleSheet("QFrame#card { border: 2px solid #a3cc7a; background-color: rgba(24, 33, 20, 0.95); }")
                self.history_log.insertItem(0, QListWidgetItem(f"📧 {email} :  Secure"))

        except ConnectionError as e:
            self.email_status.setText("⚠️ Network Interruption")
            self.email_status.setStyleSheet("color: #cca67a; background: transparent;")
            self.email_desc.setText(str(e))
            self.email_card.setStyleSheet("QFrame#card { border: 1px solid #52473c; background-color: rgba(23, 20, 18, 0.95); }")
        except Exception as e:
            self.email_status.setText("⚠️ General Error")
            self.email_status.setStyleSheet("color: #cca67a; background: transparent;")
            self.email_desc.setText(str(e))


# ==============================================================================
# PASSWORD ARMOR PAGE (formerly PasswordShieldUI)
# ==============================================================================
class PasswordPage(QWidget):
    def __init__(self, go_back_cb):
        super().__init__()
        self.checker_backend = PasswordBreachChecker()

        self.animation_timer = QTimer(self)
        self.animation_timer.timeout.connect(self.update_animation)
        self.animation_timer.start(50)
        self.streams = []
        self.dragon_pixmap = QPixmap("image_708128.png")
        self.init_ui()
        attach_back_button(self, go_back_cb)

    def init_ui(self):
        self.setStyleSheet("""
            QWidget { color: #b4aed2; font-family: 'Segoe UI', sans-serif; }
            QLineEdit { background-color: #161224; border: 1px solid #34285c; border-radius: 4px; padding: 10px; font-size: 15px; color: #ffffff; }
            QLineEdit:focus { border: 1px solid #ff007f; }
            QPushButton { background-color: #ff007f; color: #ffffff; font-weight: bold; border: none; border-radius: 4px; padding: 10px; font-size: 14px; }
            QPushButton:hover { background-color: #ff3399; }
            QFrame#card { background-color: rgba(22, 18, 36, 0.9); border: 1px solid #34285c; border-radius: 6px; }
            QListWidget { background-color: rgba(18, 14, 28, 0.8); border: 1px solid #34285c; border-radius: 6px; padding: 5px; color: #ffffff; }
        """)

        master_layout = QHBoxLayout(self)
        master_layout.setContentsMargins(20, 20, 20, 20)
        master_layout.setSpacing(25)

        # ================= LEFT SIDEBAR PANEL (SYSTEM SESSION LOG) =================
        sidebar_widget = QWidget()
        sidebar_widget.setFixedWidth(320)
        sidebar_layout = QVBoxLayout(sidebar_widget)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)

        sidebar_title = QLabel("📋 SYSTEM SESSION LOG")
        sidebar_title.setFont(QFont("Segoe UI", 12, QFont.Bold))
        sidebar_title.setStyleSheet("color: #00ffe0; background: transparent;")
        sidebar_layout.addWidget(sidebar_title)

        self.history_log = QListWidget()
        sidebar_layout.addWidget(self.history_log)
        master_layout.addWidget(sidebar_widget)

        # ================= RIGHT PANEL (PASSWORD INTERFACE) =================
        central_container = QWidget()
        main_grid = QGridLayout(central_container)
        work_panel = QWidget()
        work_panel.setFixedWidth(580)
        panel_layout = QVBoxLayout(work_panel)
        panel_layout.setSpacing(15)

        title_label = QLabel("🛡️ PASSWORD ARMOR OS")
        title_label.setFont(QFont("Segoe UI", 22, QFont.Bold))
        title_label.setStyleSheet("color: #ff007f; letter-spacing: 1px; background: transparent;")
        panel_layout.addWidget(title_label)

        content_frame = QFrame()
        content_frame.setStyleSheet("background-color: rgba(26, 20, 42, 0.85); border: 1px solid #34285c; border-radius: 6px;")
        pass_layout = QVBoxLayout(content_frame)
        pass_layout.setContentsMargins(20, 20, 20, 20)
        pass_layout.setSpacing(15)

        pass_layout.addWidget(QLabel("Audit Threat Signature (Password):"))
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Type target string and press Enter...")
        self.password_input.returnPressed.connect(self.run_password_scan)
        pass_layout.addWidget(self.password_input)

        row_layout = QHBoxLayout()
        self.toggle_btn = QPushButton("👁️ Show")
        self.toggle_btn.setCheckable(True)
        self.toggle_btn.setStyleSheet("background-color: #251c3e; color: #00ffe0; border: 1px solid #34285c;")
        self.toggle_btn.clicked.connect(self.toggle_password_view)

        self.pass_scan_btn = QPushButton("Scan Security Database")
        self.pass_scan_btn.clicked.connect(self.run_password_scan)
        row_layout.addWidget(self.toggle_btn, 1)
        row_layout.addWidget(self.pass_scan_btn, 2)
        pass_layout.addLayout(row_layout)

        self.pass_card = QFrame()
        self.pass_card.setObjectName("card")
        pc_layout = QVBoxLayout(self.pass_card)
        self.pass_status = QLabel("Status: Idle Standby")
        self.pass_status.setFont(QFont("Segoe UI", 13, QFont.Bold))
        self.pass_desc = QLabel("Enter strings above to execute database logic dependencies.")
        self.pass_desc.setWordWrap(True)
        pc_layout.addWidget(self.pass_status)
        pc_layout.addWidget(self.pass_desc)
        pass_layout.addWidget(self.pass_card)

        self.suggest_header = QLabel("Smart Secure Alternative:")
        self.suggest_header.setVisible(False)
        pass_layout.addWidget(self.suggest_header)
        self.suggest_field = QLineEdit()
        self.suggest_field.setReadOnly(True)
        self.suggest_field.setStyleSheet("background-color: #0c0814; border: 1px dashed #00ffe0; color: #00ffe0; font-weight: bold;")
        self.suggest_field.setVisible(False)
        pass_layout.addWidget(self.suggest_field)

        panel_layout.addWidget(content_frame)
        main_grid.addWidget(work_panel, 0, 0, Qt.AlignCenter)
        master_layout.addWidget(central_container, 1)
        self.setLayout(master_layout)

    def update_animation(self):
        if not self.streams and self.width() > 0:
            for _ in range(40):
                self.streams.append({
                    'x': random.randint(0, self.width()), 'y': random.randint(-self.height(), 0),
                    'speed': random.randint(3, 8), 'length': random.randint(50, 150), 'opacity': random.randint(20, 70)
                })
        for stream in self.streams:
            stream['y'] += stream['speed']
            if stream['y'] > self.height():
                stream['y'] = random.randint(-150, 0)
                stream['x'] = random.randint(0, self.width())
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#120e1e"))
        if not self.dragon_pixmap.isNull():
            scaled = self.dragon_pixmap.scaledToWidth(550, Qt.SmoothTransformation)
            painter.setOpacity(0.04)
            painter.drawPixmap(self.width() - scaled.width() - 30, self.height() - scaled.height() - 30, scaled)
            painter.setOpacity(1.0)
        for stream in self.streams:
            painter.setPen(QColor(255, 0, 127, stream['opacity']))
            painter.drawLine(stream['x'], stream['y'], stream['x'], stream['y'] + stream['length'])

    def toggle_password_view(self):
        if self.toggle_btn.isChecked():
            self.password_input.setEchoMode(QLineEdit.Normal)
            self.toggle_btn.setText("🔒 Hide")
        else:
            self.password_input.setEchoMode(QLineEdit.Password)
            self.toggle_btn.setText("👁️ Show")

    def run_password_scan(self):
        password = self.password_input.text()
        if not password:
            return
        self.pass_status.setText("Querying network threat databases...")
        QApplication.processEvents()

        try:
            is_breached, count = self.checker_backend.check_password_breach(password)
            mask = password[:2] + "***" if len(password) > 2 else "***"

            if is_breached:
                self.pass_status.setText("❌ EXPOSED COMPROMISE DETECTED")
                self.pass_status.setStyleSheet("color: #ff3366; background: transparent;")
                self.pass_desc.setText(f"Warning: Signature matches leak records. Exposed {count:,} times.")
                self.pass_card.setStyleSheet("QFrame#card { border: 2px solid #ff3366; background-color: rgba(45, 15, 25, 0.9); }")

                variant = self.checker_backend.generate_smart_alternative(password)
                self.suggest_field.setText(variant)
                self.suggest_header.setVisible(True)
                self.suggest_field.setVisible(True)

                item = QListWidgetItem(f"🔑 {mask} : ❌ Compromised")
                item.setForeground(QColor("#ff3366"))
                self.history_log.insertItem(0, item)
            else:
                self.pass_status.setText("✅ SIGNATURE SECURE")
                self.pass_status.setStyleSheet("color: #00ffcc; background: transparent;")
                self.pass_desc.setText("Clean status signature. Element holds zero breach references.")
                self.pass_card.setStyleSheet("QFrame#card { border: 2px solid #00ffcc; background-color: rgba(10, 40, 30, 0.9); }")
                self.suggest_header.setVisible(False)
                self.suggest_field.setVisible(False)

                item = QListWidgetItem(f"🔑 {mask} :  Secure")
                item.setForeground(QColor("#00ffcc"))
                self.history_log.insertItem(0, item)

        except ConnectionError as e:
            self.pass_status.setText("⚠️ Connection Failed")
            self.pass_status.setStyleSheet("color: #ffaa00; background: transparent;")
            self.pass_desc.setText(str(e))
            self.pass_card.setStyleSheet("QFrame#card { border: 1px solid #34285c; background-color: rgba(22, 18, 36, 0.9); }")
        except Exception as e:
            self.pass_status.setText("⚠️ Engine Failure")
            self.pass_desc.setText(str(e))


# ==============================================================================
# NETWORK SNIFFER PAGE STYLESHEET — ported 1:1 from the standalone
# DarkTrace dashboard's MODERN_STYLESHEET. Selectors are unchanged so the
# page looks exactly like the original window; it's just applied to a
# QWidget page instead of app.setStyleSheet() on the whole QApplication,
# so the Hub/Identity/Password pages keep their own separate themes.
# ==============================================================================
SNIFFER_STYLESHEET = """
    QWidget#SnifferPageRoot, QWidget#SnifferPageRoot QWidget {
        background-color: #0b0f19;
        color: #f1f5f9;
        font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, Helvetica, sans-serif;
    }

    QFrame#LeftPanel, QFrame#MainCard {
        background-color: #111827;
        border: 1px solid #1f2937;
        border-radius: 16px;
    }

    QLabel#AppTitle {
        font-size: 20px;
        font-weight: 800;
        color: #38bdf8;
        letter-spacing: 1px;
        margin-bottom: 4px;
        background: transparent;
    }
    QLabel#SectionTitle {
        font-size: 11px;
        font-weight: 700;
        color: #64748b;
        letter-spacing: 1px;
        margin-bottom: 2px;
        margin-top: 4px;
        background: transparent;
    }
    QLabel#PanelTitle {
        font-size: 16px;
        font-weight: 600;
        color: #f8fafc;
        margin-bottom: 8px;
        background: transparent;
    }

    QLineEdit#SearchBar {
        background-color: #0b1120;
        color: #f1f5f9;
        border: 1px solid #1e293b;
        border-radius: 8px;
        padding: 7px 12px;
        font-size: 12px;
        font-family: 'Consolas', monospace;
    }
    QLineEdit#SearchBar:focus {
        border-color: #0284c7;
    }

    QScrollArea#MetricsScrollArea {
        background-color: transparent;
    }

    QFrame#UnifiedStatsCard {
        background-color: #1e293b;
        border: 1px solid #334155;
        border-radius: 12px;
    }

    QPushButton#StartBtn {
        background-color: #0284c7;
        color: white;
        font-weight: 700;
        font-size: 12px;
        padding: 10px;
        border-radius: 8px;
        border: none;
    }
    QPushButton#StartBtn:hover {
        background-color: #0ea5e9;
    }
    QPushButton#StartBtn:disabled {
        background-color: #1e3a4f;
        color: #4b6378;
    }

    QPushButton#StopBtn {
        background-color: #1f2937;
        color: #94a3b8;
        font-weight: 600;
        font-size: 12px;
        padding: 10px;
        border-radius: 8px;
        border: 1px solid #374151;
    }
    QPushButton#StopBtn:hover {
        background-color: #ef4444;
        color: white;
        border: none;
    }
    QPushButton#StopBtn:disabled {
        background-color: #1a1f29;
        color: #4b5563;
        border: 1px solid #262c38;
    }

    QPushButton#ResetBtn {
        background-color: #111827;
        color: #f43f5e;
        font-weight: 700;
        font-size: 11px;
        padding: 8px;
        border-radius: 8px;
        border: 1px dashed #e11d48;
    }
    QPushButton#ResetBtn:hover {
        background-color: #881337;
        color: white;
        border-style: solid;
    }

    QPushButton#ExportBtn {
        background-color: #111827;
        color: #38bdf8;
        font-weight: 700;
        font-size: 11px;
        padding: 8px 16px;
        border-radius: 8px;
        border: 1px dashed #0284c7;
    }
    QPushButton#ExportBtn:hover {
        background-color: #0c4a6e;
        color: white;
        border-style: solid;
    }

    QFrame#ConsoleContainer {
        background-color: #05070c;
        border: 1px solid #1e293b;
        border-radius: 12px;
    }

    QTextEdit#ConsoleFeed {
        background-color: transparent;
        border: none;
        padding: 16px;
    }

    QWidget#SnifferPageRoot QScrollBar:vertical {
        border: none;
        background: #090d16;
        width: 10px;
        margin: 0px;
        border-radius: 5px;
    }
    QWidget#SnifferPageRoot QScrollBar::handle:vertical {
        background: #1e293b;
        min-height: 20px;
        border-radius: 5px;
    }
    QWidget#SnifferPageRoot QScrollBar::handle:vertical:hover {
        background: #334155;
    }
    QWidget#SnifferPageRoot QScrollBar::add-line:vertical,
    QWidget#SnifferPageRoot QScrollBar::sub-line:vertical {
        height: 0px;
    }

    QLabel#StatusIdle {
        background-color: #27272a;
        color: #a1a1aa;
        font-weight: 700;
        font-size: 11px;
        border-radius: 20px;
        padding: 5px;
        letter-spacing: 0.5px;
    }
    QLabel#StatusActive {
        background-color: #064e3b;
        color: #34d399;
        font-weight: 700;
        font-size: 11px;
        border-radius: 20px;
        padding: 5px;
        letter-spacing: 0.5px;
    }

    QPushButton#FilterBtn {
        background-color: #1e293b;
        color: #94a3b8;
        border: 1px solid #334155;
        border-radius: 8px;
        padding: 10px 4px;
        font-weight: 600;
        font-size: 11px;
    }
    QPushButton#FilterBtn:hover {
        color: #f8fafc;
        border-color: #475569;
    }
"""


# ==============================================================================
# NETWORK SNIFFER PAGE — direct port of the standalone DarkTraceCenter
# (QMainWindow) into a QWidget page that lives inside Cybera's
# QStackedWidget. Layout, widget names, styling, and behavior are kept
# identical to the original dashboard; only the outer container changed
# from QMainWindow to QWidget, and a "← DASHBOARD" button was added.
# ==============================================================================
class SnifferPage(QWidget):
    def __init__(self, go_back_callback):
        super().__init__()
        self.go_back_callback = go_back_callback

        self.filter_mode = "ALL"
        self.bus = SignalBus()
        self.bus.packet_signal.connect(self.update_feed_ui)

        self.engine = NetworkSnifferUI(gui_callback=self.handle_backend_data)

        # Real-time Graph Data Pipeline setup
        self.pps_history = [0] * 60  # Rolling 60-point track
        self.current_live_pps = 0

        master_layout = QHBoxLayout(self)
        master_layout.setContentsMargins(16, 16, 16, 16)
        master_layout.setSpacing(16)

        # Left Column Layout Framework
        left_panel = QFrame()
        left_panel.setObjectName("LeftPanel")
        left_panel.setFixedWidth(340)

        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(16, 16, 16, 16)
        left_layout.setSpacing(12)

        title_row = QHBoxLayout()
        title = QLabel("⚡ DARKTRACE")
        title.setObjectName("AppTitle")
        title_row.addWidget(title)
        title_row.addStretch()

        back_btn = QPushButton("← DASHBOARD")
        back_btn.setObjectName("BackBtn")
        back_btn.setCursor(Qt.PointingHandCursor)
        back_btn.setStyleSheet("""
            QPushButton#BackBtn {
                background-color: #111827;
                color: #38bdf8;
                border: 1px solid #334155;
                border-radius: 6px;
                padding: 5px 10px;
                font-size: 10px;
                font-weight: 700;
            }
            QPushButton#BackBtn:hover {
                background-color: #1e293b;
                border-color: #38bdf8;
            }
        """)
        if self.go_back_callback:
            back_btn.clicked.connect(self.go_back_callback)
        title_row.addWidget(back_btn)
        left_layout.addLayout(title_row)

        self.status = QLabel("● SYSTEM IDLE")
        self.status.setObjectName("StatusIdle")
        self.status.setAlignment(Qt.AlignmentFlag.AlignCenter)
        left_layout.addWidget(self.status)

        self.start_btn = QPushButton("START CAPTURE")
        self.start_btn.setObjectName("StartBtn")
        self.start_btn.setCursor(Qt.PointingHandCursor)
        self.stop_btn = QPushButton("STOP CAPTURE")
        self.stop_btn.setObjectName("StopBtn")
        self.stop_btn.setCursor(Qt.PointingHandCursor)
        self.stop_btn.setEnabled(False)
        self.reset_btn = QPushButton("🔄 RESET DASHBOARD")
        self.reset_btn.setObjectName("ResetBtn")
        self.reset_btn.setCursor(Qt.PointingHandCursor)

        left_layout.addWidget(self.start_btn)
        left_layout.addWidget(self.stop_btn)
        left_layout.addWidget(self.reset_btn)

        filter_title = QLabel("🔍 PROTOCOL FILTER TYPE")
        filter_title.setObjectName("SectionTitle")
        left_layout.addWidget(filter_title)

        filter_grid = QGridLayout()
        filter_grid.setSpacing(6)

        self.all_btn = QPushButton("ALL TRAFFIC")
        self.tcp_btn = QPushButton("TCP PROTOCOL")
        self.udp_btn = QPushButton("UDP STREAMS")
        self.icmp_btn = QPushButton("ICMP PINGS")

        for btn in [self.all_btn, self.tcp_btn, self.udp_btn, self.icmp_btn]:
            btn.setObjectName("FilterBtn")
            btn.setCursor(Qt.PointingHandCursor)

        filter_grid.addWidget(self.all_btn, 0, 0)
        filter_grid.addWidget(self.tcp_btn, 0, 1)
        filter_grid.addWidget(self.udp_btn, 1, 0)
        filter_grid.addWidget(self.icmp_btn, 1, 1)
        left_layout.addLayout(filter_grid)

        stats_title = QLabel("📊 LIVE ENGINE METRICS")
        stats_title.setObjectName("SectionTitle")
        left_layout.addWidget(stats_title)

        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        scroll_area.setObjectName("MetricsScrollArea")

        self.unified_stats_card = QFrame()
        self.unified_stats_card.setObjectName("UnifiedStatsCard")
        stats_card_layout = QVBoxLayout(self.unified_stats_card)
        stats_card_layout.setContentsMargins(14, 12, 14, 12)
        stats_card_layout.setSpacing(10)

        total_row = QHBoxLayout()
        total_lbl = QLabel("Total Packets Captured")
        total_lbl.setStyleSheet("color: #94a3b8; font-weight: 600; font-size: 12px; background: transparent;")
        self.total_val = QLabel("0")
        self.total_val.setStyleSheet("color: #38bdf8; font-weight: 800; font-size: 16px; font-family: 'Consolas'; background: transparent;")
        total_row.addWidget(total_lbl)
        total_row.addStretch()
        total_row.addWidget(self.total_val)

        div1 = QFrame()
        div1.setFrameShape(QFrame.Shape.HLine)
        div1.setStyleSheet("background-color: #1e293b; max-height: 1px; border: none;")

        tcp_row = QHBoxLayout()
        tcp_lbl = QLabel("Active TCP Connections")
        tcp_lbl.setStyleSheet("color: #94a3b8; font-weight: 600; font-size: 12px; background: transparent;")
        self.tcp_val = QLabel("0")
        self.tcp_val.setStyleSheet("color: #a855f7; font-weight: 800; font-size: 16px; font-family: 'Consolas'; background: transparent;")
        tcp_row.addWidget(tcp_lbl)
        tcp_row.addStretch()
        tcp_row.addWidget(self.tcp_val)

        div2 = QFrame()
        div2.setFrameShape(QFrame.Shape.HLine)
        div2.setStyleSheet("background-color: #1e293b; max-height: 1px; border: none;")

        udp_row = QHBoxLayout()
        udp_lbl = QLabel("Live UDP Streams")
        udp_lbl.setStyleSheet("color: #94a3b8; font-weight: 600; font-size: 12px; background: transparent;")
        self.udp_val = QLabel("0")
        self.udp_val.setStyleSheet("color: #34d399; font-weight: 800; font-size: 16px; font-family: 'Consolas'; background: transparent;")
        udp_row.addWidget(udp_lbl)
        udp_row.addStretch()
        udp_row.addWidget(self.udp_val)

        div3 = QFrame()
        div3.setFrameShape(QFrame.Shape.HLine)
        div3.setStyleSheet("background-color: #1e293b; max-height: 1px; border: none;")

        icmp_row = QHBoxLayout()
        icmp_lbl = QLabel("ICMP Diagnostic Pings")
        icmp_lbl.setStyleSheet("color: #94a3b8; font-weight: 600; font-size: 12px; background: transparent;")
        self.icmp_val = QLabel("0")
        self.icmp_val.setStyleSheet("color: #f43f5e; font-weight: 800; font-size: 16px; font-family: 'Consolas'; background: transparent;")
        icmp_row.addWidget(icmp_lbl)
        icmp_row.addStretch()
        icmp_row.addWidget(self.icmp_val)

        div4 = QFrame()
        div4.setFrameShape(QFrame.Shape.HLine)
        div4.setStyleSheet("background-color: #1e293b; max-height: 1px; border: none;")

        pps_row = QHBoxLayout()
        pps_lbl = QLabel("Packets / Second")
        pps_lbl.setStyleSheet("color: #94a3b8; font-weight: 600; font-size: 12px; background: transparent;")
        self.pps_val = QLabel("0")
        self.pps_val.setStyleSheet("color: #fbbf24; font-weight: 800; font-size: 16px; font-family: 'Consolas'; background: transparent;")
        pps_row.addWidget(pps_lbl)
        pps_row.addStretch()
        pps_row.addWidget(self.pps_val)

        stats_card_layout.addLayout(total_row)
        stats_card_layout.addWidget(div1)
        stats_card_layout.addLayout(tcp_row)
        stats_card_layout.addWidget(div2)
        stats_card_layout.addLayout(udp_row)
        stats_card_layout.addWidget(div3)
        stats_card_layout.addLayout(icmp_row)
        stats_card_layout.addWidget(div4)
        stats_card_layout.addLayout(pps_row)

        scroll_area.setWidget(self.unified_stats_card)
        left_layout.addWidget(scroll_area)

        # Upgrade: Embedded Rolling Telemetry Real-Time Graph Widget
        graph_title = QLabel("📈 BANDWIDTH VELOCITY (PPS)")
        graph_title.setObjectName("SectionTitle")
        left_layout.addWidget(graph_title)

        self.graph_widget = pg.PlotWidget()
        self.graph_widget.setBackground('#0b0f19')
        self.graph_widget.setMouseEnabled(x=False, y=False)
        self.graph_widget.setMenuEnabled(False)
        self.graph_widget.hideAxis('bottom')
        self.graph_widget.getAxis('left').setPen('#475569')
        self.graph_widget.getAxis('left').setTextPen('#94a3b8')

        # Pen customization matching style framework
        self.graph_pen = pg.mkPen(color='#fbbf24', width=2)
        self.graph_curve = self.graph_widget.plot(self.pps_history, pen=self.graph_pen)

        left_layout.addWidget(self.graph_widget, 1)

        # Right/Center Console Feed Setup
        center_panel = QFrame()
        center_panel.setObjectName("MainCard")
        center_layout = QVBoxLayout(center_panel)
        center_layout.setContentsMargins(16, 16, 16, 16)
        center_layout.setSpacing(12)

        feed_title = QLabel("🌐 Real-time Connection Feed")
        feed_title.setObjectName("PanelTitle")
        center_layout.addWidget(feed_title)

        search_row = QHBoxLayout()
        search_icon = QLabel("🔍")
        search_icon.setStyleSheet("color: #475569; font-size: 13px; padding-left: 4px; background: transparent;")
        self.search_bar = QLineEdit()
        self.search_bar.setPlaceholderText("Filter by IP or hostname...")
        self.search_bar.setObjectName("SearchBar")
        self.search_bar.setClearButtonEnabled(True)
        search_row.addWidget(search_icon)
        search_row.addWidget(self.search_bar)
        center_layout.addLayout(search_row)

        feed_container = QFrame()
        feed_container.setObjectName("ConsoleContainer")
        feed_container_layout = QVBoxLayout(feed_container)
        feed_container_layout.setContentsMargins(0, 0, 0, 0)
        feed_container_layout.setSpacing(0)

        self.feed = QTextEdit()
        self.feed.setReadOnly(True)
        self.feed.setObjectName("ConsoleFeed")
        self.feed.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOn)
        self.feed.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.feed.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        feed_container_layout.addWidget(self.feed)

        center_layout.addWidget(feed_container, 1)

        export_row = QHBoxLayout()
        export_row.addStretch()

        self.export_btn = QPushButton("📥 EXPORT LOG SYSTEM (CSV)")
        self.export_btn.setObjectName("ExportBtn")
        self.export_btn.setCursor(Qt.PointingHandCursor)
        export_row.addWidget(self.export_btn)

        center_layout.addLayout(export_row)

        master_layout.addWidget(left_panel)
        master_layout.addWidget(center_panel, 1)

        # Signal connection mappings
        self.start_btn.clicked.connect(self.start_capture)
        self.stop_btn.clicked.connect(self.stop_capture)
        self.reset_btn.clicked.connect(self.reset_dashboard)
        self.export_btn.clicked.connect(self.export_csv_action)

        self.update_filter_visuals("ALL", self.all_btn)

        self.all_btn.clicked.connect(lambda: self.update_filter_visuals("ALL", self.all_btn))
        self.tcp_btn.clicked.connect(lambda: self.update_filter_visuals("TCP", self.tcp_btn))
        self.udp_btn.clicked.connect(lambda: self.update_filter_visuals("UDP", self.udp_btn))
        self.icmp_btn.clicked.connect(lambda: self.update_filter_visuals("ICMP", self.icmp_btn))

        # Upgrade: Graphics Refresh Clock Core Engine Execution Loop (100ms Interval)
        self.graph_timer = QTimer(self)
        self.graph_timer.setInterval(100)
        self.graph_timer.timeout.connect(self.refresh_live_graph_ui)
        self.graph_timer.start()

    def update_filter_visuals(self, mode, selected_btn):
        self.filter_mode = mode
        for btn in [self.all_btn, self.tcp_btn, self.udp_btn, self.icmp_btn]:
            btn.setStyleSheet("""
                QPushButton#FilterBtn {
                    background-color: #1e293b;
                    color: #94a3b8;
                    border: 1px solid #334155;
                    border-radius: 8px;
                    padding: 10px 4px;
                    font-weight: 600;
                    font-size: 11px;
                }
                QPushButton#FilterBtn:hover {
                    color: #f8fafc;
                    border-color: #475569;
                }
            """)
        selected_btn.setStyleSheet("""
            QPushButton#FilterBtn {
                background-color: #0284c7;
                color: #ffffff;
                border: 1px solid #38bdf8;
                border-radius: 8px;
                padding: 10px 4px;
                font-weight: 800;
                font-size: 11px;
            }
        """)

    def reset_dashboard(self):
        self.feed.clear()
        self.total_val.setText("0")
        self.tcp_val.setText("0")
        self.udp_val.setText("0")
        self.icmp_val.setText("0")
        self.pps_val.setText("0")
        self.search_bar.clear()
        self.engine.stats = {"TOTAL": 0, "TCP": 0, "UDP": 0, "ICMP": 0, "PPS": 0}
        self.engine.packet_timestamps.clear()
        self.pps_history = [0] * 60
        self.current_live_pps = 0
        self.graph_curve.setData(self.pps_history)
        self.update_filter_visuals("ALL", self.all_btn)

    def handle_backend_data(self, data_dict):
        self.bus.packet_signal.emit(data_dict)

    def refresh_live_graph_ui(self):
        """Asynchronous execution loop to step chart data forward without choking frame rates."""
        if self.engine.running:
            self.pps_history.pop(0)
            self.pps_history.append(self.current_live_pps)
        else:
            self.pps_history.pop(0)
            self.pps_history.append(0)
        self.graph_curve.setData(self.pps_history)

    def update_feed_ui(self, data):
        proto = data["protocol"]
        stats = data["stats"]

        # Save real-time tracking coordinates for background graph clock loops
        self.current_live_pps = stats.get("PPS", 0)

        if self.filter_mode != "ALL" and proto != self.filter_mode:
            return

        search_text = self.search_bar.text().strip().lower()
        if search_text:
            haystack = f"{data['src_name']} {data['src_ip']} {data['dst_name']} {data['dst_ip']} {data['service']}".lower()
            if search_text not in haystack:
                return

        t = data["time"]
        src_name = data["src_name"]
        src_ip = data["src_ip"]
        dst_name = data["dst_name"]
        dst_ip = data["dst_ip"]
        service = data["service"]

        if proto == "TCP":
            tag_html = '<span style="color: #c084fc; background-color: #3b0764; padding: 2px 8px; border-radius: 4px; font-weight: bold;">TCP</span>'
            dst_color = "#a78bfa"
        elif proto == "UDP":
            tag_html = '<span style="color: #34d399; background-color: #064e3b; padding: 2px 8px; border-radius: 4px; font-weight: bold;">UDP</span>'
            dst_color = "#34d399"
        elif proto == "ICMP":
            tag_html = '<span style="color: #f43f5e; background-color: #4c0519; padding: 2px 8px; border-radius: 4px; font-weight: bold;">ICMP</span>'
            dst_color = "#fca5a5"
        else:
            tag_html = '<span style="color: #94a3b8; background-color: #1e293b; padding: 2px 8px; border-radius: 4px; font-weight: bold;">OTHR</span>'
            dst_color = "#94a3b8"

        full_line_html = f"""
        <div style="margin-bottom: 5px; font-family: 'Consolas', monospace; font-size: 13px;">
            <span style="color: #475569;">[{t}]</span> &nbsp;
            {tag_html} &nbsp;&nbsp;
            <span style="color: #f1f5f9; font-weight: bold;">{src_name}</span>
            <span style="color: #475569; font-size: 11px;">({src_ip})</span>
            <span style="color: #64748b;"> &rarr; </span>
            <span style="color: {dst_color}; font-weight: bold;">{dst_name}</span>
            <span style="color: #475569; font-size: 11px;">({dst_ip})</span>
            <span style="color: #64748b;"> | </span>
            <span style="color: #94a3b8; font-size: 12px;">{service}</span>
        </div>
        """

        self.feed.append(full_line_html)
        self.feed.verticalScrollBar().setValue(self.feed.verticalScrollBar().maximum())

        self.total_val.setText(str(stats["TOTAL"]))
        self.tcp_val.setText(str(stats["TCP"]))
        self.udp_val.setText(str(stats["UDP"]))
        self.icmp_val.setText(str(stats["ICMP"]))
        self.pps_val.setText(str(self.current_live_pps))

    def start_capture(self):
        if self.engine.running:
            return
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status.setText("● LIVE MONITORING ACTIVE")
        self.status.setObjectName("StatusActive")
        self.status.setStyle(self.status.style())

        threading.Thread(target=self.engine.start_sniffing, daemon=True).start()

    def stop_capture(self):
        self.engine.stop_sniffing()
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status.setText("● SYSTEM PAUSED")
        self.status.setObjectName("StatusIdle")
        self.status.setStyle(self.status.style())

    def export_csv_action(self):
        if not os.path.exists(FILE_NAME):
            QMessageBox.warning(self, "Export Error", "No raw telemetry history file was found to save.")
            return

        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save Exported Network Log Data", "", "CSV Files (*.csv)"
        )
        if save_path:
            try:
                shutil.copy(FILE_NAME, save_path)
                QMessageBox.information(self, "Success", f"Telemetry logs safely archived to:\n{save_path}")
            except Exception as e:
                QMessageBox.critical(self, "Export Failure", f"Could not export dataset file: {str(e)}")

    def closeEvent(self, event):
        self.engine.stop_sniffing()
        self.graph_timer.stop()
        event.accept()


# ==============================================================================
# MAIN APPLICATION WINDOW — single QMainWindow holding all 4 pages in a
# QStackedWidget. This replaces the old multi-window/multi-file design:
# instead of opening/closing separate top-level windows, "back to dashboard"
# is simply switching which page is visible. No closeEvent hacks, no
# cross-file imports, no window lifecycle bugs.
# ==============================================================================
class CyberaMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CYBERA // SYSTEM ACCESS PORTAL")

        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)

        # Index 0: Hub
        self.hub_page = HubPage(
            open_sniffer_cb=lambda: self.stack.setCurrentIndex(1),
            open_identity_cb=lambda: self.stack.setCurrentIndex(2),
            open_password_cb=lambda: self.stack.setCurrentIndex(3),
        )
        go_back = lambda: self.stack.setCurrentIndex(0)

        # Index 1: Network Sniffer
        self.sniffer_page = SnifferPage(go_back)
        self.sniffer_page.setObjectName("SnifferPageRoot")
        self.sniffer_page.setStyleSheet(SNIFFER_STYLESHEET)

        # Index 2: Identity Scanner
        self.identity_page = IdentityPage(go_back)

        # Index 3: Password Armor
        self.password_page = PasswordPage(go_back)

        self.stack.addWidget(self.hub_page)      # index 0
        self.stack.addWidget(self.sniffer_page)  # index 1
        self.stack.addWidget(self.identity_page) # index 2
        self.stack.addWidget(self.password_page) # index 3

        self.stack.setCurrentIndex(0)
        self.showMaximized()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = CyberaMainWindow()
    window.show()
    sys.exit(app.exec())