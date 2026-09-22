import os
import threading
import pyttsx3
from PyQt6.QtCore import Qt, QPoint, QTimer
from PyQt6.QtGui import QPixmap, QGuiApplication, QPainter, QPainterPath
from PyQt6.QtWidgets import (
    QWidget, QLabel, QVBoxLayout, QHBoxLayout, 
    QPushButton, QTextEdit
)

class OmniAvatarHUD(QWidget):
    def __init__(self, user_name="Rachana", avatar_image_path=""):
        super().__init__()
        self.user_name = user_name
        self.avatar_image_path = avatar_image_path
        self.drag_position = QPoint()
        self.is_expanded = False

        # Frameless, transparent overlay, stays on top
        self.setWindowFlags(
            Qt.WindowType.FramelessWindowHint | 
            Qt.WindowType.WindowStaysOnTopHint | 
            Qt.WindowType.Tool
        )
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

        self.init_ui()
        self.settle_to_dock()

    def init_ui(self):
        self.master_layout = QHBoxLayout()
        self.master_layout.setContentsMargins(5, 5, 5, 5)
        self.master_layout.setSpacing(10)

        # 1. Speech Bubble (Visible ONLY during Alert / Greeting)
        self.bubble = QWidget()
        self.bubble_layout = QVBoxLayout()
        self.bubble_layout.setContentsMargins(6, 6, 6, 6)
        self.bubble.setLayout(self.bubble_layout)

        self.alert_text = QTextEdit()
        self.alert_text.setReadOnly(True)
        self.alert_text.setFixedWidth(320)
        self.alert_text.setFixedHeight(130)
        self.bubble_layout.addWidget(self.alert_text)

        # Buttons
        self.btn_layout = QHBoxLayout()
        self.btn_action = QPushButton("Acknowledge")
        self.btn_dismiss = QPushButton("Dismiss (X)")

        btn_style_dismiss = """
            QPushButton {
                background-color: #27080b;
                color: #ffb4b9;
                border: 1px solid #7f1d1d;
                border-radius: 5px;
                padding: 4px 10px;
                font-weight: bold;
                font-size: 11px;
            }
            QPushButton:hover { background-color: #3f0d12; border: 1px solid #ef4444; }
        """
        btn_style_action = """
            QPushButton {
                background-color: #dc2626;
                color: #ffffff;
                border-radius: 5px;
                padding: 4px 10px;
                font-weight: bold;
                font-size: 11px;
            }
            QPushButton:hover { background-color: #b91c1c; }
        """
        self.btn_dismiss.setStyleSheet(btn_style_dismiss)
        self.btn_action.setStyleSheet(btn_style_action)

        self.btn_dismiss.clicked.connect(self.settle_to_dock)
        self.btn_action.clicked.connect(self.settle_to_dock)

        self.btn_layout.addWidget(self.btn_action)
        self.btn_layout.addWidget(self.btn_dismiss)
        self.bubble_layout.addLayout(self.btn_layout)

        self.master_layout.addWidget(self.bubble)

        # 2. Avatar Character Box
        self.avatar_label = QLabel()
        self.avatar_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.master_layout.addWidget(self.avatar_label)

        self.setLayout(self.master_layout)

    def draw_avatar_pixmap(self, dim: int, border_hex: str):
        """Draws a circular clipped avatar portrait for any dimension."""
        self.avatar_label.setFixedSize(dim, dim)

        if self.avatar_image_path and os.path.exists(self.avatar_image_path):
            src = QPixmap(self.avatar_image_path).scaled(
                dim - 6, dim - 6, 
                Qt.AspectRatioMode.KeepAspectRatioByExpanding, 
                Qt.TransformationMode.SmoothTransformation
            )

            canvas = QPixmap(dim, dim)
            canvas.fill(Qt.GlobalColor.transparent)

            painter = QPainter(canvas)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)

            clip = QPainterPath()
            clip.addEllipse(2, 2, dim - 4, dim - 4)
            painter.fillPath(clip, Qt.GlobalColor.black)
            painter.setClipPath(clip)

            x_offset = (dim - src.width()) // 2
            y_offset = (dim - src.height()) // 2
            painter.drawPixmap(x_offset, y_offset, src)
            painter.end()

            self.avatar_label.setPixmap(canvas)
            self.avatar_label.setStyleSheet(f"""
                QLabel {{
                    border: 2px solid {border_hex};
                    border-radius: {dim // 2}px;
                    background-color: #0b0507;
                }}
            """)
        else:
            self.avatar_label.setText("🛡️")
            self.avatar_label.setStyleSheet(f"""
                QLabel {{
                    background-color: #1a0608;
                    color: {border_hex};
                    border: 2px solid {border_hex};
                    border-radius: {dim // 2}px;
                    font-size: {dim // 3}px;
                }}
            """)

    def settle_to_dock(self):
        """Shrinks to a compact mini-icon settled above Windows clock/tray."""
        self.is_expanded = False
        self.bubble.hide()

        mini_size = 48
        self.draw_avatar_pixmap(mini_size, "#ff003c")
        self.setFixedSize(mini_size + 10, mini_size + 10)

        # Position right above the taskbar clock (bottom-right edge)
        screen = QGuiApplication.primaryScreen().availableGeometry()
        x = screen.width() - self.width() - 12
        y = screen.height() - self.height() - 6
        self.move(x, y)
        self.show()

    def expand_hud(self, border_hex: str):
        """Expands to full operational HUD with speech bubble."""
        self.is_expanded = True
        large_size = 140
        self.draw_avatar_pixmap(large_size, border_hex)
        self.setFixedSize(520, 200)

        # Position with breathing room above the taskbar
        screen = QGuiApplication.primaryScreen().availableGeometry()
        x = screen.width() - self.width() - 25
        y = screen.height() - self.height() - 25
        self.move(x, y)
        self.bubble.show()
        self.show()
        self.raise_()

    def _speak_text(self, text: str):
        """Background speech synthesizer."""
        def voice_worker():
            try:
                engine = pyttsx3.init()
                engine.setProperty('rate', 165)
                engine.say(text)
                engine.runAndWait()
            except Exception:
                pass

        threading.Thread(target=voice_worker, daemon=True).start()

    def pop_alert(self, title: str, message: str, risk: str = "HIGH"):
        border = "#ff003c" if risk == "CRITICAL" else "#f59e0b"
        self.expand_hud(border)

        self.alert_text.setStyleSheet(f"""
            background-color: rgba(18, 5, 8, 0.96);
            color: #ffffff;
            border: 2px solid {border};
            border-radius: 8px;
            font-size: 12px;
            padding: 6px;
            font-family: 'Segoe UI', sans-serif;
        """)
        self.alert_text.setHtml(f"<b style='color:#ff3355; font-size:13px;'>🚨 {title.upper()}</b><br><br><span style='color:#fecdd3;'>{message}</span>")
        self.btn_action.setText("Quarantine" if risk == "CRITICAL" else "Investigate")
        self.btn_action.show()

        self._speak_text(f"Attention Rachana. {risk} threat detected.")

    def show_greeting(self):
        self.expand_hud("#ff003c")
        self.alert_text.setStyleSheet("""
            background-color: rgba(18, 5, 8, 0.96);
            color: #ffffff;
            border: 2px solid #ff003c;
            border-radius: 8px;
            font-size: 12px;
            padding: 6px;
            font-family: 'Segoe UI', sans-serif;
        """)
        self.alert_text.setHtml(f"""
            <b style='color: #ff3355; font-size: 13px;'>👋 Hello {self.user_name}!</b><br><br>
            <span style='color: #ffe4e6;'>OMNI-GUARD is online and monitoring.</span><br>
            <span style='color: #fb7185; font-weight: bold;'>🛡️ Your system is secured.</span>
        """)
        self.btn_action.hide()

        self._speak_text(f"Hello {self.user_name}. OMNI-GUARD is active.")
        # Automatically shrink back to dock after 5 seconds
        QTimer.singleShot(12000, self.settle_to_dock)

    # Click interactions: Click mini-dock to show status or drag anywhere
    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self.drag_position = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
            event.accept()
        else:
            super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if event.buttons() == Qt.MouseButton.LeftButton and self.is_expanded:
            self.move(event.globalPosition().toPoint() - self.drag_position)
            event.accept()