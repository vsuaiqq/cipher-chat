import logging
from typing import Optional
from datetime import datetime
from pathlib import Path
from PyQt5.QtWidgets import (QWidget, QVBoxLayout,
                             QHBoxLayout, QPushButton,
                             QTextEdit, QProgressBar,
                             QMessageBox)
from PyQt5.QtCore import Qt, pyqtSignal, QUrl
from PyQt5.QtGui import QIcon, QTextCursor

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SecureChat")

class ChatTab(QWidget):

    send_message_requested = pyqtSignal(str)
    attach_file_requested = pyqtSignal()
    cancel_operation_requested = pyqtSignal()

    def __init__(self, chat_id, user_id, parent=None):
        super().__init__(parent)
        self.chat_id = chat_id
        self.user_id = user_id
        self.init_ui()
        self.is_encryption_ready = False

    def init_ui(self):
        layout = QVBoxLayout(self)

        self.messages_area = QTextEdit()
        self.messages_area.setReadOnly(True)
        self.messages_area.setContextMenuPolicy(Qt.CustomContextMenu)
        self.messages_area.customContextMenuRequested.connect(self.show_message_context_menu)

        input_container = QWidget()
        input_layout = QHBoxLayout(input_container)
        input_layout.setContentsMargins(0,0,0,0)

        self.message_input = QTextEdit()
        self.message_input.setMaximumHeight(80)
        self.message_input.setPlaceholderText("Enter message...")
        self.message_input.installEventFilter(self)

        self.attach_button = QPushButton()
        self.attach_button.setIcon(QIcon.fromTheme("document-open", QIcon("attach.png")))
        self.attach_button.setToolTip("Attach File")
        self.attach_button.setFixedSize(35, 35)
        self.attach_button.clicked.connect(self.attach_file_requested.emit)

        self.send_button = QPushButton("Send")
        self.send_button.clicked.connect(self.on_send_clicked)

        input_layout.addWidget(self.message_input)
        input_layout.addWidget(self.attach_button)
        input_layout.addWidget(self.send_button)

        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setTextVisible(True)
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(100)
        self.progress_bar.setValue(0)

        self.cancel_button = QPushButton("Cancel Operation")
        self.cancel_button.setVisible(False)
        self.cancel_button.clicked.connect(self.cancel_operation_requested.emit)

        layout.addWidget(self.messages_area)
        layout.addWidget(input_container)
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.cancel_button)

        self.setLayout(layout)
        self.set_send_button_state(False)

    def eventFilter(self, source, event):
        if source is self.message_input and event.type() == event.KeyPress:
            if event.key() == Qt.Key_Return or event.key() == Qt.Key_Enter:
                if event.modifiers() == Qt.ShiftModifier:
                    return super().eventFilter(source, event)
                else:
                    self.on_send_clicked()
                    return True
        return super().eventFilter(source, event)

    def show_message_context_menu(self, position):
        menu = self.messages_area.createStandardContextMenu()
        menu.exec_(self.messages_area.mapToGlobal(position))

    def on_send_clicked(self):
        if not self.is_encryption_ready:
            QMessageBox.warning(self, "Cannot Send", "Encryption keys are not yet established for this chat.")
            return
        message_text = self.message_input.toPlainText().strip()
        if message_text:
            self.send_message_requested.emit(message_text)
            self.message_input.clear()
        else:
            logger.debug("Empty message ignored.")

    def set_send_button_state(self, enabled: bool):
        self.is_encryption_ready = enabled
        self.send_button.setEnabled(enabled)
        self.attach_button.setEnabled(enabled)
        if enabled:
            self.send_button.setToolTip("Press Enter to send, Shift+Enter for newline")
            self.attach_button.setToolTip("Attach File")
            self.message_input.setPlaceholderText("Enter message...")
        else:
            tooltip_text = "Waiting for the other participant to join and establish encryption..."
            self.send_button.setToolTip(tooltip_text)
            self.attach_button.setToolTip(tooltip_text)
            self.message_input.setPlaceholderText(tooltip_text)

    def append_message(self, sender: str, text: str, timestamp: str, is_own: bool, is_file: bool = False, file_name: Optional[str] = None, file_path: Optional[str] = None):
        try:
            dt_obj = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            formatted_time = dt_obj.strftime('%H:%M:%S')
        except ValueError:
            formatted_time = timestamp

        sender_display = "You" if is_own else f"User_{sender[:6]}..."

        alignment = "right" if is_own else "left"
        color = "green" if is_own else "orange"

        if is_file:
            if file_path and Path(file_path).exists():
                file_url = QUrl.fromLocalFile(file_path).toString()
                file_display = f'<a href="{file_url}">Download/Open: {file_name}</a>'
            else:
                file_display = f'<i>File: {file_name} (click to save)</i>'
            message_html = (
                f'<div style="text-align:{alignment}; margin: 5px;">'
                f'<span style="background-color:{color}; padding: 5px 10px; border-radius: 10px; display: inline-block;">'
                f'<b>{sender_display}</b> [{formatted_time}]<br/>'
                f'{file_display}'
                f'</span></div>'
            )

            print('\n\n', file_display, '\n\n')

            print('\n\n', message_html, '\n\n')
        else:
            escaped_text = text.replace("<", "&lt;").replace(">", "&gt;")
            escaped_text_html = escaped_text.replace("\n", "<br/>")

            message_html = (
                f'<div style="text-align:{alignment}; margin: 5px;">'
                f'<span style="background-color:{color}; padding: 5px 10px; border-radius: 10px; display: inline-block;">'
                f'<b>{sender_display}</b> [{formatted_time}]<br/>'
                f'{escaped_text_html}'
                f'</span></div>'
            )

        self.messages_area.append(message_html)
        self.messages_area.moveCursor(QTextCursor.End)

    def append_system_message(self, text: str):
        message_html = f'<div style="text-align:center; color: grey; margin: 5px;"><i>{text}</i></div>'
        self.messages_area.append(message_html)
        self.messages_area.moveCursor(QTextCursor.End)

    def show_progress(self, title="Processing..."):
        self.progress_bar.setFormat(f"{title} - %p%")
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.cancel_button.setVisible(True)
        self.message_input.setEnabled(False)
        self.send_button.setEnabled(False)
        self.attach_button.setEnabled(False)

    def update_progress(self, value: int):
        if self.progress_bar.isVisible():
            self.progress_bar.setValue(value)

    def hide_progress(self):
        self.progress_bar.setVisible(False)
        self.cancel_button.setVisible(False)
        self.progress_bar.setValue(0)
        self.message_input.setEnabled(True)
        self.set_send_button_state(self.is_encryption_ready)
