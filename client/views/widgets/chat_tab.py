import logging
import mimetypes
import tempfile
import os
from typing import Optional
from datetime import datetime
from PyQt5.QtWidgets import (QWidget, QVBoxLayout,
                             QHBoxLayout, QPushButton,
                             QTextEdit, QProgressBar,
                             QMessageBox, QLabel, QFileDialog, QStyle, QScrollArea,
                             QSlider, QToolButton, QSizePolicy,
                             QGraphicsView, QGraphicsScene)
from PyQt5.QtCore import Qt, pyqtSignal, QUrl, QSizeF
from PyQt5.QtGui import QPixmap, QImage, QFontMetrics, QTextOption
from PyQt5.QtMultimedia import QMediaPlayer, QMediaContent
from PyQt5.QtMultimediaWidgets import QGraphicsVideoItem

from views.dialogs.image_preview import ImagePreviewDialog
from views.dialogs.gif_preview import GifPreviewDialog
from views.dialogs.text_preview import TextPreviewDialog
from views.dialogs.markdown_preview import MarkdownPreviewDialog
from views.labels.clickable_image import ClickableImage
from views.labels.clickable_label import ClickableLabel
from views.labels.clickable_gif import ClickableGifLabel

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ChatTab(QWidget):

    send_message_requested = pyqtSignal(str)
    attach_file_requested = pyqtSignal()
    cancel_operation_requested = pyqtSignal()
    invite_user_requested = pyqtSignal(str)

    def __init__(self, chat_id, user_id, parent=None):
        super().__init__(parent)
        self.chat_id = chat_id
        self.user_id = user_id
        self.is_encryption_ready = False
        self.init_ui()

    def init_ui(self):
        main_layout = QVBoxLayout(self)

        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_content = QWidget()
        self.messages_layout = QVBoxLayout(self.scroll_content)
        self.messages_layout.addStretch(1)
        self.scroll_area.setWidget(self.scroll_content)

        input_container = QWidget()
        input_container.setMaximumHeight(140)
        input_layout = QHBoxLayout(input_container)
        input_layout.setContentsMargins(0, 0, 0, 0)

        self.message_input = QTextEdit()
        self.message_input.setMaximumHeight(80)
        self.message_input.setPlaceholderText("Enter message...")
        self.message_input.installEventFilter(self)

        self.attach_button = QPushButton()
        self.attach_button.setIcon(self.style().standardIcon(QStyle.SP_FileIcon))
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

        self.cancel_button = QPushButton("Cancel Operation")
        self.cancel_button.setVisible(False)
        self.cancel_button.clicked.connect(self.cancel_operation_requested.emit)

        main_layout.addWidget(self.scroll_area)
        main_layout.addWidget(input_container)
        main_layout.addWidget(self.progress_bar)
        main_layout.addWidget(self.cancel_button)

        '''
        if not self.is_encryption_ready:
            self.invite_button = QPushButton("Invite User")
            self.invite_button.clicked.connect(self.open_invite_dialog)
            main_layout.addWidget(self.invite_button)
        '''

        self.set_send_button_state(False)

    def eventFilter(self, source, event):
        if source is self.message_input and event.type() == event.KeyPress:
            if event.key() in (Qt.Key_Return, Qt.Key_Enter):
                if event.modifiers() == Qt.ShiftModifier:
                    return super().eventFilter(source, event)
                else:
                    self.on_send_clicked()
                    return True
        return super().eventFilter(source, event)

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
        tooltip = "Attach File" if enabled else "Waiting for the other participant to join and establish encryption..."
        self.attach_button.setToolTip(tooltip)
        self.send_button.setToolTip("Press Enter to send, Shift+Enter for newline" if enabled else tooltip)
        self.message_input.setPlaceholderText("Enter message..." if enabled else tooltip)

    def append_message(self, sender: str, text: str, timestamp: str, is_own: bool, is_file: bool = False, file_name: Optional[str] = None, file_path: Optional[str] = None, file_bytes: Optional[bytes] = None):
        if sender == 'system' and text == '[Decryption key missing]':
            self.append_system_message("🔒 You were not online during the key exchange for this message, so decryption is not possible.")
            return
        try:
            dt_obj = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            formatted_time = dt_obj.strftime('%H:%M:%S')
        except ValueError:
            formatted_time = timestamp

        sender_display = "You" if is_own else f"User_{sender[:6]}..."

        bubble = QWidget()
        bubble.setObjectName("messageBubble")
        
        # Стили для баблов
        if is_own:
            bubble.setStyleSheet("""
                QWidget#messageBubble {
                    background-color: #3a3a3a;
                    border-radius: 18px;
                    border: 1px solid #4a4a4a;
                }
            """)
        else:
            bubble.setStyleSheet("""
                QWidget#messageBubble {
                    background-color: #2a2a2a;
                    border-radius: 18px;
                    border: 1px solid #383838;
                }
            """)

        layout = QVBoxLayout(bubble)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)

        # Заголовок с именем и временем
        header = QLabel(f"<span style='color: #888888; font-size: 11px; font-weight: 500;'>{sender_display}</span> <span style='color: #666666; font-size: 10px;'>{formatted_time}</span>")
        header.setStyleSheet("QLabel { background: transparent; }")
        layout.addWidget(header)

        def add_file_row(handle_file_row_click=None):
            file_icon = ClickableLabel()
            file_icon.setPixmap(self.style().standardIcon(QStyle.SP_FileIcon).pixmap(20, 20))
            file_icon.setStyleSheet("QLabel { background: transparent; }")

            if handle_file_row_click is not None:
                file_icon.set_click_handler(lambda event: handle_file_row_click(event))

            file_label = QLabel(f"<span style='color: #cccccc; font-style: italic; font-size: 13px;'>{file_name}</span>")
            file_label.setStyleSheet("QLabel { background: transparent; }")
            file_label.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
            file_label.setMaximumWidth(220)
            file_label.setWordWrap(False)
            file_label.setTextInteractionFlags(Qt.TextSelectableByMouse)

            metrics = QFontMetrics(file_label.font())
            elided_text = metrics.elidedText(file_name, Qt.ElideRight, 220)
            file_label.setText(f"<span style='color: #cccccc; font-style: italic; font-size: 13px;'>{elided_text}</span>")

            file_row = QHBoxLayout()
            file_row.setSpacing(8)
            file_row.addWidget(file_icon)
            file_row.addWidget(file_label)
            file_row.setAlignment(Qt.AlignLeft)
            
            file_row_container = QWidget()
            file_row_container.setStyleSheet("QWidget { background: transparent; }")
            file_row_container.setLayout(file_row)

            layout.addWidget(file_row_container)

        def handle_img_file_row_click(event, pixmap):
            if event.button() == Qt.LeftButton:
                dialog = ImagePreviewDialog(pixmap)
                dialog.exec_()
        
        def handle_gif_file_row_click(event, gif_bytes):
            if event.button() == Qt.LeftButton:
                dialog = GifPreviewDialog(gif_bytes)
                dialog.exec_()
        
        def handle_txt_file_row_click(event, text, title):
            if event.button() == Qt.LeftButton:
                dialog = TextPreviewDialog(text, title)
                dialog.exec_()
        
        def handle_md_file_row_click(event, text, title):
            if event.button() == Qt.LeftButton:
                dialog = MarkdownPreviewDialog(text, title)
                dialog.exec_()

        if is_file and file_bytes:
            mime_type, _ = mimetypes.guess_type(file_name or "")
            if mime_type is not None and mime_type.startswith("image") and not mime_type.endswith("gif"):
                image = QImage.fromData(file_bytes)
                if not image.isNull():
                    pixmap = QPixmap.fromImage(image)
                    add_file_row(lambda event: handle_img_file_row_click(event, pixmap))
                    img_label = ClickableImage(pixmap)
                    img_label.setStyleSheet("QLabel { background: transparent; border-radius: 8px; }")
                    layout.addWidget(img_label)
            elif mime_type is not None and mime_type.endswith("gif"):
                add_file_row(lambda event: handle_gif_file_row_click(event, file_bytes))
                gif_label = ClickableGifLabel(file_bytes)
                gif_label.setStyleSheet("QLabel { background: transparent; border-radius: 8px; }")
                layout.addWidget(gif_label)
            elif mime_type == "text/plain":
                text = file_bytes.decode(errors="ignore")
                add_file_row(lambda event: handle_txt_file_row_click(event, text, file_name))
            elif mime_type in ("text/markdown", "text/x-markdown") or (file_name or "").lower().endswith(".md"):
                md_text = file_bytes.decode(errors="ignore")
                add_file_row(lambda event: handle_md_file_row_click(event, md_text, file_name))
            elif mime_type is not None and mime_type.startswith("video"):
                suffix = os.path.splitext(file_name or '')[-1]
                temp_video = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
                temp_video.write(file_bytes)
                temp_video.close()

                add_file_row()

                scene = QGraphicsScene()
                video_item = QGraphicsVideoItem()
                video_item.setSize(QSizeF(380, 215))

                scene.addItem(video_item)

                graphics_view = QGraphicsView(scene)
                graphics_view.setFixedSize(380, 215)
                graphics_view.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
                graphics_view.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
                graphics_view.setStyleSheet("QGraphicsView { background: transparent; border: none; border-radius: 8px; }")

                layout.addWidget(graphics_view)

                player = QMediaPlayer()
                player.setVideoOutput(video_item)
                player.setMedia(QMediaContent(QUrl.fromLocalFile(temp_video.name)))
                player.setVolume(50)

                control_panel = QWidget()
                control_panel.setStyleSheet("QWidget { background: rgba(0, 0, 0, 0.3); border-radius: 6px; }")
                control_layout = QHBoxLayout(control_panel)
                control_layout.setContentsMargins(8, 6, 8, 6)
                control_layout.setSpacing(8)

                play_btn = QToolButton()
                play_btn.setIcon(play_btn.style().standardIcon(QStyle.SP_MediaPlay))
                play_btn.setStyleSheet("QToolButton { background: transparent; border: none; color: #cccccc; }")

                def toggle_play():
                    if player.state() == QMediaPlayer.PlayingState:
                        player.pause()
                    else:
                        player.play()

                play_btn.clicked.connect(toggle_play)

                progress_slider = QSlider(Qt.Horizontal)
                progress_slider.setRange(0, 0)
                progress_slider.setStyleSheet("""
                    QSlider::groove:horizontal {
                        border: none;
                        height: 4px;
                        background: #555555;
                        border-radius: 2px;
                    }
                    QSlider::handle:horizontal {
                        background: #cccccc;
                        border: none;
                        width: 12px;
                        height: 12px;
                        border-radius: 6px;
                        margin: -4px 0;
                    }
                    QSlider::sub-page:horizontal {
                        background: #888888;
                        border-radius: 2px;
                    }
                """)

                def update_slider(position):
                    progress_slider.setValue(position)

                def update_duration(duration):
                    progress_slider.setRange(0, duration)

                def set_position(position):
                    player.setPosition(position)

                player.positionChanged.connect(update_slider)
                player.durationChanged.connect(update_duration)
                progress_slider.sliderMoved.connect(set_position)

                volume_slider = QSlider(Qt.Horizontal)
                volume_slider.setRange(0, 100)
                volume_slider.setValue(50)
                volume_slider.setFixedWidth(80)
                volume_slider.setStyleSheet("""
                    QSlider::groove:horizontal {
                        border: none;
                        height: 4px;
                        background: #555555;
                        border-radius: 2px;
                    }
                    QSlider::handle:horizontal {
                        background: #cccccc;
                        border: none;
                        width: 10px;
                        height: 10px;
                        border-radius: 5px;
                        margin: -3px 0;
                    }
                    QSlider::sub-page:horizontal {
                        background: #888888;
                        border-radius: 2px;
                    }
                """)
                volume_slider.valueChanged.connect(player.setVolume)

                vol_label = QLabel("Vol:")
                vol_label.setStyleSheet("QLabel { color: #cccccc; font-size: 11px; background: transparent; }")

                control_layout.addWidget(play_btn)
                control_layout.addWidget(progress_slider)
                control_layout.addWidget(vol_label)
                control_layout.addWidget(volume_slider)

                layout.addWidget(control_panel)

                def update_icon(state):
                    if state == QMediaPlayer.PlayingState:
                        play_btn.setIcon(play_btn.style().standardIcon(QStyle.SP_MediaPause))
                    else:
                        play_btn.setIcon(play_btn.style().standardIcon(QStyle.SP_MediaPlay))

                player.stateChanged.connect(update_icon)

                def handle_media_status(status):
                    if status == QMediaPlayer.EndOfMedia:
                        player.pause()
                        player.setPosition(0)
                        update_icon(QMediaPlayer.PausedState)

                player.mediaStatusChanged.connect(handle_media_status)

                graphics_view.player = player
                graphics_view.temp_path = temp_video.name

                player.pause()
                player.setPosition(0)
            else:
                add_file_row()

            save_button = QPushButton("Save File")
            save_button.setStyleSheet("""
                QPushButton {
                    background-color: #444444;
                    color: #cccccc;
                    border: 1px solid #555555;
                    border-radius: 12px;
                    padding: 8px 16px;
                    font-size: 12px;
                    font-weight: 500;
                }
                QPushButton:hover {
                    background-color: #505050;
                    border-color: #666666;
                }
                QPushButton:pressed {
                    background-color: #383838;
                }
            """)
            def save_file():
                path, _ = QFileDialog.getSaveFileName(self, "Save File", file_name or "download")
                if path:
                    with open(path, "wb") as f:
                        f.write(file_bytes)
            save_button.clicked.connect(save_file)
            layout.addWidget(save_button)
        else:
            message_text = QTextEdit()
            message_text.setReadOnly(True)
            message_text.setHtml(
                f"<div style='color: #eeeeee; font-size: 14px; line-height: 1.4;'>"
                f"{text}"
                f"</div>"
            )
            message_text.setStyleSheet("""
                QTextEdit {
                    background: transparent;
                    border: none;
                    padding: 0;
                }
            """)
            message_text.setWordWrapMode(QTextOption.WrapAnywhere)
            message_text.setMaximumWidth(280)
            message_text.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Minimum)

            document = message_text.document()
            document.setTextWidth(280)
            height = document.size().height()
            message_text.setFixedHeight(height + 4)

            layout.addWidget(message_text)

        wrapper = QWidget()
        wrapper.setStyleSheet("QWidget { background: transparent; }")
        wrapper_layout = QHBoxLayout(wrapper)
        wrapper_layout.setContentsMargins(20, 8, 20, 8)
        wrapper_layout.setAlignment(Qt.AlignRight if is_own else Qt.AlignLeft)
        
        if is_own:
            wrapper_layout.addStretch(1)
            wrapper_layout.addWidget(bubble, 0)
            wrapper_layout.addSpacing(12)
        else:
            wrapper_layout.addSpacing(12)
            wrapper_layout.addWidget(bubble, 0)
            wrapper_layout.addStretch(1)

        self.messages_layout.insertWidget(self.messages_layout.count() - 1, wrapper)
        self.scroll_area.verticalScrollBar().setValue(self.scroll_area.verticalScrollBar().maximum())

    def append_system_message(self, text: str):
        label = QLabel(f"<div style='text-align:center; color: grey;'><i>{text}</i></div>")
        label.setTextFormat(Qt.RichText)
        label.setAlignment(Qt.AlignCenter)
        self.messages_layout.insertWidget(self.messages_layout.count() - 1, label)
        self.scroll_area.verticalScrollBar().setValue(self.scroll_area.verticalScrollBar().maximum())

    '''
    def open_invite_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Invite User")

        layout = QVBoxLayout(dialog)

        user_id_input = QLineEdit()
        user_id_input.setPlaceholderText("Enter User ID to invite...")
        user_id_input.setClearButtonEnabled(True)

        buttons_layout = QHBoxLayout()
        invite_btn = QPushButton("Invite")
        invite_btn.setEnabled(False)
        cancel_btn = QPushButton("Cancel")

        buttons_layout.addWidget(cancel_btn)
        buttons_layout.addWidget(invite_btn)

        layout.addWidget(user_id_input)
        layout.addLayout(buttons_layout)

        def on_text_changed(text):
            invite_btn.setEnabled(bool(text.strip()))

        user_id_input.textChanged.connect(on_text_changed)

        def on_invite():
            user_id = user_id_input.text().strip()
            if user_id:
                self.invite_user_requested.emit(user_id)
                dialog.accept()

        invite_btn.clicked.connect(on_invite)
        cancel_btn.clicked.connect(dialog.reject)

        dialog.exec()
    '''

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
