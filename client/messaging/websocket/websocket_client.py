import json
import logging
import threading
from websocket import WebSocketApp
from PyQt5.QtCore import QThread, pyqtSignal

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SecureChat")

class WebSocketClient(QThread):

    connected = pyqtSignal()
    disconnected = pyqtSignal()
    encryption_ready = pyqtSignal(str)
    error_occurred = pyqtSignal(str)
    chat_closed_by_server = pyqtSignal(str)
    user_left = pyqtSignal(dict)

    def __init__(self, base_url="ws://localhost:8000", chat_id=None, user_id=None, parent=None):
        super().__init__(parent)
        self.base_url = base_url
        self.chat_id = chat_id
        self.user_id = user_id
        self.ws = None
        self.running = False
        self.connected_flag = False
        self._stop_event = threading.Event()

    def set_chat(self, chat_id, user_id):
        if self.isRunning():
            logger.warning("Cannot change chat while WebSocket is running. Stop first.")
            return
        self.chat_id = chat_id
        self.user_id = user_id

    def run(self):
        if not self.chat_id or not self.user_id:
            self.error_occurred.emit("WebSocketClient: Chat ID or User ID not set before run()")
            return

        url = f"{self.base_url}/ws/{self.chat_id}/{self.user_id}"
        logger.info(f"Attempting to connect WebSocket to: {url}")
        self.running = True
        self._stop_event.clear()

        def on_message(ws, message):
            try:
                data = json.loads(message)
                msg_type = data.get("type")
                msg_data = data.get("data", {})
                chat_id = msg_data.get("chat_id", self.chat_id)

                if msg_type == "user_left":
                    logger.info(f"User {msg_data.get('user_id')} left chat {chat_id}")
                    self.user_left.emit(data)
                elif msg_type == "encryption_ready":
                    logger.info(f"Encryption ready for chat {chat_id}")
                    self.encryption_ready.emit(chat_id)
                elif msg_type == "chat_status":
                    if msg_data.get("encryption_ready"):
                        logger.info(f"Encryption ready signal via chat_status for {chat_id}")
                        self.encryption_ready.emit(chat_id)
                elif msg_type == "chat_closed":
                    logger.info(f"Chat {chat_id} closed by server/creator.")
                    self.chat_closed_by_server.emit(chat_id)
                elif msg_type == "error":
                    error_msg = msg_data.get("message", "Unknown server error")
                    logger.error(f"Received error from server for chat {chat_id}: {error_msg}")
                    self.error_occurred.emit(f"Server error: {error_msg}")
                else:
                    logger.warning(f"Received unknown message type: {msg_type}")

            except json.JSONDecodeError:
                logger.error(f"WebSocket received invalid JSON: {message}")
                self.error_occurred.emit("Invalid message format received from server.")
            except Exception as e:
                logger.exception(f"Error processing WebSocket message: {e}")
                self.error_occurred.emit(f"Error processing message: {str(e)}")

        def on_error(ws, error):
            if isinstance(error, ConnectionRefusedError):
                logger.error(f"WebSocket connection refused for {url}. Is the server running?")
                self.error_occurred.emit("Connection refused. Server might be down.")
            elif isinstance(error, Exception):
                logger.error(f"WebSocket error for {url}: {type(error).__name__} - {error}")
                self.error_occurred.emit(f"WebSocket error: {str(error)}")
            else:
                logger.error(f"Unknown WebSocket error type for {url}: {error}")
                self.error_occurred.emit(f"Unknown WebSocket error: {str(error)}")
            self.running = False
            self.connected_flag = False

        def on_close(ws, close_status_code, close_msg):
            if self._stop_event.is_set():
                logger.info(f"WebSocket connection closed gracefully for {self.chat_id}.")
            else:
                logger.warning(f"WebSocket connection closed unexpectedly for {self.chat_id}: Code={close_status_code}, Msg='{close_msg}'")

            self.connected_flag = False
            self.running = False
            self.disconnected.emit()

        def on_open(ws):
            logger.info(f"WebSocket connection established for chat {self.chat_id}")
            self.connected_flag = True
            self.connected.emit()

        try:
            self.ws = WebSocketApp(
                url,
                on_open=on_open,
                on_message=on_message,
                on_error=on_error,
                on_close=on_close
            )
            self.ws.run_forever(ping_interval=20, ping_timeout=10)

        except Exception as e:
            logger.exception(f"Failed to initialize or run WebSocketApp for {url}: {e}")
            self.error_occurred.emit(f"WebSocket setup error: {str(e)}")
            self.running = False
            self.connected_flag = False
            self.disconnected.emit()

    def stop(self):
        logger.info(f"Stopping WebSocket connection for chat {self.chat_id}...")
        self._stop_event.set()
        self.running = False
        if self.ws:
            try:
                self.ws.close()
                logger.info(f"WebSocket close() called for chat {self.chat_id}.")
            except Exception as e:
                logger.error(f"Error during WebSocket close for {self.chat_id}: {e}")
        
        self.quit()
        self.wait()
