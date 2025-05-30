import sys
import logging
import asyncio
from PyQt5.QtWidgets import QApplication
from qasync import QEventLoop
#from qt_material import apply_stylesheet

from services.api_client import ApiClient
from services.database_manager import DatabaseManager
from views.main_window import MainWindow
from views.auth_window import LoginWindow

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SecureChat")

api_client = ApiClient()

login_window = None
main_window = None

def start_main_window(user_id, app, loop):
    global main_window
    db_manager = DatabaseManager(user_id)
    main_window = MainWindow(user_id, api_client, db_manager, on_logout=on_logout)
    main_window.show()

def on_login_success(user_id: str):
    global login_window
    if login_window:
        login_window.close()
    start_main_window(user_id, app, loop)

def on_logout():
    global login_window, main_window
    if main_window:
        main_window.close()
        main_window = None

    login_window = LoginWindow(api_client, on_login_success=on_login_success)
    login_window.show()

if __name__ == '__main__':
    app = QApplication(sys.argv)

    app.setStyle('Fusion')

    loop = QEventLoop(app)
    asyncio.set_event_loop(loop)

    login_window = LoginWindow(api_client, on_login_success=on_login_success)
    login_window.show()
    #apply_stylesheet(app, theme='dark_cyan.xml')

    with loop:
        loop.run_forever()
