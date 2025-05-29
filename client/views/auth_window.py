import requests
from PyQt5.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QLineEdit, QPushButton,
    QMessageBox, QTabWidget, QFormLayout
)
from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import QLabel
from PyQt5.QtCore import Qt

from services.api_client import ApiClient

class LoginWindow(QWidget):
    
    def __init__(self, api_client: ApiClient, on_login_success):
        super().__init__()
        self.setWindowTitle("ShadowTalk")
        self.setFixedSize(350, 300)
        self.api_client = api_client
        self.on_login_success = on_login_success

        layout = QVBoxLayout()

        logo_label = QLabel()
        pixmap = QPixmap("assets/icon_no_background.png")
        pixmap = pixmap.scaledToWidth(125)
        logo_label.setPixmap(pixmap)
        logo_label.setAlignment(Qt.AlignCenter)

        layout.addWidget(logo_label)

        self.tabs = QTabWidget()
        self.login_tab = QWidget()
        self.register_tab = QWidget()

        self.tabs.addTab(self.login_tab, "Login")
        self.tabs.addTab(self.register_tab, "Register")

        self.init_login_tab()
        self.init_register_tab()

        layout.addWidget(self.tabs)
        self.setLayout(layout)

    def init_login_tab(self):
        layout = QFormLayout()

        self.login_user_id_input = QLineEdit()
        self.login_user_id_input.setPlaceholderText("User ID")

        self.login_password_input = QLineEdit()
        self.login_password_input.setPlaceholderText("Password")
        self.login_password_input.setEchoMode(QLineEdit.Password)

        self.login_button = QPushButton("Login")
        self.login_button.clicked.connect(self.try_login)

        layout.addRow(QLabel("User ID:"), self.login_user_id_input)
        layout.addRow(QLabel("Password:"), self.login_password_input)
        layout.addRow(self.login_button)

        self.login_tab.setLayout(layout)

    def init_register_tab(self):
        layout = QFormLayout()

        self.register_user_id_input = QLineEdit()
        self.register_user_id_input.setPlaceholderText("User ID")

        self.register_password_input = QLineEdit()
        self.register_password_input.setPlaceholderText("Password")
        self.register_password_input.setEchoMode(QLineEdit.Password)

        self.register_button = QPushButton("Register")
        self.register_button.clicked.connect(self.try_register)

        layout.addRow(QLabel("User ID:"), self.register_user_id_input)
        layout.addRow(QLabel("Password:"), self.register_password_input)
        layout.addRow(self.register_button)

        self.register_tab.setLayout(layout)

    def try_login(self):
        user_id = self.login_user_id_input.text().strip()
        password = self.login_password_input.text().strip()

        if not user_id or not password:
            QMessageBox.warning(self, "Login Error", "User ID and password are required.")
            return

        if not (3 <= len(user_id) <= 50):
            QMessageBox.warning(self, "Login Error", "User ID must be between 3 and 50 characters.")
            return

        if len(password) < 6:
            QMessageBox.warning(self, "Login Error", "Password must be at least 6 characters long.")
            return

        try:
            id = self.api_client.login(user_id, password)['id']
            self.on_login_success(id)
            self.close()
        except requests.HTTPError as e:
            if e.response.status_code == 401:
                QMessageBox.warning(self, "Login Failed", "Invalid credentials.")
            else:
                QMessageBox.critical(self, "Login Error", f"Unexpected error: {e.response.text}")
        except Exception as e:
            QMessageBox.critical(self, "Login Error", f"Unexpected error: {str(e)}")


    def try_register(self):
        user_id = self.register_user_id_input.text().strip()
        password = self.register_password_input.text().strip()

        if not user_id or not password:
            QMessageBox.warning(self, "Registration Error", "User ID and password are required.")
            return

        if not (3 <= len(user_id) <= 50):
            QMessageBox.warning(self, "Registration Error", "User ID must be between 3 and 50 characters.")
            return

        if len(password) < 6:
            QMessageBox.warning(self, "Registration Error", "Password must be at least 6 characters long.")
            return

        try:
            self.api_client.register(user_id, password)
            QMessageBox.information(self, "Registered", "Account created. You can now log in.")
            self.tabs.setCurrentIndex(0)
        except requests.HTTPError as e:
            if e.response.status_code == 400:
                QMessageBox.warning(self, "Registration Failed", "User ID is already taken.")
            else:
                QMessageBox.critical(self, "Registration Error", f"Unexpected error: {e.response.text}")
        except Exception as e:
            QMessageBox.critical(self, "Registration Error", f"Unexpected error: {str(e)}")
