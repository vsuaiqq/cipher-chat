from PyQt5.QtWidgets import (QComboBox, QDialog, QDialogButtonBox, QFormLayout)

from crypto.base.modes import PaddingMode, CipherMode
from utils.constants import EncryptionAlgorithm

class CreateChatDialog(QDialog):

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create New Chat")
        self.setModal(True)
        self.init_ui()

    def init_ui(self):
        layout = QFormLayout(self)

        self.algorithm_combo = QComboBox()
        self.algorithm_combo.setMinimumWidth(200)
        for algo in EncryptionAlgorithm:
            self.algorithm_combo.addItem(algo.name, algo)
        layout.addRow("Encryption Algorithm:", self.algorithm_combo)

        self.mode_combo = QComboBox()
        self.mode_combo.setMinimumWidth(200)
        for mode in CipherMode:
            self.mode_combo.addItem(mode.name, mode)
        layout.addRow("Cipher Mode:", self.mode_combo)

        self.padding_combo = QComboBox()
        self.padding_combo.setMinimumWidth(200)
        for pad in PaddingMode:
            self.padding_combo.addItem(pad.name, pad)
        layout.addRow("Padding Mode:", self.padding_combo)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)

    def get_algorithm(self):
        return self.algorithm_combo.currentData()

    def get_mode(self):
        return self.mode_combo.currentData()

    def get_padding(self):
        return self.padding_combo.currentData()
