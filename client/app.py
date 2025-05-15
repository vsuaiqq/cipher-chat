import sys
import json
import asyncio
import threading
import time
import os
import uuid
import base64
from typing import Dict, List, Optional, Any
from datetime import datetime
import random
import logging
from pathlib import Path

import requests
from websocket import WebSocketApp
from PyQt5.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout,
                             QHBoxLayout, QPushButton, QLabel, QLineEdit,
                             QTextEdit, QProgressBar, QComboBox, QTabWidget,
                             QFileDialog, QListWidget, QMessageBox, QSplitter,
                             QDialog, QDialogButtonBox, QFormLayout, QMenu)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, pyqtSlot, QTimer, QUrl
from PyQt5.QtGui import QPixmap, QIcon, QTextCursor

# Для шифрования используем стандартную библиотеку Python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
import sqlite3
import hashlib # Added for key derivation

from enum import Enum

import os
from enum import Enum
from typing import List, Tuple, Optional

class PaddingMode(Enum):
    ZEROS = 0      # Дополнение нулями
    ANSI_X923 = 1  # ANSI X.923 - заполнение нулями и последний байт - количество байт
    PKCS7 = 2      # PKCS7 - все байты содержат количество байт дополнения
    ISO_10126 = 3  # ISO 10126 - случайные байты + последний байт - количество

class CipherMode(Enum):
    ECB = 0        # Electronic Codebook
    CBC = 1        # Cipher Block Chaining
    PCBC = 2       # Propagating Cipher Block Chaining
    CFB = 3        # Cipher Feedback
    OFB = 4        # Output Feedback
    CTR = 5        # Counter
    RANDOM_DELTA = 6  # Random Delta

class MAGENTA:
    BLOCK_SIZE = 16
    KEY_SIZE = 16
    ROUNDS = 6

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"Ключ должен быть ровно {self.KEY_SIZE} байт (128 бит)")

        self.K1 = key[:8]
        self.K2 = key[8:16]
        
        #if self.K1 == self.K2:
        #    raise ValueError("Обнаружен слабый ключ: K1 = K2. Используйте разные подключи.")
        
        if all(b == 0 for b in self.K1) or all(b == 0 for b in self.K2):
            raise ValueError("Обнаружен слабый ключ: все нулевые подключи недопустимы.")
            
        self._generate_gf256_tables()
    
    def _generate_gf256_tables(self):
        poly = 0x165
        
        self.exp_table = [0] * 256
        self.log_table = [0] * 256
        
        x = 1
        for i in range(255):
            self.exp_table[i] = x
            
            x <<= 1
            if x & 0x100:
                x ^= poly

        self.exp_table[255] = self.exp_table[0]
        
        for i in range(1, 256):
            self.log_table[self.exp_table[i-1]] = i-1
        
        self.f_table = [0] * 256
        for i in range(256):
            self.f_table[i] = self._f(i)
    
    def _f(self, x: int) -> int:
        if x == 0:
            return 0
        return self.exp_table[x]
    
    def _pe(self, x: int, y: int) -> Tuple[int, int]:
        fx = self.f_table[x]
        fy = self.f_table[y]
        return (self.f_table[x ^ fy], self.f_table[y ^ fx])
    
    def _pi(self, data: bytes) -> bytes:
        assert len(data) == 16, "Функция π требует блок из 16 байт"
        
        result = bytearray(16)
        for i in range(8):
            result[i], result[i+8] = self._pe(data[i], data[i+8])
        
        return bytes(result)
    
    def _t(self, data: bytes) -> bytes:
        result = data
        for _ in range(4):
            result = self._pi(result)
        return result
    
    def _c(self, data: bytes, round_keys: List[bytes], round_index: int) -> bytes:
        key = round_keys[round_index % len(round_keys)]
        
        x_e = bytearray(8)
        for i in range(8):
            x_e[i] = data[i] ^ key[i]
        
        x_o = bytearray(8)
        for i in range(8):
            x_o[i] = data[i+8] ^ key[i]
        
        combined = bytes(x_e) + bytes(x_o)
        
        return self._t(combined)
    
    def _e3(self, data: bytes) -> bytes:
        round_keys = [self.K1, self.K2]
        
        result = data
        for j in range(3):
            result = self._c(result, round_keys, j)
        
        return result
    
    def encrypt_block(self, plaintext: bytes) -> bytes:
        if len(plaintext) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть ровно {self.BLOCK_SIZE} байт")
        
        L = plaintext[:8]
        R = plaintext[8:16]
        
        key_sequence = [self.K1, self.K2, self.K1, self.K2, self.K1, self.K2]
        
        for i in range(self.ROUNDS):
            e3_input = R + key_sequence[i]
            e3_output = self._e3(e3_input)[:8]
            
            L_new = bytearray(8)
            for j in range(8):
                L_new[j] = L[j] ^ e3_output[j]
            
            L, R = R, bytes(L_new)
        
        return R + L
    
    def decrypt_block(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть ровно {self.BLOCK_SIZE} байт")
        
        R = ciphertext[:8]
        L = ciphertext[8:16]
        
        key_sequence = [self.K2, self.K1, self.K2, self.K1, self.K2, self.K1]
        
        for i in range(self.ROUNDS):
            e3_input = L + key_sequence[i]
            e3_output = self._e3(e3_input)[:8]
            
            R_new = bytearray(8)
            for j in range(8):
                R_new[j] = R[j] ^ e3_output[j]
            
            R, L = L, bytes(R_new)
        
        return L + R
    
    def _pad_data(self, data: bytes, mode: PaddingMode) -> bytes:
        pad_len = self.BLOCK_SIZE - (len(data) % self.BLOCK_SIZE)
        
        if pad_len == 0:
            pad_len = self.BLOCK_SIZE
        
        if mode == PaddingMode.ZEROS:
            padding = bytes([0] * pad_len)
        elif mode == PaddingMode.ANSI_X923:
            padding = bytes([0] * (pad_len - 1) + [pad_len])
        elif mode == PaddingMode.PKCS7:
            padding = bytes([pad_len] * pad_len)
        elif mode == PaddingMode.ISO_10126:
            padding = os.urandom(pad_len - 1) + bytes([pad_len])
        else:
            raise ValueError(f"Неизвестный режим дополнения: {mode}")
        
        return data + padding
    
    def _unpad_data(self, data: bytes, mode: PaddingMode) -> bytes:
        if len(data) == 0:
            return b''
            
        if len(data) % self.BLOCK_SIZE != 0:
            raise ValueError("Некорректная длина данных для удаления дополнения")
        
        if mode == PaddingMode.ZEROS:
            i = len(data) - 1
            while i >= 0 and data[i] == 0:
                i -= 1
            
            if i < 0:
                return b''
                
            return data[:i + 1]
        
        elif mode in (PaddingMode.ANSI_X923, PaddingMode.PKCS7, PaddingMode.ISO_10126):
            pad_len = data[-1]
            
            if pad_len == 0 or pad_len > self.BLOCK_SIZE:
                if pad_len == 0:
                    return data
                raise ValueError("Некорректное значение дополнения")
            
            if mode == PaddingMode.PKCS7:
                for i in range(len(data) - pad_len, len(data)):
                    if data[i] != pad_len:
                        if all(b != pad_len for b in data[-pad_len:-1]):
                            return data
                        raise ValueError("Некорректное дополнение PKCS7")
            
            elif mode == PaddingMode.ANSI_X923:
                for i in range(len(data) - pad_len, len(data) - 1):
                    if data[i] != 0:
                        return data
                        
            return data[:-pad_len]
        
        else:
            raise ValueError(f"Неизвестный режим дополнения: {mode}")
    
    def _generate_iv(self) -> bytes:
        return os.urandom(self.BLOCK_SIZE)
    
    def encrypt(self, data: bytes, mode: CipherMode = CipherMode.ECB, 
                iv: Optional[bytes] = None, padding: PaddingMode = PaddingMode.PKCS7) -> bytes:
        if len(data) == 0:
            padded_data = self._pad_data(data, padding)
        else:
            padded_data = self._pad_data(data, padding)
        
        if mode != CipherMode.ECB:
            if iv is None:
                iv = self._generate_iv()
                result = bytearray(iv)
            else:
                if len(iv) != self.BLOCK_SIZE:
                    raise ValueError(f"IV должен быть размером {self.BLOCK_SIZE} байт")
                result = bytearray(iv)
        else:
            result = bytearray()
        
        if mode == CipherMode.ECB:
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                result.extend(self.encrypt_block(block))
        
        elif mode == CipherMode.CBC:
            prev_block = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                xored_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    xored_block[j] = block[j] ^ prev_block[j]
                
                encrypted_block = self.encrypt_block(bytes(xored_block))
                result.extend(encrypted_block)
                prev_block = encrypted_block
        
        elif mode == CipherMode.PCBC:
            prev_block = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                xored_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    xored_block[j] = block[j] ^ prev_block[j]
                
                encrypted_block = self.encrypt_block(bytes(xored_block))
                result.extend(encrypted_block)
                
                next_prev = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    next_prev[j] = block[j] ^ encrypted_block[j]
                prev_block = bytes(next_prev)
        
        elif mode == CipherMode.CFB:
            prev_block = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                encrypted_prev = self.encrypt_block(prev_block)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = block[j] ^ encrypted_prev[j]
                
                result.extend(output_block)
                prev_block = bytes(output_block)
        
        elif mode == CipherMode.OFB:
            register = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                register = self.encrypt_block(register)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = block[j] ^ register[j]
                
                result.extend(output_block)
        
        elif mode == CipherMode.CTR:
            counter = int.from_bytes(iv, byteorder='big')
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                counter_bytes = counter.to_bytes(self.BLOCK_SIZE, byteorder='big')
                
                encrypted_counter = self.encrypt_block(counter_bytes)
                
                output_block = bytearray(min(self.BLOCK_SIZE, len(padded_data) - i))
                for j in range(len(output_block)):
                    output_block[j] = block[j] ^ encrypted_counter[j]
                
                result.extend(output_block)
                counter += 1
        
        elif mode == CipherMode.RANDOM_DELTA:
            delta = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                xored_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    xored_block[j] = block[j] ^ delta[j]
                
                encrypted_block = self.encrypt_block(bytes(xored_block))
                result.extend(encrypted_block)
                
                delta = self.encrypt_block(delta)
        
        else:
            raise ValueError(f"Неизвестный режим шифрования: {mode}")
        
        return bytes(result)
    
    def decrypt(self, data: bytes, mode: CipherMode = CipherMode.ECB, 
                iv: Optional[bytes] = None, padding: PaddingMode = PaddingMode.PKCS7) -> bytes:
        if len(data) == 0:
            return b''
            
        if len(data) % self.BLOCK_SIZE != 0:
            raise ValueError(f"Длина данных должна быть кратна {self.BLOCK_SIZE}")
        
        if mode != CipherMode.ECB and iv is None:
            iv = data[:self.BLOCK_SIZE]
            data = data[self.BLOCK_SIZE:]
        
        result = bytearray()
        
        if mode == CipherMode.ECB:
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                result.extend(self.decrypt_block(block))
        
        elif mode == CipherMode.CBC:
            prev_block = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                decrypted_block = self.decrypt_block(block)

                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = decrypted_block[j] ^ prev_block[j]
                
                result.extend(output_block)
                prev_block = block
        
        elif mode == CipherMode.PCBC:
            prev_block = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                decrypted_block = self.decrypt_block(block)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = decrypted_block[j] ^ prev_block[j]
                
                result.extend(output_block)
                
                next_prev = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    next_prev[j] = output_block[j] ^ block[j]
                prev_block = bytes(next_prev)
        
        elif mode == CipherMode.CFB:
            prev_block = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                encrypted_prev = self.encrypt_block(prev_block)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = block[j] ^ encrypted_prev[j]
                
                result.extend(output_block)
                prev_block = block
        
        elif mode == CipherMode.OFB:
            register = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                register = self.encrypt_block(register)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = block[j] ^ register[j]
                
                result.extend(output_block)
        
        elif mode == CipherMode.CTR:
            counter = int.from_bytes(iv, byteorder='big')
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                counter_bytes = counter.to_bytes(self.BLOCK_SIZE, byteorder='big')
                
                encrypted_counter = self.encrypt_block(counter_bytes)
                
                output_block = bytearray(len(block))
                for j in range(len(output_block)):
                    output_block[j] = block[j] ^ encrypted_counter[j]
                
                result.extend(output_block)
                counter += 1
        
        elif mode == CipherMode.RANDOM_DELTA:
            delta = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                decrypted_block = self.decrypt_block(block)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = decrypted_block[j] ^ delta[j]
                
                result.extend(output_block)
                
                delta = self.encrypt_block(delta)
        
        else:
            raise ValueError(f"Неизвестный режим шифрования: {mode}")
        
        return self._unpad_data(bytes(result), padding)

# Настройка логирования
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger("SecureChat")

class EncryptionAlgorithm(Enum):
    Camellia = 0
    MAGENTA = 1

class CryptographyManager:
    """Класс для шифрования и дешифрования данных с поддержкой разных алгоритмов"""
    
    def __init__(self):
        self.backend = default_backend()

    def generate_iv(self, block_size=16):
        """Генерация вектора инициализации"""
        return os.urandom(block_size)

    def encrypt(self, algorithm: EncryptionAlgorithm, key: bytes, plaintext: bytes, 
                mode: CipherMode = CipherMode.CBC, padding_mode: PaddingMode = PaddingMode.PKCS7,
                iv: bytes = None) -> tuple:        
        if algorithm == EncryptionAlgorithm.Camellia:
            return self._encrypt_aes(key, plaintext, mode, padding_mode, iv)
        elif algorithm == EncryptionAlgorithm.MAGENTA:
            return self._encrypt_magenta(key, plaintext, mode, padding_mode, iv)
        else:
            raise ValueError(f"Encryption not implemented for {algorithm}")

    def decrypt(self, algorithm: EncryptionAlgorithm, key: bytes, ciphertext: bytes, 
                mode: CipherMode = CipherMode.CBC, padding_mode: PaddingMode = PaddingMode.PKCS7,
                iv: bytes = None) -> bytes:     
        if algorithm == EncryptionAlgorithm.Camellia:
            return self._decrypt_aes(key, ciphertext, mode, padding_mode, iv)
        elif algorithm == EncryptionAlgorithm.MAGENTA:
            return self._decrypt_magenta(key, ciphertext, mode, padding_mode, iv)
        else:
            raise ValueError(f"Decryption not implemented for {algorithm}")

    def _encrypt_camellia(self, key: bytes, plaintext: bytes, mode: CipherMode, 
                     padding_mode: PaddingMode, iv: bytes = None) -> tuple:
        return plaintext

    def _decrypt_camellia(self, key: bytes, ciphertext: bytes, mode: CipherMode,
                     padding_mode: PaddingMode, iv: bytes) -> bytes:
        return ciphertext

    def _encrypt_magenta(self, key: bytes, plaintext: bytes, mode: CipherMode,
                         padding_mode: PaddingMode, iv: bytes = None) -> tuple:
        """Шифрование с использованием MAGENTA"""
        if iv is None:
            iv = self.generate_iv(16)  # MAGENTA использует 16-байтные блоки
        print('\n\n\n', mode, padding_mode, key, iv, '\n\n\n')
        cipher = MAGENTA(key)
        ciphertext = cipher.encrypt(plaintext, mode=mode, iv=iv, padding=padding_mode)
        
        return ciphertext, iv

    def _decrypt_magenta(self, key: bytes, ciphertext: bytes, mode: CipherMode,
                         padding_mode: PaddingMode, iv: bytes) -> bytes:
        """Дешифрование с использованием MAGENTA"""
        print('\n\n\n', mode, padding_mode, key, iv, '\n\n\n')
        cipher = MAGENTA(key)
        plaintext = cipher.decrypt(ciphertext, mode=mode, iv=iv, padding=padding_mode)
        
        return plaintext

class DatabaseManager:
    """Класс для работы с базой данных SQLite"""
    
    def __init__(self, db_path="secure_chat.db"):
        timestamp = int(time.time() * 1000)
        rand_suffix = random.randint(10000, 99999)
        db_name = f"secure_chat_{timestamp}_{rand_suffix}.db"
        self.db_path = Path(db_name)
        logger.info(f"Initializing database at: {self.db_path.resolve()}")
        
        self.init_db()
        self.migrate_db()  # Добавляем вызов миграции

    def _get_connection(self):
        """Helper method to get a database connection."""
        return sqlite3.connect(self.db_path)

    def init_db(self):
        """Инициализация базы данных"""
        conn = self._get_connection()
        cursor = conn.cursor()

        # Включаем поддержку внешних ключей
        cursor.execute("PRAGMA foreign_keys = ON;")

        # Создание таблицы чатов с новыми полями
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS chats (
            chat_id TEXT PRIMARY KEY,
            algorithm TEXT NOT NULL,
            mode TEXT NOT NULL,
            padding TEXT NOT NULL,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL,
            is_creator BOOLEAN NOT NULL
        )
        ''')

        # Создание таблицы сообщений
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            message_id TEXT PRIMARY KEY,
            chat_id TEXT,
            sender TEXT, -- user_id of sender
            timestamp TEXT,
            encrypted_message TEXT, -- base64 encoded
            decrypted_message TEXT, -- Store decrypted for display
            iv_nonce TEXT, -- base64 encoded
            encryption_mode TEXT,
            padding_mode TEXT,
            is_file BOOLEAN DEFAULT 0,
            file_name TEXT,
            file_path TEXT, -- Path where the decrypted file is stored locally
            FOREIGN KEY (chat_id) REFERENCES chats (chat_id) ON DELETE CASCADE -- Cascade delete
        )
        ''')

        # Создание таблицы для хранения ключей
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS keys (
            chat_id TEXT PRIMARY KEY,
            shared_key TEXT, -- base64 encoded AES key
            p TEXT,
            g TEXT,
            private_key TEXT,
            public_key TEXT,
            other_public_key TEXT,
            FOREIGN KEY (chat_id) REFERENCES chats (chat_id) ON DELETE CASCADE -- Cascade delete
        )
        ''')

        conn.commit()
        conn.close()
    
    def migrate_db(self):
        """Миграция существующей базы данных до новой версии"""
        conn = self._get_connection()
        cursor = conn.cursor()
        
        try:
            # Проверяем существование новых колонок
            cursor.execute("PRAGMA table_info(chats)")
            columns = [column[1] for column in cursor.fetchall()]
            
            # Добавляем недостающие колонки
            if 'mode' not in columns:
                cursor.execute("ALTER TABLE chats ADD COLUMN mode TEXT NOT NULL DEFAULT 'CBC'")
            if 'padding' not in columns:
                cursor.execute("ALTER TABLE chats ADD COLUMN padding TEXT NOT NULL DEFAULT 'PKCS7'")
                
            conn.commit()
            logger.info("Database migration completed successfully")
        except sqlite3.Error as e:
            logger.error(f"Database migration failed: {e}")
            raise
        finally:
            conn.close()

    def save_chat(self, chat_id, algorithm, mode, padding, created_at, status, is_creator):
        """Сохранение информации о чате с параметрами шифрования"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
            INSERT OR REPLACE INTO chats 
            (chat_id, algorithm, mode, padding, created_at, status, is_creator)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                chat_id, 
                algorithm.name if hasattr(algorithm, 'name') else str(algorithm),
                mode.name if hasattr(mode, 'name') else str(mode),
                padding.name if hasattr(padding, 'name') else str(padding),
                created_at, 
                status, 
                int(is_creator)  # Конвертируем bool в int для SQLite
            ))
            conn.commit()
            logger.info(f"Saved chat {chat_id} to DB. Algorithm: {algorithm}, Mode: {mode}, Padding: {padding}")
        except sqlite3.Error as e:
            logger.error(f"Error saving chat {chat_id}: {e}")
            raise
        finally:
            conn.close()

    def update_chat_status(self, chat_id, status):
        """Обновление статуса чата"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
            UPDATE chats SET status = ? WHERE chat_id = ?
            ''', (status, chat_id))
            conn.commit()
            logger.info(f"Updated status for chat {chat_id} to {status}.")
        except sqlite3.Error as e:
            logger.error(f"Error updating status for chat {chat_id}: {e}")
        finally:
            conn.close()

    def save_message(self, message_id, chat_id, sender, timestamp, encrypted_message,
                       decrypted_message, iv_nonce, encryption_mode, padding_mode,
                       is_file=False, file_name=None, file_path=None):
        """Сохранение сообщения"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
            INSERT OR REPLACE INTO messages
            (message_id, chat_id, sender, timestamp, encrypted_message, decrypted_message,
             iv_nonce, encryption_mode, padding_mode, is_file, file_name, file_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (message_id, chat_id, sender, timestamp, encrypted_message, decrypted_message,
                  iv_nonce, encryption_mode, padding_mode, is_file, file_name, file_path))
            conn.commit()
            logger.debug(f"Saved message {message_id} for chat {chat_id}.")
        except sqlite3.Error as e:
            logger.error(f"Error saving message {message_id} for chat {chat_id}: {e}")
        finally:
            conn.close()

    def save_keys(self, chat_id, shared_key, p, g, private_key, public_key, other_public_key):
        """Сохранение ключей чата. shared_key should be base64 encoded."""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            cursor.execute('''
            INSERT OR REPLACE INTO keys
            (chat_id, shared_key, p, g, private_key, public_key, other_public_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                chat_id,
                shared_key, # Already base64 encoded string
                str(p) if p is not None else None,
                str(g) if g is not None else None,
                str(private_key) if private_key is not None else None,
                str(public_key) if public_key is not None else None,
                str(other_public_key) if other_public_key is not None else None
            ))
            conn.commit()
            logger.info(f"Saved keys for chat {chat_id}.")
        except sqlite3.Error as e:
            logger.error(f"Error saving keys for chat {chat_id}: {e}")
        finally:
            conn.close()

    def get_chats(self):
        """Получение списка чатов с параметрами шифрования"""
        conn = self._get_connection()
        cursor = conn.cursor()
        chats_data = []
        try:
            cursor.execute('''
            SELECT chat_id, algorithm, mode, padding, created_at, status, is_creator FROM chats
            ''')
            chats = cursor.fetchall()
            chats_data = [
                {
                    "chat_id": chat[0],
                    "algorithm": EncryptionAlgorithm[chat[1]],
                    "mode": CipherMode[chat[2]],
                    "padding": PaddingMode[chat[3]],
                    "created_at": chat[4],
                    "status": chat[5],
                    "is_creator": bool(chat[6])
                }
                for chat in chats
            ]
        except sqlite3.Error as e:
            logger.error(f"Error getting chats: {e}")
        finally:
            conn.close()
        return chats_data

    def get_messages(self, chat_id):
        """Получение сообщений чата"""
        conn = self._get_connection()
        cursor = conn.cursor()
        messages_data = []
        try:
            cursor.execute('''
            SELECT message_id, sender, timestamp, decrypted_message, is_file, file_name, file_path
            FROM messages
            WHERE chat_id = ?
            ORDER BY timestamp ASC
            ''', (chat_id,))
            messages = cursor.fetchall()
            messages_data = [
                {
                    "message_id": msg[0],
                    "sender": msg[1],
                    "timestamp": msg[2],
                    "text": msg[3],
                    "is_file": bool(msg[4]),
                    "file_name": msg[5],
                    "file_path": msg[6]
                }
                for msg in messages
            ]
        except sqlite3.Error as e:
            logger.error(f"Error getting messages for chat {chat_id}: {e}")
        finally:
            conn.close()
        return messages_data

    def get_chat_key(self, chat_id):
        """Получение ключей чата. Returns base64 encoded shared_key."""
        conn = self._get_connection()
        cursor = conn.cursor()
        key_data = None
        try:
            cursor.execute('''
            SELECT shared_key, p, g, private_key, public_key, other_public_key
            FROM keys
            WHERE chat_id = ?
            ''', (chat_id,))
            key_row = cursor.fetchone()
            if key_row:
                key_data = {
                    "shared_key": key_row[0], # Base64 encoded string
                    "p": int(key_row[1]) if key_row[1] else None,
                    "g": int(key_row[2]) if key_row[2] else None,
                    "private_key": int(key_row[3]) if key_row[3] else None,
                    "public_key": int(key_row[4]) if key_row[4] else None,
                    "other_public_key": int(key_row[5]) if key_row[5] else None
                }
        except sqlite3.Error as e:
            logger.error(f"Error getting keys for chat {chat_id}: {e}")
        finally:
            conn.close()
        return key_data

    def delete_chat(self, chat_id):
        """Удаление чата и связанных данных из базы данных"""
        conn = self._get_connection()
        cursor = conn.cursor()
        try:
            # Внешние ключи с ON DELETE CASCADE должны автоматически удалить
            # связанные сообщения и ключи при удалении чата.
            cursor.execute('DELETE FROM chats WHERE chat_id = ?', (chat_id,))
            conn.commit()
            logger.info(f"Deleted chat {chat_id} and related data from DB.")
        except sqlite3.Error as e:
            logger.error(f"Error deleting chat {chat_id}: {str(e)}")
        finally:
            conn.close()

    def close_db(self):
        """Close the database connection (optional, usually handled by context managers or closing app)."""
        # In this simple script, connections are opened/closed per operation.
        # If connection pooling were used, this would close the pool.
        pass

    def delete_db_file(self):
        """Deletes the database file itself."""
        try:
            if self.db_path.exists():
                os.remove(self.db_path)
                logger.info(f"Deleted database file: {self.db_path}")
        except OSError as e:
            logger.error(f"Error deleting database file {self.db_path}: {e}")


class ApiClient:
    """Класс для взаимодействия с API сервера"""

    def __init__(self, base_url="http://localhost:8000"):
        self.base_url = base_url
        self.session = requests.Session()
        # Add a timeout to requests
        self.timeout = 15 # seconds

    def _request(self, method, endpoint, **kwargs):
        """Helper method for making requests."""
        url = f"{self.base_url}{endpoint}"
        try:
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
            response.raise_for_status() # Raises HTTPError for bad responses (4xx or 5xx)
            return response.json()
        except requests.exceptions.Timeout:
            logger.error(f"Request timed out: {method} {url}")
            raise TimeoutError(f"Request to {url} timed out.")
        except requests.exceptions.ConnectionError:
            logger.error(f"Connection error: {method} {url}")
            raise ConnectionError(f"Could not connect to {self.base_url}.")
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error: {e.response.status_code} {method} {url} - {e.response.text}")
            raise e # Re-raise the HTTPError
        except requests.exceptions.RequestException as e:
            logger.error(f"Request exception: {method} {url} - {e}")
            raise e # Re-raise other request exceptions
        except json.JSONDecodeError:
            logger.error(f"Failed to decode JSON response from {method} {url}")
            raise ValueError(f"Invalid JSON response from {url}")

    def create_chat(self, user_id, algorithm):
        """Создание нового чата"""
        data = {"user_id": user_id, "algorithm": 'camellia'}
        return self._request("post", "/api/chat/create", json=data)

    def join_chat(self, chat_id, user_id):
        """Присоединение к чату"""
        data = {"chat_id": chat_id, "user_id": user_id}
        return self._request("post", "/api/chat/join", json=data)

    def leave_chat(self, chat_id, user_id):
        """Выход из чата"""
        data = {"chat_id": chat_id, "user_id": user_id}
        return self._request("post", "/api/chat/leave", json=data)

    def close_chat(self, chat_id, user_id):
        """Закрытие чата (только создателем)"""
        data = {"chat_id": chat_id, "user_id": user_id}
        return self._request("post", "/api/chat/close", json=data)

    def get_dh_params(self, chat_id):
        """Получение параметров Диффи-Хеллмана"""
        return self._request("get", f"/api/chat/{chat_id}/dh_params")

    def store_public_key(self, chat_id, user_id, public_key):
        """Отправка публичного ключа"""
        data = {"chat_id": chat_id, "user_id": user_id, "public_key": public_key}
        return self._request("post", "/api/chat/public_key", json=data)

    def get_participant_key(self, chat_id, user_id):
        """Получение ключа другого участника"""
        params = {"user_id": user_id}
        return self._request("get", f"/api/chat/{chat_id}/participant_key", params=params)

    def send_message(self, chat_id, user_id, encrypted_message, iv_nonce,
                     encryption_mode, padding_mode, is_file=False, file_name=None):
        """Отправка зашифрованного сообщения или файла"""
        url = f"{self.base_url}/api/chat/send"
        data = {
            "chat_id": chat_id,
            "user_id": user_id,
            "encrypted_message": encrypted_message, # Base64 encoded string
            "iv_nonce": iv_nonce,                 # Base64 encoded string
            "encryption_mode": encryption_mode,
            "padding_mode": padding_mode,
            "is_file": is_file,
            "file_name": file_name if is_file else None
        }
        # Sending as JSON for simplicity, even for files. Server needs to handle base64 data.
        # For very large files, streaming upload would be better, but complex.
        return self._request("post", "/api/chat/send", json=data)


    def get_chat_messages(self, chat_id, user_id, since=None):
        """Получение сообщений чата"""
        params = {"user_id": user_id}
        if since:
            params["since"] = since
        return self._request("get", f"/api/chat/{chat_id}/messages", params=params)

    def get_user_chats(self, user_id):
        """Получение списка чатов пользователя (не используется в текущей логике, но может быть полезно)"""
        return self._request("get", f"/api/user/{user_id}/chats")


class WebSocketClient(QThread):
    """Класс для работы с WebSocket подключением"""

    # Сигналы для оповещения UI о событиях
    message_received = pyqtSignal(dict)      # Emits raw message data dict
    file_received = pyqtSignal(dict)         # Emits file metadata dict
    connected = pyqtSignal()
    disconnected = pyqtSignal()
    encryption_ready = pyqtSignal(str)       # Emits chat_id
    error_occurred = pyqtSignal(str)         # Emits error message string
    chat_closed_by_server = pyqtSignal(str)  # Emits chat_id when server closes it
    user_left = pyqtSignal(dict)             # Emits {'chat_id': str, 'user_id': str}

    def __init__(self, base_url="ws://localhost:8000", chat_id=None, user_id=None, parent=None):
        super().__init__(parent)
        self.base_url = base_url
        self.chat_id = chat_id
        self.user_id = user_id
        self.ws = None
        self.running = False
        self.connected_flag = False
        self._stop_event = threading.Event() # For graceful shutdown

    def set_chat(self, chat_id, user_id):
        """Установка параметров чата. Should be called before starting."""
        if self.isRunning():
             logger.warning("Cannot change chat while WebSocket is running. Stop first.")
             return
        self.chat_id = chat_id
        self.user_id = user_id

    def run(self):
        """Основной метод потока"""
        if not self.chat_id or not self.user_id:
            self.error_occurred.emit("WebSocketClient: Chat ID or User ID not set before run()")
            return

        url = f"{self.base_url}/ws/{self.chat_id}/{self.user_id}"
        logger.info(f"Attempting to connect WebSocket to: {url}")
        self.running = True
        self._stop_event.clear()

        # Define handlers within run to capture self correctly
        def on_message(ws, message):
            try:
                # logger.debug(f"WebSocket received raw message: {message}") # Can be noisy
                data = json.loads(message)
                msg_type = data.get("type")
                msg_data = data.get("data", {})
                chat_id = msg_data.get("chat_id", self.chat_id) # Use chat_id from message if available

                if msg_type == "user_left":
                    logger.info(f"User {msg_data.get('user_id')} left chat {chat_id}")
                    self.user_left.emit(msg_data)
                elif msg_type == "message":
                    logger.debug(f"Received message for chat {chat_id}")
                    self.message_received.emit(msg_data)
                elif msg_type == "file":
                    logger.debug(f"Received file metadata for chat {chat_id}")
                    self.file_received.emit(msg_data)
                elif msg_type == "encryption_ready":
                    logger.info(f"Encryption ready for chat {chat_id}")
                    self.encryption_ready.emit(chat_id)
                elif msg_type == "chat_status":
                    if msg_data.get("encryption_ready"):
                        logger.info(f"Encryption ready signal via chat_status for {chat_id}")
                        self.encryption_ready.emit(chat_id)
                    # Can handle other status updates here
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
            # Distinguish between WebSocketApp internal errors and connection errors
            if isinstance(error, ConnectionRefusedError):
                 logger.error(f"WebSocket connection refused for {url}. Is the server running?")
                 self.error_occurred.emit("Connection refused. Server might be down.")
            elif isinstance(error, Exception): # Catch other potential exceptions
                 logger.error(f"WebSocket error for {url}: {type(error).__name__} - {error}")
                 self.error_occurred.emit(f"WebSocket error: {str(error)}")
            else: # Should not happen with standard websocket-client errors
                 logger.error(f"Unknown WebSocket error type for {url}: {error}")
                 self.error_occurred.emit(f"Unknown WebSocket error: {str(error)}")
            self.running = False # Stop running if a significant error occurs
            self.connected_flag = False
            # self.disconnected.emit() # Emit disconnected signal on error too

        def on_close(ws, close_status_code, close_msg):
            # Check if stop was requested gracefully
            if self._stop_event.is_set():
                 logger.info(f"WebSocket connection closed gracefully for {self.chat_id}.")
            else:
                 logger.warning(f"WebSocket connection closed unexpectedly for {self.chat_id}: Code={close_status_code}, Msg='{close_msg}'")
                 # Optionally emit an error if the close was unexpected
                 # self.error_occurred.emit(f"WebSocket closed unexpectedly: {close_msg}")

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
            # run_forever blocks until connection closes or stop() is called
            # Use a short ping interval/timeout to detect dead connections sooner
            self.ws.run_forever(ping_interval=20, ping_timeout=10)

        except Exception as e:
            logger.exception(f"Failed to initialize or run WebSocketApp for {url}: {e}")
            self.error_occurred.emit(f"WebSocket setup error: {str(e)}")
            self.running = False
            self.connected_flag = False
            self.disconnected.emit() # Ensure disconnected signal is emitted on setup failure


    def stop(self):
        """Остановка WebSocket соединения"""
        logger.info(f"Stopping WebSocket connection for chat {self.chat_id}...")
        self._stop_event.set() # Signal that the closure is intentional
        self.running = False
        if self.ws:
            try:
                self.ws.close()
                logger.info(f"WebSocket close() called for chat {self.chat_id}.")
            except Exception as e:
                logger.error(f"Error during WebSocket close for {self.chat_id}: {e}")
        # Wait briefly for the run_forever loop to exit
        # Note: This join might block longer if run_forever doesn't exit promptly
        # self.wait(1000) # Wait up to 1 second. Be careful with blocking GUI thread if called directly.


    def send_json(self, data: dict):
         """Sends a JSON message through the WebSocket."""
         if self.ws and self.connected_flag:
             try:
                 self.ws.send(json.dumps(data))
                 logger.debug(f"Sent WebSocket message: {data}")
             except Exception as e:
                 logger.error(f"Failed to send WebSocket message: {e}")
                 self.error_occurred.emit(f"Failed to send message: {e}")
         else:
             logger.warning("WebSocket not connected, cannot send message.")
             self.error_occurred.emit("Cannot send message: Not connected.")


class DiffieHellmanClient:
    """Класс для работы с Diffie-Hellman обменом ключами"""

    @staticmethod
    def generate_private_key(p):
        """Генерация приватного ключа"""
        # Ensure p is large enough for reasonable security, though real DH needs much larger primes
        if p < 23: # Small example minimum
             raise ValueError("Prime 'p' is too small for Diffie-Hellman.")
        # Private key 'a' should be 1 < a < p-1
        # For simplicity, using p-2; real DH might have stricter subgroup requirements
        return random.randint(2, p - 2)

    @staticmethod
    def generate_public_key(p, g, private_key):
        """Генерация публичного ключа (A = g^a mod p)"""
        # Basic modular exponentiation
        return pow(g, private_key, p)

    @staticmethod
    def generate_shared_secret(p, other_public_key, private_key):
        """Генерация общего секретного ключа (S = B^a mod p)"""
        # Basic modular exponentiation
        return pow(other_public_key, private_key, p)

    @staticmethod
    def derive_aes_key(shared_secret: int, key_size: int = 32) -> bytes:
        """Получение ключа AES из общего секрета (целого числа). Uses SHA-256."""
        if key_size not in [16, 24, 32]:
            raise ValueError("Invalid AES key size. Must be 16, 24, or 32 bytes.")
        
        key_size=16

        # Convert the large integer shared secret to bytes. Handle potential size issues.
        # Ensure the conversion is deterministic and handles different integer sizes.
        # Using a fixed byte representation (e.g., big-endian) is safer.
        # Estimate required bytes: ceil(log2(shared_secret) / 8)
        try:
            # Add 7 // 8 ensures we get enough bytes even if not a multiple of 8 bits
            byte_len = (shared_secret.bit_length() + 7) // 8
            shared_secret_bytes = shared_secret.to_bytes(byte_len, byteorder='big')
        except OverflowError:
            # Handle extremely large numbers if necessary, though unlikely with typical DH params
            logger.error("Shared secret too large to convert to bytes directly.")
            # Fallback or error handling: maybe hash the string representation?
            shared_secret_bytes = str(shared_secret).encode('utf-8')


        # Use SHA-256 hash of the shared secret bytes to get a uniformly distributed key
        hashed = hashlib.sha256(shared_secret_bytes).digest()

        # Truncate or use the hash output depending on the desired key size
        return hashed[:key_size]


# --- Worker Threads for Encryption/Decryption (No changes needed from original) ---

class EncryptionWorker(QThread):
    """Поток для шифрования данных с поддержкой разных алгоритмов"""
    
    # Определяем сигналы
    progress = pyqtSignal(int)  # Процент выполнения
    result = pyqtSignal(tuple)  # Результат (шифртекст, IV)
    error = pyqtSignal(str)     # Сообщение об ошибке

    def __init__(self, crypto_manager, algorithm, key, data, 
                 mode=CipherMode.CBC, padding_mode=PaddingMode.PKCS7, parent=None):
        super().__init__(parent)
        self.crypto_manager = crypto_manager
        self.algorithm = algorithm
        self.key = key
        self.data = data
        self.mode = mode
        self.padding_mode = padding_mode
        self._is_running = False
        self._cancelled = False

    def run(self):
        self._is_running = True
        self._cancelled = False
        
        try:
            if not isinstance(self.data, bytes):
                raise TypeError("Data to encrypt must be bytes")

            # Симулируем прогресс (можно адаптировать под реальный прогресс)
            for progress in range(0, 101, 10):
                if self._cancelled:
                    self.error.emit("Encryption cancelled")
                    return
                
                self.progress.emit(progress)
                time.sleep(0.05)  # Имитация работы

            # Выполняем шифрование
            ciphertext, iv = self.crypto_manager.encrypt(
                algorithm=self.algorithm,
                key=self.key,
                plaintext=self.data,
                mode=self.mode,
                padding_mode=self.padding_mode
            )

            if self._cancelled:
                self.error.emit("Encryption cancelled")
                return

            # Кодируем в base64 для передачи
            encrypted_base64 = base64.b64encode(ciphertext).decode('utf-8')
            iv_base64 = base64.b64encode(iv).decode('utf-8')
            
            self.progress.emit(100)
            self.result.emit((encrypted_base64, iv_base64))

        except Exception as e:
            logger.exception("Encryption error:")
            self.error.emit(f"Encryption error: {str(e)}")
        finally:
            self._is_running = False

    def cancel(self):
        """Отмена операции"""
        if self._is_running:
            self._cancelled = True
            logger.info("Encryption cancellation requested.")

class DecryptionWorker(QThread):
    """Поток для дешифрования данных с поддержкой разных алгоритмов"""
    
    # Определяем сигналы
    progress = pyqtSignal(int)  # Процент выполнения
    result = pyqtSignal(bytes)  # Результат (расшифрованные данные)
    error = pyqtSignal(str)     # Сообщение об ошибке

    def __init__(self, crypto_manager, algorithm, key, encrypted_data_b64, iv_b64,
                 mode, padding_mode, parent=None):
        super().__init__(parent)
        self.crypto_manager = crypto_manager
        self.algorithm = algorithm
        self.key = key
        self.encrypted_data_b64 = encrypted_data_b64
        self.iv_b64 = iv_b64
        self.mode = mode
        self.padding_mode = padding_mode
        self.cancelled = False
        self._is_running = False

    def run(self):
        self._is_running = True
        self.cancelled = False
        try:
            # Декодируем данные из base64
            encrypted_bytes = base64.b64decode(self.encrypted_data_b64)
            iv_bytes = base64.b64decode(self.iv_b64)

            # Используем общий метод decrypt с выбранным алгоритмом
            decrypted_data = self.crypto_manager.decrypt(
                self.algorithm, self.key, encrypted_bytes,
                mode=self.mode, padding_mode=self.padding_mode, iv=None
            )

            # Симуляция прогресса
            steps = 5
            for i in range(steps):
                if self.cancelled:
                    self.error.emit("Decryption cancelled")
                    self._is_running = False
                    return
                time.sleep(0.01)
                self.progress.emit(int((i + 1) / steps * 100))

            if self.cancelled:
                self.error.emit("Decryption cancelled")
            else:
                self.progress.emit(100)
                self.result.emit(decrypted_data)

        except Exception as e:
            logger.exception(f"Decryption error: {e}")
            self.error.emit(f"Decryption error: {str(e)}")
        finally:
            self._is_running = False

    def cancel(self):
        """Отмена операции"""
        if self._is_running:
            self.cancelled = True
            logger.info("Decryption cancellation requested.")


# --- PyQt5 UI Classes ---

class ChatTab(QWidget):
    """Виджет вкладки чата"""
    # Define signals this tab might need to emit upwards
    send_message_requested = pyqtSignal(str) # Emits message text
    attach_file_requested = pyqtSignal()
    cancel_operation_requested = pyqtSignal()

    def __init__(self, chat_id, user_id, parent=None):
        super().__init__(parent)
        self.chat_id = chat_id
        self.user_id = user_id # Store user_id if needed within the tab later
        self.init_ui()
        self.is_encryption_ready = False # Track if keys are ready for this chat

    def init_ui(self):
        """Инициализация UI"""
        layout = QVBoxLayout(self) # Set layout on self

        # Область сообщений
        self.messages_area = QTextEdit()
        self.messages_area.setReadOnly(True)
        self.messages_area.setContextMenuPolicy(Qt.CustomContextMenu)
        self.messages_area.customContextMenuRequested.connect(self.show_message_context_menu)


        # Область ввода
        input_container = QWidget()
        input_layout = QHBoxLayout(input_container)
        input_layout.setContentsMargins(0,0,0,0) # Remove margins

        self.message_input = QTextEdit()
        self.message_input.setMaximumHeight(80) # Limit height
        self.message_input.setPlaceholderText("Enter message...")
        # Handle Shift+Enter for newline, Enter for send
        self.message_input.installEventFilter(self)

        self.attach_button = QPushButton()
        self.attach_button.setIcon(QIcon.fromTheme("document-open", QIcon("attach.png"))) # Placeholder icon
        self.attach_button.setToolTip("Attach File")
        self.attach_button.setFixedSize(35, 35) # Make button smaller
        self.attach_button.clicked.connect(self.attach_file_requested.emit) # Emit signal

        self.send_button = QPushButton("Send")
        self.send_button.clicked.connect(self.on_send_clicked) # Call internal handler first


        input_layout.addWidget(self.message_input)
        input_layout.addWidget(self.attach_button)
        input_layout.addWidget(self.send_button)

        # Прогресс
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setTextVisible(True) # Show percentage
        self.progress_bar.setMinimum(0)
        self.progress_bar.setMaximum(100)
        self.progress_bar.setValue(0)

        # Кнопка отмены
        self.cancel_button = QPushButton("Cancel Operation")
        self.cancel_button.setVisible(False)
        self.cancel_button.clicked.connect(self.cancel_operation_requested.emit) # Emit signal

        # Собираем layout
        layout.addWidget(self.messages_area)
        layout.addWidget(input_container)
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.cancel_button)

        self.setLayout(layout) # Ensure layout is set
        self.set_send_button_state(False) # Initially disabled until encryption is ready

    def eventFilter(self, source, event):
        """Filter events for message input to handle Enter/Shift+Enter."""
        if source is self.message_input and event.type() == event.KeyPress:
             if event.key() == Qt.Key_Return or event.key() == Qt.Key_Enter:
                 if event.modifiers() == Qt.ShiftModifier:
                     # Shift+Enter: Insert newline
                     # Let the default handler do its job
                     return super().eventFilter(source, event)
                 else:
                     # Enter: Send message
                     self.on_send_clicked()
                     return True # Event handled, don't insert newline
        return super().eventFilter(source, event)

    def show_message_context_menu(self, position):
        """Show context menu for messages area (e.g., copy)."""
        menu = self.messages_area.createStandardContextMenu()
        # Add custom actions if needed later
        # e.g., menu.addAction("Copy Message ID")
        menu.exec_(self.messages_area.mapToGlobal(position))

    def on_send_clicked(self):
        """Handles the send button click."""
        if not self.is_encryption_ready:
             QMessageBox.warning(self, "Cannot Send", "Encryption keys are not yet established for this chat.")
             return
        message_text = self.message_input.toPlainText().strip()
        if message_text:
            self.send_message_requested.emit(message_text) # Emit signal
            self.message_input.clear() # Clear input after sending
        else:
            logger.debug("Empty message ignored.")


    def set_send_button_state(self, enabled: bool):
        """Устанавливает состояние кнопки отправки сообщения и файловой кнопки."""
        self.is_encryption_ready = enabled
        self.send_button.setEnabled(enabled)
        self.attach_button.setEnabled(enabled) # Also enable/disable attach button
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
        """Добавление отформатированного сообщения в область чата."""
        try:
            # Try parsing timestamp for better formatting
            dt_obj = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            formatted_time = dt_obj.strftime('%H:%M:%S')
        except ValueError:
            formatted_time = timestamp # Fallback to original string

        sender_display = "You" if is_own else f"User_{sender[:6]}..." # Shorten user ID for display

        # Basic HTML formatting
        alignment = "right" if is_own else "left"
        color = "green" if is_own else "orange" # Light blue for self, light green for other

        if is_file:
            # Create a clickable link for the file
             # Note: file_path might be None if received but not saved yet
             if file_path and Path(file_path).exists():
                 # Use file URI scheme
                 file_url = QUrl.fromLocalFile(file_path).toString()
                 file_display = f'<a href="{file_url}">Download/Open: {file_name}</a>'
             else:
                 # Indicate file is available but not downloaded/found locally
                 file_display = f'<i>File: {file_name} (click to save)</i>' # Placeholder link or button needed

             message_html = (
                f'<div style="text-align:{alignment}; margin: 5px;">'
                f'<span style="background-color:{color}; padding: 5px 10px; border-radius: 10px; display: inline-block;">'
                f'<b>{sender_display}</b> [{formatted_time}]<br/>'
                f'{file_display}'
                f'</span></div>'
             )
        else:
            # Standard text message
            escaped_text = text.replace("<", "&lt;").replace(">", "&gt;") # Basic HTML escape
            escaped_text_html = escaped_text.replace("\n", "<br/>")

            message_html = (
                f'<div style="text-align:{alignment}; margin: 5px;">'
                f'<span style="background-color:{color}; padding: 5px 10px; border-radius: 10px; display: inline-block;">'
                f'<b>{sender_display}</b> [{formatted_time}]<br/>'
                f'{escaped_text_html}'  # Display newlines
                f'</span></div>'
            )


        self.messages_area.append(message_html)
        self.messages_area.moveCursor(QTextCursor.End) # Scroll to bottom

    def append_system_message(self, text: str):
        """Добавление системного сообщения (например, 'User joined')."""
        message_html = f'<div style="text-align:center; color: grey; margin: 5px;"><i>{text}</i></div>'
        self.messages_area.append(message_html)
        self.messages_area.moveCursor(QTextCursor.End)

    def show_progress(self, title="Processing..."):
        """Показать прогресс бар и кнопку отмены."""
        self.progress_bar.setFormat(f"{title} - %p%")
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(True)
        self.cancel_button.setVisible(True)
        # Disable input while processing
        self.message_input.setEnabled(False)
        self.send_button.setEnabled(False)
        self.attach_button.setEnabled(False)


    def update_progress(self, value: int):
        """Обновить значение прогресс бара."""
        if self.progress_bar.isVisible():
            self.progress_bar.setValue(value)

    def hide_progress(self):
        """Скрыть прогресс бар и кнопку отмены."""
        self.progress_bar.setVisible(False)
        self.cancel_button.setVisible(False)
        self.progress_bar.setValue(0)
        # Re-enable input if encryption is ready
        self.message_input.setEnabled(True)
        self.set_send_button_state(self.is_encryption_ready)


class CreateChatDialog(QDialog):
    """Диалог создания нового чата с выбором алгоритма"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create New Chat")
        self.setModal(True)
        self.init_ui()

    def init_ui(self):
        """Инициализация UI"""
        layout = QFormLayout(self)

        # Выбор алгоритма
        self.algorithm_combo = QComboBox()
        for algo in EncryptionAlgorithm:
            self.algorithm_combo.addItem(algo.name, algo)
        layout.addRow("Encryption Algorithm:", self.algorithm_combo)

        # Выбор режима шифрования
        self.mode_combo = QComboBox()
        for mode in CipherMode:
            self.mode_combo.addItem(mode.name, mode)
        layout.addRow("Cipher Mode:", self.mode_combo)

        # Выбор режима набивки
        self.padding_combo = QComboBox()
        for pad in PaddingMode:
            self.padding_combo.addItem(pad.name, pad)
        layout.addRow("Padding Mode:", self.padding_combo)

        # Кнопки
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)

    def get_algorithm(self):
        """Получение выбранного алгоритма"""
        return self.algorithm_combo.currentData()

    def get_mode(self):
        """Получение выбранного режима шифрования"""
        return self.mode_combo.currentData()

    def get_padding(self):
        """Получение выбранного режима набивки"""
        return self.padding_combo.currentData()


class JoinChatDialog(QDialog):
    """Диалог присоединения к чату"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Join Existing Chat")
        self.setModal(True)
        self.init_ui()

    def init_ui(self):
        """Инициализация UI"""
        layout = QFormLayout(self) # Set layout on self

        # Поле ввода ID чата
        self.chat_id_input = QLineEdit()
        self.chat_id_input.setPlaceholderText("Enter the Chat ID provided by the creator")
        layout.addRow("Chat ID:", self.chat_id_input)

        # Кнопки
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout.addRow(buttons)
        self.setLayout(layout)

    def get_chat_id(self):
        """Получение введенного ID чата"""
        return self.chat_id_input.text().strip()


class MainWindow(QMainWindow):
    """Главное окно приложения"""

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure Chat Client")
        self.resize(800, 600)
        self.setWindowIcon(QIcon("secure_chat_icon.png")) # Add an icon

        self.user_id = str(uuid.uuid4()) # Генерируем ID пользователя
        logger.info(f"Client User ID: {self.user_id}")
        self.current_chat_id = None # Track the chat_id of the currently viewed tab

        # --- Инициализируем компоненты ---
        # Use environment variables for configuration if needed
        api_base_url = os.environ.get("CHAT_API_URL", "http://localhost:8000")
        ws_base_url = os.environ.get("CHAT_WS_URL", "ws://localhost:8000")

        self.api_client = ApiClient(base_url=api_base_url)
        self.ws_client = WebSocketClient(base_url=ws_base_url, parent=self) # Set parent for auto-cleanup
        self.crypto_manager = CryptographyManager()
        self.db_manager = DatabaseManager() # DB Manager now creates unique filenames

        # --- Worker Management ---
        self.encryption_worker: Optional[EncryptionWorker] = None
        self.decryption_worker: Optional[DecryptionWorker] = None
        # Store file paths for ongoing downloads/decryptions
        self._pending_decryption_files: Dict[str, Path] = {} # {message_id: save_path}

        # --- Ключи чатов (in-memory cache) ---
        # Stores AES keys derived from DH exchange, keyed by chat_id
        # Key: chat_id (str), Value: AES key (bytes)
        self.chat_keys: Dict[str, bytes] = {}

        # --- UI Инициализация ---
        self.init_ui()

        # --- Контекстное меню для списка чатов ---
        self.chats_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.chats_list.customContextMenuRequested.connect(self.show_chat_context_menu)

        # --- Подключаем сигналы WebSocket клиента ---
        self.connect_ws_signals()

        # --- Загружаем существующие чаты из локальной БД ---
        self.load_chats()

        # --- Таймер для периодической проверки соединения (если WS пинги не надежны) ---
        # self.connection_check_timer = QTimer(self)
        # self.connection_check_timer.timeout.connect(self.check_connection_status)
        # self.connection_check_timer.start(30000) # Check every 30 seconds

        # --- Status Bar ---
        self.statusBar().showMessage("Ready. Your User ID: " + self.user_id)


    def init_ui(self):
        """Инициализация UI главного окна"""
        self.central_widget = QWidget()
        self.setCentralWidget(self.central_widget)
        main_layout = QHBoxLayout(self.central_widget) # Main layout: sidebar | chat area

        # --- Левая панель (Список чатов и кнопки) ---
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_panel.setMaximumWidth(250) # Limit width

        self.chats_list = QListWidget()
        self.chats_list.itemDoubleClicked.connect(self.on_chat_selected)

        chat_buttons_layout = QHBoxLayout()
        self.create_chat_button = QPushButton("New Chat")
        self.create_chat_button.clicked.connect(self.create_chat_dialog)
        self.join_chat_button = QPushButton("Join Chat")
        self.join_chat_button.clicked.connect(self.join_chat_dialog)

        chat_buttons_layout.addWidget(self.create_chat_button)
        chat_buttons_layout.addWidget(self.join_chat_button)

        left_layout.addWidget(QLabel("Your Chats:"))
        left_layout.addWidget(self.chats_list)
        left_layout.addLayout(chat_buttons_layout)


        # --- Правая панель (Вкладки чатов) ---
        self.chat_tabs = QTabWidget()
        self.chat_tabs.setTabsClosable(True)
        self.chat_tabs.tabCloseRequested.connect(self.close_chat_tab) # Handle tab close clicks
        self.chat_tabs.currentChanged.connect(self.on_tab_changed) # Track current tab

        # Placeholder for when no chat is open
        self.no_chat_widget = QLabel("<h2>Select or create a chat</h2>")
        self.no_chat_widget.setAlignment(Qt.AlignCenter)
        self.chat_tabs.addTab(self.no_chat_widget, "")
        self.chat_tabs.setTabEnabled(0, False) # Disable the placeholder tab itself
        self.chat_tabs.tabBar().setVisible(False) # Hide tab bar initially

        # --- Разделитель ---
        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(left_panel)
        splitter.addWidget(self.chat_tabs)
        splitter.setSizes([200, 600]) # Initial sizes

        main_layout.addWidget(splitter)
        self.setLayout(main_layout)


    def connect_ws_signals(self):
        """Подключение сигналов от WebSocketClient"""
        self.ws_client.message_received.connect(self.handle_incoming_message)
        self.ws_client.file_received.connect(self.handle_incoming_file)
        self.ws_client.connected.connect(self.on_ws_connected)
        self.ws_client.disconnected.connect(self.on_ws_disconnected)
        self.ws_client.encryption_ready.connect(self.on_encryption_ready)
        self.ws_client.error_occurred.connect(self.on_ws_error)
        self.ws_client.chat_closed_by_server.connect(self.on_chat_closed_by_server)
        self.ws_client.user_left.connect(self.on_user_left)

    def get_current_chat_tab(self) -> Optional[ChatTab]:
        """Получает виджет активной вкладки чата."""
        current_widget = self.chat_tabs.currentWidget()
        if isinstance(current_widget, ChatTab):
             return current_widget
        return None

    # --- Загрузка и управление чатами ---

    def load_chats(self):
        """Загрузка списка чатов из БД и отображение"""
        self.chats_list.clear()
        try:
            chats = self.db_manager.get_chats()
            if not chats:
                 logger.info("No existing chats found in the database.")
                 return

            logger.info(f"Loading {len(chats)} chats from database.")
            for chat in chats:
                # Add chat to the list widget
                # Format: "ChatID (Algorithm) [Status]"
                status_indicator = f" [{chat.get('status', 'unknown')}]"
                list_item_text = f"{chat['chat_id'][:8]}... ({chat['algorithm']}){status_indicator}"
                self.chats_list.addItem(list_item_text)
                # Store full chat_id in item data
                self.chats_list.item(self.chats_list.count() - 1).setData(Qt.UserRole, chat['chat_id'])

                # Load existing keys into memory cache if available
                key_data = self.db_manager.get_chat_key(chat['chat_id'])
                if key_data and key_data.get("shared_key"):
                    try:
                         self.chat_keys[chat['chat_id']] = base64.b64decode(key_data["shared_key"])
                         logger.debug(f"Loaded AES key for chat {chat['chat_id']} from DB.")
                    except (base64.binascii.Error, TypeError) as e:
                         logger.error(f"Failed to load/decode key for chat {chat['chat_id']} from DB: {e}")

        except Exception as e:
            logger.exception(f"Error loading chats from database: {e}")
            QMessageBox.critical(self, "Database Error", f"Could not load chats: {e}")

    def update_chat_list_item(self, chat_id: str, status: Optional[str] = None, new_text: Optional[str] = None):
         """Updates the text or status indicator of a chat item in the list."""
         for i in range(self.chats_list.count()):
             item = self.chats_list.item(i)
             item_chat_id = item.data(Qt.UserRole)
             if item_chat_id == chat_id:
                 if new_text:
                      item.setText(new_text)
                 elif status:
                      # Rebuild text with new status
                      # Assuming format "ChatID (Algorithm) [Status]"
                      current_text = item.text()
                      base_text = current_text.split(" [")[0] # Get text before status
                      item.setText(f"{base_text} [{status}]")
                 logger.debug(f"Updated list item for chat {chat_id}")
                 break

    def on_chat_selected(self, item):
        """Обработка выбора чата из списка (двойной клик)"""
        chat_id = item.data(Qt.UserRole) # Retrieve full chat_id
        if chat_id:
             self.open_chat_tab(chat_id)
        else:
             logger.error(f"Could not get chat_id from selected list item: {item.text()}")

    def open_chat_by_id(self, chat_id: str):
        """Opens a chat tab programmatically given a chat_id."""
        self.open_chat_tab(chat_id)


    def open_chat_tab(self, chat_id: str):
        """Открывает вкладку для выбранного чата или переключается на существующую"""
        # Проверяем, открыта ли уже вкладка для этого чата
        for i in range(self.chat_tabs.count()):
            widget = self.chat_tabs.widget(i)
            if isinstance(widget, ChatTab) and widget.chat_id == chat_id:
                self.chat_tabs.setCurrentIndex(i)
                logger.debug(f"Switched to existing tab for chat {chat_id}")
                self.activate_chat_connection(chat_id)
                return

        # Если вкладка не найдена, создаем новую
        logger.info(f"Opening new tab for chat {chat_id}")
        
        # Получаем информацию о чате из БД
        chat_info = None
        for chat in self.db_manager.get_chats():
            if chat['chat_id'] == chat_id:
                chat_info = chat
                break
        
        if not chat_info:
            logger.error(f"Cannot open tab: Chat info not found in DB for {chat_id}")
            # Пробуем загрузить чат с сервера
            try:
                response = self.api_client.join_chat(chat_id, self.user_id)
                algorithm = EncryptionAlgorithm[response.get("algorithm", "AES")]
                mode = CipherMode.CBC  # По умолчанию
                padding = PaddingMode.PKCS7  # По умолчанию
                
                # Сохраняем в базу
                created_at = datetime.now().isoformat()
                self.db_manager.save_chat(
                    chat_id, algorithm, mode, padding, created_at,
                    "active", is_creator=False
                )
                
                # Обновляем chat_info
                chat_info = {
                    "chat_id": chat_id,
                    "algorithm": algorithm,
                    "mode": mode,
                    "padding": padding,
                    "created_at": created_at,
                    "status": "active",
                    "is_creator": False
                }
                
                # Добавляем в список чатов
                self.add_chat_to_list(chat_id, algorithm.name, "active")
                
            except Exception as e:
                QMessageBox.warning(self, "Error", 
                    f"Chat information not found locally and could not be loaded from server: {e}")
                return

        # Создаем виджет чата
        chat_widget = ChatTab(chat_id, self.user_id, parent=self)
        
        # Подключаем сигналы
        chat_widget.send_message_requested.connect(self.send_chat_message)
        chat_widget.attach_file_requested.connect(self.attach_file_dialog)
        chat_widget.cancel_operation_requested.connect(self.cancel_current_operation)

        # Добавляем вкладку
        tab_title = f"{chat_id[:8]}... ({chat_info['algorithm'].name})"
        tab_index = self.chat_tabs.addTab(chat_widget, tab_title)
        self.chat_tabs.setCurrentIndex(tab_index)

        # Показываем панель вкладок
        if not self.chat_tabs.tabBar().isVisible():
            self.chat_tabs.tabBar().setVisible(True)
            if isinstance(self.chat_tabs.widget(0), QLabel):
                self.chat_tabs.removeTab(0)

        # Загружаем историю сообщений
        self.load_chat_history(chat_id, chat_widget)

        # Активируем WebSocket соединение
        self.activate_chat_connection(chat_id)

        # Проверяем статус шифрования
        if chat_id in self.chat_keys:
            chat_widget.set_send_button_state(True)
        else:
            chat_widget.set_send_button_state(False)
            chat_widget.append_system_message("Establishing secure connection...")


    def load_chat_history(self, chat_id: str, chat_widget: ChatTab):
        """Загрузка и отображение истории сообщений для чата."""
        logger.info(f"Loading message history for chat {chat_id}")
        messages = self.db_manager.get_messages(chat_id)
        chat_widget.messages_area.clear() # Clear previous content
        if not messages:
             chat_widget.append_system_message("No messages yet.")
             return

        for msg in messages:
            # Decrypted message is already stored in DB
            is_own = msg['sender'] == self.user_id
            chat_widget.append_message(
                sender=msg['sender'],
                text=msg['text'], # This is the decrypted text from DB
                timestamp=msg['timestamp'],
                is_own=is_own,
                is_file=msg['is_file'],
                file_name=msg['file_name'],
                file_path=msg['file_path'] # Display link based on this
            )
        logger.info(f"Loaded {len(messages)} messages for chat {chat_id}")


    def close_chat_tab(self, index: int):
        """Закрытие вкладки чата."""
        widget = self.chat_tabs.widget(index)
        if isinstance(widget, ChatTab):
            chat_id_to_close = widget.chat_id
            logger.info(f"Closing tab for chat {chat_id_to_close}")
            self.chat_tabs.removeTab(index)

            # Если закрываемая вкладка была активной, останавливаем WebSocket
            if self.current_chat_id == chat_id_to_close:
                 logger.debug(f"Stopping WebSocket as active chat tab {chat_id_to_close} is closing.")
                 self.ws_client.stop()
                 self.current_chat_id = None
                 self.statusBar().showMessage("No active chat.")

            # Скрываем панель вкладок, если не осталось "реальных" вкладок
            if self.chat_tabs.count() == 1 and isinstance(self.chat_tabs.widget(0), QLabel):
                 self.chat_tabs.tabBar().setVisible(False)
                 # Optionally re-add the placeholder if needed, or just hide the bar
            elif self.chat_tabs.count() == 0:
                 # If all tabs including placeholder are somehow removed
                 self.chat_tabs.addTab(self.no_chat_widget, "")
                 self.chat_tabs.setTabEnabled(0, False)
                 self.chat_tabs.tabBar().setVisible(False)


    def on_tab_changed(self, index: int):
        """Обработчик смены активной вкладки."""
        widget = self.chat_tabs.widget(index)
        new_chat_id = None
        if isinstance(widget, ChatTab):
            new_chat_id = widget.chat_id
            self.statusBar().showMessage(f"Active chat: {new_chat_id[:8]}...")

        if new_chat_id != self.current_chat_id:
            logger.debug(f"Tab changed. Old: {self.current_chat_id}, New: {new_chat_id}")
            # Останавливаем предыдущее WebSocket соединение, если оно было
            if self.current_chat_id and self.ws_client.isRunning():
                logger.info(f"Stopping WebSocket for previous chat {self.current_chat_id}")
                self.ws_client.stop() # Stop previous connection

            # Активируем соединение для новой вкладки
            if new_chat_id:
                 self.activate_chat_connection(new_chat_id)
            else:
                 self.current_chat_id = None # No chat active
                 self.statusBar().showMessage("No active chat selected.")


    def activate_chat_connection(self, chat_id: str):
        """Устанавливает или переключает WebSocket соединение на указанный chat_id."""
        if self.current_chat_id == chat_id and self.ws_client.isRunning():
             logger.debug(f"WebSocket connection already active for chat {chat_id}")
             return # Already connected for this chat

        # Stop existing connection if it's running for a different chat
        if self.ws_client.isRunning():
             logger.info(f"Stopping existing WS connection for {self.current_chat_id} before switching.")
             self.ws_client.stop()
             # Allow some time for the thread to potentially stop if needed, though stop() is async
             # QThread.msleep(100) # Avoid blocking GUI if possible

        logger.info(f"Activating WebSocket connection for chat {chat_id}...")
        self.current_chat_id = chat_id
        self.ws_client.set_chat(chat_id, self.user_id)
        self.ws_client.start() # Start the thread
        self.statusBar().showMessage(f"Connecting to chat {chat_id[:8]}...")

    # --- Создание и присоединение к чату ---

    def create_chat_dialog(self):
        """Открывает диалог создания чата с выбором алгоритма"""
        dialog = CreateChatDialog(self)
        if dialog.exec_() == QDialog.Accepted:
            algorithm = dialog.get_algorithm()
            mode = dialog.get_mode()
            padding = dialog.get_padding()
            
            self.statusBar().showMessage("Creating new chat...")
            try:
                # Вызов API для создания чата
                response = self.api_client.create_chat(self.user_id, algorithm.name)
                chat_id = response.get("chat_id")
                
                if not chat_id:
                    raise ValueError("Invalid response from server during chat creation.")
                
                # Получаем параметры DH
                dh_params = self.api_client.get_dh_params(chat_id)
                p = int(dh_params.get('p'))
                g = int(dh_params.get('g'))
                logger.info(f"Chat {chat_id} created. DH params received: p={p}, g={g}")

                # Сохраняем информацию о чате
                created_at = datetime.now().isoformat()
                self.db_manager.save_chat(
                    chat_id, algorithm, mode, padding, created_at, 
                    "waiting_dh", is_creator=True
                )
                
                # Добавляем чат в список
                status_indicator = " [waiting]"
                list_item_text = f"{chat_id[:8]}... ({algorithm.name}/{mode.name}){status_indicator}"
                self.chats_list.addItem(list_item_text)
                item = self.chats_list.item(self.chats_list.count() - 1)
                item.setData(Qt.UserRole, chat_id)
                
                self.statusBar().showMessage(f"Chat {chat_id[:8]} created. Waiting for participant...")
                
                # Инициируем обмен ключами
                self.initiate_diffie_hellman(chat_id, p, g)
                
                # Открываем вкладку чата
                self.open_chat_tab(chat_id)

            except Exception as e:
                logger.exception("Failed to create chat:")
                QMessageBox.critical(self, "Chat Creation Failed", 
                                f"Error creating chat: {str(e)}\n\n")
                self.statusBar().showMessage("Chat creation failed.")


    def join_chat_dialog(self):
        """Открывает диалог присоединения к чату"""
        dialog = JoinChatDialog(self)
        if dialog.exec_() == QDialog.Accepted:
            chat_id = dialog.get_chat_id()
            if not chat_id:
                QMessageBox.warning(self, "Input Error", "Please enter a valid Chat ID.")
                return

            self.statusBar().showMessage(f"Joining chat {chat_id[:8]}...")
            try:
                # 1. Проверка, есть ли чат уже локально
                existing_chat = next((c for c in self.db_manager.get_chats() if c['chat_id'] == chat_id), None)
                if existing_chat:
                    logger.info(f"Chat {chat_id} already exists locally. Opening tab.")
                    self.open_chat_tab(chat_id)
                    self.statusBar().showMessage(f"Opened existing chat {chat_id[:8]}.")
                    return

                # 2. Вызов API для присоединения
                response = self.api_client.join_chat(chat_id, self.user_id)
                dh_params = response.get("dh_params")
                algorithm = EncryptionAlgorithm[response.get("algorithm", "MAGENTA")]  # Получаем enum из строки
                
                if not dh_params:
                    dh_params = self.api_client.get_dh_params(chat_id)

                p = int(dh_params.get('p'))
                g = int(dh_params.get('g'))
                logger.info(f"Successfully joined chat {chat_id}. DH params: p={p}, g={g}")

                # 3. Сохранение информации о чате с параметрами по умолчанию
                created_at = datetime.now().isoformat()
                self.db_manager.save_chat(
                    chat_id=chat_id,
                    algorithm=algorithm,
                    mode=CipherMode.CBC,  # Режим по умолчанию
                    padding=PaddingMode.PKCS7,  # Набивка по умолчанию
                    created_at=created_at,
                    status="waiting_dh",
                    is_creator=False
                )
                
                # Добавляем чат в список
                self.add_chat_to_list(chat_id, algorithm.name, "waiting_dh")
                self.statusBar().showMessage(f"Joined chat {chat_id[:8]}. Performing key exchange...")

                # 4. Выполнение обмена ключами
                self.initiate_diffie_hellman(chat_id, p, g)

                # 5. Открытие вкладки
                self.open_chat_tab(chat_id)

            except requests.exceptions.HTTPError as e:
                if e.response.status_code == 404:
                    QMessageBox.critical(self, "Join Failed", f"Chat with ID '{chat_id}' not found or already closed.")
                elif e.response.status_code == 403:
                    QMessageBox.critical(self, "Join Failed", f"Cannot join chat '{chat_id}'. It might be full or you don't have permission.")
                else:
                    QMessageBox.critical(self, "Join Failed", f"Server error joining chat: {e}")
                self.statusBar().showMessage("Failed to join chat.")
            except Exception as e:
                logger.exception(f"An unexpected error occurred during joining chat {chat_id}:")
                QMessageBox.critical(self, "Error", f"An unexpected error occurred: {e}")
                self.statusBar().showMessage("Failed to join chat.")


            except requests.exceptions.HTTPError as e:
                 if e.response.status_code == 404:
                      QMessageBox.critical(self, "Join Failed", f"Chat with ID '{chat_id}' not found or already closed.")
                 elif e.response.status_code == 403:
                      QMessageBox.critical(self, "Join Failed", f"Cannot join chat '{chat_id}'. It might be full or you don't have permission.")
                 else:
                      QMessageBox.critical(self, "Join Failed", f"Server error joining chat: {e}")
                 self.statusBar().showMessage("Failed to join chat.")
            except (requests.exceptions.RequestException, ConnectionError, TimeoutError, ValueError) as e:
                logger.exception(f"Failed to join chat {chat_id}:")
                QMessageBox.critical(self, "Join Failed", f"Error joining chat: {e}")
                self.statusBar().showMessage("Failed to join chat.")
            except Exception as e:
                 logger.exception(f"An unexpected error occurred during joining chat {chat_id}:")
                 QMessageBox.critical(self, "Error", f"An unexpected error occurred: {e}")
                 self.statusBar().showMessage("Failed to join chat.")


    def add_chat_to_list(self, chat_id, algorithm, status):
        """Добавление нового чата в QListWidget с информацией об алгоритме"""
        list_item_text = f"{chat_id[:8]}... ({algorithm}) [{status}]"
        self.chats_list.addItem(list_item_text)
        item = self.chats_list.item(self.chats_list.count() - 1)
        item.setData(Qt.UserRole, chat_id)
        logger.info(f"Added chat {chat_id} to list widget.")

    # --- Обмен ключами Диффи-Хеллмана ---

    def initiate_diffie_hellman(self, chat_id: str, p: int, g: int):
        """Начинает процесс обмена ключами DH."""
        logger.info(f"Initiating Diffie-Hellman key exchange for chat {chat_id}...")
        try:
            # 1. Генерация приватного и публичного ключей
            private_key = DiffieHellmanClient.generate_private_key(p)
            public_key = DiffieHellmanClient.generate_public_key(p, g, private_key)
            logger.debug(f"DH: Generated local keys for {chat_id}. Public key: {public_key}")

            # 2. Сохранение локальных ключей и параметров (временно)
            # Shared key not yet known
            self.db_manager.save_keys(chat_id, None, p, g, private_key, public_key, None)

            # 3. Отправка своего публичного ключа на сервер
            self.api_client.store_public_key(chat_id, self.user_id, public_key)
            logger.info(f"DH: Sent public key for {chat_id} to server.")

            # 4. Запрос публичного ключа другого участника (может прийти через WebSocket)
            # Попробуем запросить сразу, но основной механизм - ожидание через WS
            self.request_participant_key(chat_id, private_key, p)

        except (requests.exceptions.RequestException, ConnectionError, TimeoutError, ValueError) as e:
            logger.exception(f"Diffie-Hellman initiation error for {chat_id}:")
            QMessageBox.critical(self, "Key Exchange Failed", f"Error during key exchange setup: {e}")
            # Update chat status?
            self.db_manager.update_chat_status(chat_id, "dh_failed")
            self.update_chat_list_item(chat_id, status="dh_failed")
        except Exception as e:
             logger.exception(f"Unexpected DH initiation error for {chat_id}:")
             QMessageBox.critical(self, "Key Exchange Error", f"An unexpected error occurred: {e}")
             self.db_manager.update_chat_status(chat_id, "dh_failed")
             self.update_chat_list_item(chat_id, status="dh_failed")


    def request_participant_key(self, chat_id: str, local_private_key: int, p: int):
        """Запрашивает ключ другого участника и вычисляет общий секрет."""
        logger.info(f"Requesting participant's public key for chat {chat_id}...")
        try:
            response = self.api_client.get_participant_key(chat_id, self.user_id)
            other_public_key = response.get("public_key")

            if other_public_key:
                 other_public_key = int(other_public_key)
                 logger.info(f"DH: Received participant's public key for {chat_id}: {other_public_key}")
                 self.compute_shared_secret(chat_id, local_private_key, other_public_key, p)
            else:
                 # Ключ еще не доступен, ждем сигнала от WebSocket (`encryption_ready`)
                 logger.info(f"DH: Participant's key for {chat_id} not yet available. Waiting for WebSocket signal.")
                 # Status remains 'waiting_dh'

        except requests.exceptions.HTTPError as e:
            # Server might return 404 if key not ready, this is expected initially
            if e.response.status_code == 404:
                 logger.info(f"DH: Participant's key for {chat_id} not found via API (expected, waiting for WS).")
            else:
                 logger.error(f"DH: HTTP error getting participant key for {chat_id}: {e}")
                 QMessageBox.warning(self, "Key Exchange", f"Could not get participant key: {e}")
                 self.db_manager.update_chat_status(chat_id, "dh_failed")
                 self.update_chat_list_item(chat_id, status="dh_failed")
        except (requests.exceptions.RequestException, ConnectionError, TimeoutError, ValueError) as e:
            logger.error(f"DH: Error requesting participant key for {chat_id}: {e}")
            QMessageBox.warning(self, "Key Exchange Error", f"Error getting participant key: {e}")
            self.db_manager.update_chat_status(chat_id, "dh_failed")
            self.update_chat_list_item(chat_id, status="dh_failed")

    def compute_shared_secret(self, chat_id: str, local_private_key: int, other_public_key: int, p: int):
         """Вычисляет и сохраняет общий секретный ключ AES."""
         try:
             # 1. Вычисление общего секрета DH
             shared_secret_int = DiffieHellmanClient.generate_shared_secret(p, other_public_key, local_private_key)
             logger.debug(f"DH: Calculated shared secret (int) for {chat_id}: {shared_secret_int}")

             # 2. Получение ключа AES из секрета DH
             aes_key = DiffieHellmanClient.derive_aes_key(shared_secret_int, key_size=32) # Use AES-256
             logger.info(f"DH: Derived AES key for chat {chat_id}.")

             # 3. Сохранение ключа AES в памяти и БД
             self.chat_keys[chat_id] = aes_key
             # Encode key in base64 for DB storage
             aes_key_b64 = base64.b64encode(aes_key).decode('utf-8')
             # Update keys table (need p, g, etc., maybe retrieve them first if not passed)
             key_data = self.db_manager.get_chat_key(chat_id) # Get existing p, g, local keys
             if key_data:
                 self.db_manager.save_keys(
                     chat_id, aes_key_b64,
                     key_data.get('p'), key_data.get('g'),
                     key_data.get('private_key'), key_data.get('public_key'),
                     other_public_key # Store the other party's key now
                 )
             else:
                  logger.error(f"Cannot save final keys for {chat_id}, initial key data missing from DB.")
                  raise ValueError("Initial key data missing, cannot save shared key.")


             # 4. Обновление статуса чата и UI
             self.db_manager.update_chat_status(chat_id, "active")
             self.update_chat_list_item(chat_id, status="active")
             self.on_encryption_ready(chat_id) # Manually trigger UI update

         except Exception as e:
              logger.exception(f"Error computing/saving shared secret for {chat_id}: {e}")
              QMessageBox.critical(self, "Key Exchange Error", f"Failed to finalize secure connection: {e}")
              self.db_manager.update_chat_status(chat_id, "dh_failed")
              self.update_chat_list_item(chat_id, status="dh_failed")


    @pyqtSlot(str)
    def on_encryption_ready(self, chat_id: str):
        """Слот, вызываемый когда WebSocket сообщает о готовности шифрования (ключ партнера получен сервером)."""
        logger.info(f"Received encryption_ready signal via WebSocket for chat {chat_id}.")

        # Проверяем, есть ли уже ключ AES (мог быть вычислен ранее)
        if chat_id in self.chat_keys:
            logger.debug(f"AES key already exists for {chat_id}. Ensuring UI is enabled.")
        else:
            # Если ключа нет, значит, нужно получить ключ партнера и вычислить общий секрет
            logger.info(f"AES key not found for {chat_id}. Attempting to fetch participant key and compute secret.")
            key_data = self.db_manager.get_chat_key(chat_id)
            if not key_data or not key_data.get('private_key') or not key_data.get('p'):
                 logger.error(f"Cannot complete DH for {chat_id}: Missing local private key or parameters in DB.")
                 QMessageBox.warning(self, "Key Exchange Error", "Missing local key information. Cannot complete key exchange.")
                 self.db_manager.update_chat_status(chat_id, "dh_failed")
                 self.update_chat_list_item(chat_id, status="dh_failed")
                 return

            local_private_key = key_data['private_key']
            p = key_data['p']
            # Запрашиваем ключ партнера снова
            self.request_participant_key(chat_id, local_private_key, p)
            # Вычисление секрета произойдет внутри request_participant_key если ключ получен

        # Обновляем UI для соответствующей вкладки чата, если она открыта
        for i in range(self.chat_tabs.count()):
            widget = self.chat_tabs.widget(i)
            if isinstance(widget, ChatTab) and widget.chat_id == chat_id:
                if chat_id in self.chat_keys: # Check again after potential computation
                     widget.set_send_button_state(True)
                     widget.append_system_message("Secure connection established. You can now send messages.")
                     self.statusBar().showMessage(f"Chat {chat_id[:8]} is active and secure.")
                     # Update list status if it wasn't already active
                     self.db_manager.update_chat_status(chat_id, "active")
                     self.update_chat_list_item(chat_id, status="active")
                else:
                     # Should not happen if logic is correct, but handle defensively
                     logger.warning(f"Encryption ready signal received for {chat_id}, but AES key still not available.")
                     widget.set_send_button_state(False)
                     widget.append_system_message("Error establishing full secure connection.")
                     self.statusBar().showMessage(f"Error securing chat {chat_id[:8]}.")
                break


    # --- Отправка и получение сообщений/файлов ---

    def send_chat_message(self, message_text: str):
        """Шифрует и отправляет текстовое сообщение"""
        current_tab = self.get_current_chat_tab()
        if not current_tab:
            logger.error("Cannot send message: No active chat tab.")
            return

        chat_id = current_tab.chat_id
        aes_key = self.chat_keys.get(chat_id)
        
        if not aes_key:
            QMessageBox.warning(self, "Error", "Cannot send message: Encryption key not available for this chat.")
            return

        # Получаем параметры шифрования для этого чата
        chat_info = next((c for c in self.db_manager.get_chats() if c['chat_id'] == chat_id), None)
        if not chat_info:
            logger.error(f"Cannot send message: Chat info not found for {chat_id}")
            return
            
        algorithm = chat_info['algorithm']
        mode = chat_info['mode']
        padding_mode = chat_info['padding']

        logger.debug(f"Preparing to send message to chat {chat_id} using {algorithm.name}")
        current_tab.show_progress("Encrypting...")

        # Создаем и настраиваем worker
        self.encryption_worker = EncryptionWorker(
            crypto_manager=self.crypto_manager,
            algorithm=algorithm,
            key=aes_key,
            data=message_text.encode('utf-8'),
            mode=mode,
            padding_mode=padding_mode
        )
        
        # Подключаем сигналы
        self.encryption_worker.progress.connect(current_tab.update_progress)
        self.encryption_worker.result.connect(
            lambda result: self.on_encryption_complete(chat_id, result, is_file=False)
        )
        self.encryption_worker.error.connect(
            lambda error: QMessageBox.critical(self, "Encryption Error", error)
        )
        
        # Обработка завершения
        self.encryption_worker.finished.connect(
            lambda: current_tab.hide_progress() if current_tab else None
        )
        
        # Запускаем worker
        self.encryption_worker.start()

    def attach_file_dialog(self):
        """Открывает диалог выбора файла для отправки."""
        current_tab = self.get_current_chat_tab()
        if not current_tab:
             logger.error("Cannot attach file: No active chat tab.")
             return

        chat_id = current_tab.chat_id
        if chat_id not in self.chat_keys:
            QMessageBox.warning(self, "Error", "Cannot send file: Encryption key not available for this chat.")
            return

        options = QFileDialog.Options()
        # options |= QFileDialog.DontUseNativeDialog # Optional: use Qt's dialog
        file_path_str, _ = QFileDialog.getOpenFileName(self, "Select File to Send", "",
                                                       "All Files (*);;Text Files (*.txt);;Images (*.png *.jpg *.jpeg *.gif)",
                                                       options=options)
        if file_path_str:
            file_path = Path(file_path_str)
            if file_path.exists() and file_path.is_file():
                # Check file size (optional limit)
                file_size = file_path.stat().st_size
                max_size = 50 * 1024 * 1024 # 50 MB limit example
                if file_size > max_size:
                     QMessageBox.warning(self, "File Too Large", f"File size ({file_size/1024/1024:.1f} MB) exceeds the limit of {max_size/1024/1024:.0f} MB.")
                     return

                self.send_file(file_path)
            else:
                 QMessageBox.warning(self, "File Error", "Selected path is not a valid file.")


    def send_file(self, file_path: Path):
        """Читает, шифрует и отправляет файл."""
        current_tab = self.get_current_chat_tab()
        if not current_tab: return # Should not happen if called after dialog

        chat_id = current_tab.chat_id
        aes_key = self.chat_keys.get(chat_id)
        if not aes_key: return # Should not happen

        logger.info(f"Preparing to send file: {file_path.name} to chat {chat_id}")
        current_tab.show_progress(f"Encrypting {file_path.name}...")

        try:
            with open(file_path, "rb") as f:
                file_data = f.read()
        except IOError as e:
            logger.exception(f"Error reading file {file_path}: {e}")
            QMessageBox.critical(self, "File Error", f"Could not read file: {e}")
            current_tab.hide_progress()
            return

        # Запуск шифрования файла в фоновом потоке
        self.encryption_worker = EncryptionWorker(
            self.crypto_manager,
            aes_key,
            file_data, # File content as bytes
            encryption_mode="CBC",
            padding_mode="PKCS7"
        )
        self.encryption_worker.progress.connect(current_tab.update_progress)
        self.encryption_worker.error.connect(self.on_encryption_error)
        # Pass file name along with the result
        self.encryption_worker.result.connect(
            lambda result_tuple: self.on_encryption_complete(chat_id, result_tuple, is_file=True, file_name=file_path.name)
        )
        # Disconnect previous worker's signals if any
        try:
             self.encryption_worker.finished.disconnect()
        except TypeError: pass # Ignore if not connected
        self.encryption_worker.finished.connect(self.on_worker_finished)

        self.encryption_worker.start()


    @pyqtSlot(str)
    def on_encryption_error(self, error_message: str):
        """Обработчик ошибок шифрования."""
        logger.error(f"Encryption Worker Error: {error_message}")
        QMessageBox.critical(self, "Encryption Error", f"Failed to encrypt data: {error_message}")
        current_tab = self.get_current_chat_tab()
        if current_tab:
            current_tab.hide_progress()
        self.encryption_worker = None # Clean up worker reference

    @pyqtSlot(tuple)
    def on_encryption_complete(self, chat_id: str, result_tuple: tuple, is_file: bool, file_name: Optional[str] = None):
        """Обработчик успешного завершения шифрования."""
        encrypted_base64, iv_base64 = result_tuple
        logger.info(f"Encryption complete for chat {chat_id}. Sending {'file' if is_file else 'message'}...")

        current_tab = self.get_current_chat_tab()
        if not current_tab or current_tab.chat_id != chat_id:
            logger.warning(f"Encryption completed for chat {chat_id}, but the tab is not active or found.")
            # Optionally store and send later, or discard
            return

        current_tab.update_progress(100) # Ensure progress hits 100
        current_tab.show_progress("Sending...") # Change progress text

        try:
            # Отправка зашифрованных данных через API
            response = self.api_client.send_message(
                chat_id=chat_id,
                user_id=self.user_id,
                encrypted_message=encrypted_base64,
                iv_nonce=iv_base64,
                encryption_mode="CBC", # Hardcoded for now
                padding_mode="PKCS7", # Hardcoded for now
                is_file=is_file,
                file_name=file_name
            )
            message_id = response.get("message_id")
            timestamp = response.get("timestamp", datetime.now().isoformat())
            logger.info(f"Message/File sent successfully to {chat_id}. Message ID: {message_id}")

            # Отображение отправленного сообщения/файла у себя
            # Need the original plaintext for display (if it was text)
            # For files, just show the file info
            if is_file:
                 # We don't store the decrypted file content when sending
                 # We need a way to link the sent file info to a local path if user clicks later
                 # For now, just display file name
                 current_tab.append_message(self.user_id, "", timestamp, is_own=True, is_file=True, file_name=file_name)
                 # Save message metadata to DB (without decrypted content)
                 self.db_manager.save_message(
                      message_id, chat_id, self.user_id, timestamp,
                      encrypted_base64, f"File: {file_name}", # Placeholder for decrypted
                      iv_base64, "CBC", "PKCS7",
                      is_file=True, file_name=file_name, file_path=None # No local saved path for sent file
                 )
            else:
                 # Retrieve original text (worker needs to retain it or pass it back)
                 # Hacky: assume encryption_worker still holds data (needs better design)
                 original_text = self.encryption_worker.data.decode('utf-8') if self.encryption_worker else "[Original text not available]"
                 current_tab.append_message(self.user_id, original_text, timestamp, is_own=True)
                 # Сохранение отправленного сообщения в БД (с расшифрованным текстом)
                 self.db_manager.save_message(
                      message_id, chat_id, self.user_id, timestamp,
                      encrypted_base64, original_text, # Save decrypted text
                      iv_base64, "CBC", "PKCS7",
                      is_file=False
                 )

            current_tab.hide_progress()

        except (requests.exceptions.RequestException, ConnectionError, TimeoutError, ValueError) as e:
            logger.exception(f"Failed to send message/file to chat {chat_id}:")
            QMessageBox.critical(self, "Send Error", f"Failed to send: {e}")
            current_tab.hide_progress()
        except Exception as e:
             logger.exception(f"Unexpected error sending message/file to {chat_id}:")
             QMessageBox.critical(self, "Send Error", f"An unexpected error occurred: {e}")
             current_tab.hide_progress()
        finally:
             self.encryption_worker = None # Clean up worker


    @pyqtSlot(dict)
    def handle_incoming_message(self, msg_data: dict):
        """Обработка входящего текстового сообщения (приходит зашифрованным)."""
        chat_id = msg_data.get("chat_id")
        sender = msg_data.get("sender")
        encrypted_message_b64 = msg_data.get("encrypted_message")
        iv_b64 = msg_data.get("iv_nonce")
        timestamp = msg_data.get("timestamp", datetime.now().isoformat())
        message_id = msg_data.get("message_id", str(uuid.uuid4())) # Use server ID or generate one
        # Assume mode/padding from message or defaults
        encryption_mode = CipherMode[msg_data.get("encryption_mode", "CBC")]  # Convert to enum
        padding_mode = PaddingMode[msg_data.get("padding_mode", "PKCS7")]  # Convert to enum

        logger.info(f"Received encrypted message {message_id} from {sender} in chat {chat_id}")

        # Находим нужную вкладку
        target_tab: Optional[ChatTab] = None
        for i in range(self.chat_tabs.count()):
            widget = self.chat_tabs.widget(i)
            if isinstance(widget, ChatTab) and widget.chat_id == chat_id:
                target_tab = widget
                break

        if not target_tab:
            logger.warning(f"Received message for chat {chat_id}, but no corresponding tab is open. Storing message.")
            # Store message in DB anyway, it will show when tab is opened
            # We can't decrypt without the key, attempt decryption first

        aes_key = self.chat_keys.get(chat_id)
        if not aes_key:
            logger.error(f"Cannot decrypt message {message_id} for chat {chat_id}: AES key not found.")
            # Store encrypted message in DB with placeholder? Or discard?
            # Storing allows later decryption if key becomes available, but complex
            self.db_manager.save_message(
                message_id, chat_id, sender, timestamp,
                encrypted_message_b64, "[Decryption key missing]", iv_b64,
                encryption_mode.name, padding_mode.name, is_file=False
            )
            if target_tab:
                target_tab.append_system_message(f"Error: Received a message but couldn't decrypt it (key missing).")
            return

        # Запуск дешифрования в фоновом потоке
        if target_tab:
            target_tab.show_progress("Decrypting message...")

        # Store context needed after decryption
        decryption_context = {
            "message_id": message_id,
            "chat_id": chat_id,
            "sender": sender,
            "timestamp": timestamp,
            "encrypted_message_b64": encrypted_message_b64,
            "iv_b64": iv_b64,
            "encryption_mode": encryption_mode.name,
            "padding_mode": padding_mode.name,
            "is_file": False
        }

        print('\n')
        print(
            f"DecryptionWorker initialized with:\n"
            f"  Algorithm      : {EncryptionAlgorithm.MAGENTA}\n"
            f"  Key (hex)      : {aes_key.hex() if isinstance(aes_key, bytes) else aes_key}\n"
            f"  Encrypted Data : {encrypted_message_b64[:50]}{'...' if len(encrypted_message_b64) > 50 else ''}\n"
            f"  IV (Base64)    : {iv_b64}\n"
            f"  Mode           : {encryption_mode}\n"
            f"  Padding Mode   : {padding_mode}\n"
        )
        print('\n')

        self.decryption_worker = DecryptionWorker(
            self.crypto_manager,
            algorithm=EncryptionAlgorithm.MAGENTA,  # Добавлен явный алгоритм
            key=aes_key,
            encrypted_data_b64=encrypted_message_b64,
            iv_b64=iv_b64,
            mode=encryption_mode,  # Используем mode вместо encryption_mode
            padding_mode=padding_mode
        )

        self.decryption_worker.result.connect(
            lambda decrypted_bytes: self.on_decryption_complete(decrypted_bytes, decryption_context)
        )
        self.decryption_worker.error.connect(
            lambda error_msg: self.on_decryption_error(error_msg, decryption_context)
        )
        if target_tab:
            self.decryption_worker.progress.connect(target_tab.update_progress)
        # Disconnect previous worker's signals
        try:
            self.decryption_worker.finished.disconnect()
        except TypeError: pass
        self.decryption_worker.finished.connect(self.on_worker_finished)

        self.decryption_worker.start()


    @pyqtSlot(dict)
    def handle_incoming_file(self, msg_data: dict):
        """Обработка метаданных входящего файла (приходит зашифрованным)."""
        chat_id = msg_data.get("chat_id")
        sender = msg_data.get("sender")
        encrypted_file_b64 = msg_data.get("encrypted_message") # File content is here
        iv_b64 = msg_data.get("iv_nonce")
        timestamp = msg_data.get("timestamp", datetime.now().isoformat())
        message_id = msg_data.get("message_id", str(uuid.uuid4()))
        file_name = msg_data.get("file_name", "unknown_file")
        encryption_mode = msg_data.get("encryption_mode", "CBC")
        padding_mode = msg_data.get("padding_mode", "PKCS7")

        logger.info(f"Received encrypted file '{file_name}' ({message_id}) from {sender} in chat {chat_id}")

        target_tab: Optional[ChatTab] = None
        for i in range(self.chat_tabs.count()):
            widget = self.chat_tabs.widget(i)
            if isinstance(widget, ChatTab) and widget.chat_id == chat_id:
                target_tab = widget
                break

        aes_key = self.chat_keys.get(chat_id)
        if not aes_key:
             logger.error(f"Cannot decrypt file {message_id} for chat {chat_id}: AES key not found.")
             # Store encrypted metadata in DB?
             self.db_manager.save_message(
                 message_id, chat_id, sender, timestamp,
                 encrypted_file_b64, f"[File: {file_name} - Key missing]", iv_b64,
                 encryption_mode, padding_mode, is_file=True, file_name=file_name
             )
             if target_tab:
                 target_tab.append_system_message(f"Error: Received file '{file_name}' but couldn't decrypt (key missing).")
             return

        # --- Ask user where to save the file ---
        # Default save location
        download_dir = Path.home() / "Downloads" / "SecureChat"
        download_dir.mkdir(parents=True, exist_ok=True)
        # Sanitize filename slightly (more robust sanitization needed for production)
        safe_filename = "".join(c for c in file_name if c.isalnum() or c in ('.', '_', '-')).strip()
        if not safe_filename: safe_filename = "downloaded_file"
        save_path_default = download_dir / safe_filename

        # Use QFileDialog to ask the user
        options = QFileDialog.Options()
        save_path_str, _ = QFileDialog.getSaveFileName(self, f"Save Received File '{file_name}'?",
                                                       str(save_path_default), # Use string for default path
                                                       f"Files (*{Path(safe_filename).suffix});;All Files (*)",
                                                       options=options)

        if not save_path_str:
             logger.info(f"User cancelled saving file '{file_name}' ({message_id}).")
             # Store metadata in DB indicating it wasn't saved?
             self.db_manager.save_message(
                 message_id, chat_id, sender, timestamp,
                 encrypted_file_b64, f"[File: {file_name} - Not saved]", iv_b64,
                 encryption_mode, padding_mode, is_file=True, file_name=file_name, file_path=None
             )
             if target_tab:
                 target_tab.append_message(sender, "", timestamp, is_own=False, is_file=True, file_name=file_name, file_path=None) # Show it wasn't saved
             return # User cancelled

        save_path = Path(save_path_str)

        # --- Decrypt and Save ---
        if target_tab:
             target_tab.show_progress(f"Decrypting {file_name}...")

        # Store context needed after decryption
        decryption_context = {
            "message_id": message_id,
            "chat_id": chat_id,
            "sender": sender,
            "timestamp": timestamp,
            "encrypted_message_b64": encrypted_file_b64, # For DB saving
            "iv_b64": iv_b64,                           # For DB saving
            "encryption_mode": encryption_mode,
            "padding_mode": padding_mode,
            "is_file": True,
            "file_name": file_name,
            "save_path": save_path # Path where the decrypted file should be saved
        }

        self.decryption_worker = DecryptionWorker(
            self.crypto_manager,
            aes_key,
            encrypted_file_b64,
            iv_b64,
            encryption_mode=encryption_mode,
            padding_mode=padding_mode
        )
        self.decryption_worker.result.connect(
             lambda decrypted_bytes: self.on_decryption_complete(decrypted_bytes, decryption_context)
        )
        self.decryption_worker.error.connect(
             lambda error_msg: self.on_decryption_error(error_msg, decryption_context)
        )
        if target_tab:
             self.decryption_worker.progress.connect(target_tab.update_progress)
        try:
             self.decryption_worker.finished.disconnect()
        except TypeError: pass
        self.decryption_worker.finished.connect(self.on_worker_finished)

        self.decryption_worker.start()


    @pyqtSlot(str, dict)
    def on_decryption_error(self, error_message: str, context: dict):
        """Обработчик ошибок дешифрования."""
        message_id = context["message_id"]
        chat_id = context["chat_id"]
        logger.error(f"Decryption Worker Error for message/file {message_id} in chat {chat_id}: {error_message}")
        QMessageBox.critical(self, "Decryption Error", f"Failed to decrypt data: {error_message}")

        # Update UI and DB accordingly
        target_tab = self.find_chat_tab(chat_id)
        if target_tab:
            target_tab.hide_progress()
            if context["is_file"]:
                 target_tab.append_system_message(f"Error decrypting file '{context['file_name']}'.")
            else:
                 target_tab.append_system_message("Error decrypting message.")

        # Save placeholder in DB indicating error
        decrypted_placeholder = f"[Decryption Error: {error_message[:50]}]"
        if context["is_file"]:
             decrypted_placeholder = f"[File: {context['file_name']} - Decryption Error]"

        self.db_manager.save_message(
            message_id, chat_id, context["sender"], context["timestamp"],
            context["encrypted_message_b64"], decrypted_placeholder, context["iv_b64"],
            context["encryption_mode"], context["padding_mode"],
            is_file=context["is_file"], file_name=context.get("file_name")
        )
        self.decryption_worker = None # Clean up


    @pyqtSlot(bytes, dict)
    def on_decryption_complete(self, decrypted_bytes: bytes, context: dict):
        """Обработчик успешного завершения дешифрования."""
        message_id = context["message_id"]
        chat_id = context["chat_id"]
        logger.info(f"Decryption complete for message/file {message_id} in chat {chat_id}.")

        target_tab = self.find_chat_tab(chat_id)
        if target_tab:
            target_tab.update_progress(100) # Ensure progress hits 100

        decrypted_text = None
        file_save_path = None

        try:
            # Попробуем декодировать как текст
            decrypted_text = decrypted_bytes.decode('utf-8')
            is_binary = False
        except UnicodeDecodeError:
            # Если не получилось, возможно это бинарные данные
            is_binary = True
            decrypted_text = f"[Binary data, size: {len(decrypted_bytes)} bytes]"
            
            # Если это файл (из контекста), сохраним его
            if context.get("is_file", False):
                save_path = context.get("save_path")
                if save_path:
                    try:
                        with open(save_path, "wb") as f:
                            f.write(decrypted_bytes)
                        file_save_path = str(save_path)
                        decrypted_text = f"[File saved to: {file_save_path}]"
                    except IOError as e:
                        logger.error(f"Error saving file: {e}")
                        decrypted_text = f"[File save error: {str(e)}]"

        # Обновляем UI
        if target_tab:
            target_tab.hide_progress()
            is_own = context["sender"] == self.user_id
            if context.get("is_file", False):
                target_tab.append_message(
                    context["sender"], "", context["timestamp"], is_own=is_own,
                    is_file=True, file_name=context.get("file_name"), file_path=file_save_path
                )
            else:
                target_tab.append_message(
                    context["sender"], decrypted_text, context["timestamp"], is_own=is_own
                )

        # Сохраняем в БД
        self.db_manager.save_message(
            message_id, chat_id, context["sender"], context["timestamp"],
            context["encrypted_message_b64"],
            decrypted_text,
            context["iv_b64"],
            context["encryption_mode"], context["padding_mode"],
            is_file=context.get("is_file", False),
            file_name=context.get("file_name"),
            file_path=file_save_path
        )

    def find_chat_tab(self, chat_id: str) -> Optional[ChatTab]:
         """Helper to find an open ChatTab widget by chat_id."""
         for i in range(self.chat_tabs.count()):
             widget = self.chat_tabs.widget(i)
             if isinstance(widget, ChatTab) and widget.chat_id == chat_id:
                 return widget
         return None


    @pyqtSlot()
    def on_worker_finished(self):
         """Slot called when an encryption/decryption worker thread finishes."""
         # Can be used for final cleanup if needed, but most logic is in result/error slots
         # logger.debug("Encryption/Decryption worker finished.")
         # Ensure progress bar is hidden if worker finishes unexpectedly without error/result
         current_tab = self.get_current_chat_tab()
         if current_tab and (self.encryption_worker or self.decryption_worker):
              # Check if a worker exists but progress is still shown (might indicate abnormal exit)
              if current_tab.progress_bar.isVisible():
                  logger.warning("Worker finished, hiding progress bar.")
                  current_tab.hide_progress()
         # Clear worker references if finished signal comes after error/result (shouldn't happen often)
         sender = self.sender()
         if sender == self.encryption_worker:
             self.encryption_worker = None
         elif sender == self.decryption_worker:
             self.decryption_worker = None


    def cancel_current_operation(self):
        """Отменяет текущую операцию шифрования/дешифрования."""
        if self.encryption_worker and self.encryption_worker.isRunning():
            logger.info("Requesting cancellation of encryption worker.")
            self.encryption_worker.cancel()
            # UI update (hiding progress) will happen via the worker's error signal
        elif self.decryption_worker and self.decryption_worker.isRunning():
            logger.info("Requesting cancellation of decryption worker.")
            self.decryption_worker.cancel()
            # UI update (hiding progress) will happen via the worker's error signal
        else:
            logger.debug("No active encryption/decryption operation to cancel.")


    # --- Управление чатом (Контекстное меню, Выход, Закрытие) ---

    def show_chat_context_menu(self, position):
        """Показать контекстное меню для чата в списке."""
        item = self.chats_list.itemAt(position)
        if not item:
            return

        chat_id = item.data(Qt.UserRole) # Get full chat_id from item data
        if not chat_id:
             logger.error("Context menu: Could not get chat_id from list item.")
             return

        # Получаем информацию о чате из БД для определения опций
        chat_info = next((c for c in self.db_manager.get_chats() if c['chat_id'] == chat_id), None)
        if not chat_info:
             logger.error(f"Context menu: Chat info not found in DB for {chat_id}")
             # Maybe offer only a "Delete Local Data" option?
             return

        # Создаем контекстное меню
        menu = QMenu()

        # Добавляем пункт "Open Chat"
        open_action = menu.addAction(f"Open Chat ({chat_id[:8]}...)")
        open_action.triggered.connect(lambda: self.open_chat_by_id(chat_id))

        # Добавляем разделитель
        menu.addSeparator()

        # Добавляем пункт "Leave Chat" (всегда доступен, если чат есть)
        leave_action = menu.addAction("Leave Chat")
        leave_action.triggered.connect(lambda: self.leave_chat(chat_id))

        # Если пользователь создатель чата, добавляем пункт "Close Chat"
        if chat_info.get('is_creator', False):
            close_action = menu.addAction("Close Chat (for All)")
            close_action.triggered.connect(lambda: self.close_chat(chat_id))

        # Добавляем пункт "Delete Local Data"
        menu.addSeparator()
        delete_local_action = menu.addAction("Delete Local Data Only")
        delete_local_action.triggered.connect(lambda: self.delete_local_chat_data(chat_id))


        # Показываем меню
        menu.exec_(self.chats_list.viewport().mapToGlobal(position))

    def delete_local_chat_data(self, chat_id):
         """Удаляет данные чата только из локальной БД, без взаимодействия с сервером."""
         reply = QMessageBox.question(self, 'Delete Local Data',
                                      f"Are you sure you want to permanently delete all local messages and keys for chat {chat_id[:8]}...?\n"
                                      "This will NOT remove you from the chat on the server.",
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)

         if reply == QMessageBox.Yes:
             logger.info(f"Deleting local data for chat {chat_id}...")
             # 1. Close tab if open
             self.close_tab_if_open(chat_id)

             # 2. Stop WebSocket if this was the active chat
             if self.current_chat_id == chat_id:
                  self.ws_client.stop()
                  self.current_chat_id = None
                  self.statusBar().showMessage("No active chat.")


             # 3. Remove from list widget
             self.remove_chat_from_list(chat_id)

             # 4. Remove from local DB
             self.db_manager.delete_chat(chat_id)

             # 5. Remove keys from memory cache
             self.chat_keys.pop(chat_id, None)

             logger.info(f"Local data deleted for chat {chat_id}.")
             QMessageBox.information(self, "Local Data Deleted", f"Local data for chat {chat_id[:8]}... has been deleted.")
             self.statusBar().showMessage(f"Deleted local data for chat {chat_id[:8]}.")


    def leave_chat(self, chat_id):
        """Покинуть чат (сообщает серверу и удаляет локально)."""
        reply = QMessageBox.question(self, 'Leave Chat',
                                     f"Are you sure you want to leave chat {chat_id[:8]}...?\n"
                                     "You will lose access and local history will be deleted.",
                                     QMessageBox.Yes | QMessageBox.No, QMessageBox.No)

        if reply == QMessageBox.Yes:
            logger.info(f"Attempting to leave chat {chat_id}...")
            self.statusBar().showMessage(f"Leaving chat {chat_id[:8]}...")
            try:
                # 1. Запрос к API
                response = self.api_client.leave_chat(chat_id, self.user_id)

                # Check response status, even if API returns 200, content might indicate error
                if response.get("status") == "success" or response.get("message", "").startswith("Successfully left"):
                    logger.info(f"Successfully left chat {chat_id} via API.")
                    # 2. Удаляем чат из UI и локальных данных
                    self.cleanup_after_leave_or_close(chat_id)
                    QMessageBox.information(self, "Chat Left", f"You have left chat {chat_id[:8]}...")
                    self.statusBar().showMessage(f"Left chat {chat_id[:8]}.")

                else:
                     # API returned success code but indicates failure in payload
                     error_msg = response.get("message", "Unknown reason")
                     logger.error(f"API indicated failure to leave chat {chat_id}: {error_msg}")
                     QMessageBox.warning(self, "Leave Failed", f"Could not leave chat: {error_msg}")
                     self.statusBar().showMessage(f"Failed to leave chat {chat_id[:8]}.")


            except requests.exceptions.HTTPError as e:
                 logger.exception(f"HTTP error leaving chat {chat_id}:")
                 # Handle specific codes if needed
                 QMessageBox.critical(self, "Leave Failed", f"Server error leaving chat: {e.response.status_code} - {e.response.text}")
                 self.statusBar().showMessage(f"Failed to leave chat {chat_id[:8]}.")
            except (requests.exceptions.RequestException, ConnectionError, TimeoutError) as e:
                logger.exception(f"Network error leaving chat {chat_id}:")
                QMessageBox.critical(self, "Leave Failed", f"Network error: {e}")
                self.statusBar().showMessage(f"Failed to leave chat {chat_id[:8]}.")
            except Exception as e:
                 logger.exception(f"Unexpected error leaving chat {chat_id}:")
                 QMessageBox.critical(self, "Error", f"An unexpected error occurred: {e}")
                 self.statusBar().showMessage(f"Failed to leave chat {chat_id[:8]}.")


    def close_chat(self, chat_id):
        """Закрыть чат (только создатель, сообщает серверу, удаляет локально)."""
        reply = QMessageBox.question(self, 'Close Chat',
                                     f"Are you sure you want to permanently close chat {chat_id[:8]}... for ALL participants?\n"
                                     "This action cannot be undone and local history will be deleted.",
                                     QMessageBox.Yes | QMessageBox.No, QMessageBox.No)

        if reply == QMessageBox.Yes:
            logger.info(f"Attempting to close chat {chat_id} as creator...")
            self.statusBar().showMessage(f"Closing chat {chat_id[:8]}...")
            try:
                # 1. Запрос к API
                response = self.api_client.close_chat(chat_id, self.user_id)

                if response.get("status") == "success" or response.get("message", "").startswith("Chat closed"):
                     logger.info(f"Successfully closed chat {chat_id} via API.")
                     # 2. Удаляем чат из UI и локальных данных
                     self.cleanup_after_leave_or_close(chat_id)
                     QMessageBox.information(self, "Chat Closed", f"Chat {chat_id[:8]}... has been closed.")
                     self.statusBar().showMessage(f"Closed chat {chat_id[:8]}.")
                else:
                     error_msg = response.get("message", "Unknown reason")
                     logger.error(f"API indicated failure to close chat {chat_id}: {error_msg}")
                     # Handle specific errors like "not creator" if server returns them
                     if "not the creator" in error_msg.lower():
                          QMessageBox.warning(self, "Close Failed", "You are not the creator of this chat and cannot close it.")
                     else:
                           QMessageBox.warning(self, "Close Failed", f"Could not close chat: {error_msg}")
                     self.statusBar().showMessage(f"Failed to close chat {chat_id[:8]}.")


            except requests.exceptions.HTTPError as e:
                 logger.exception(f"HTTP error closing chat {chat_id}:")
                 if e.response.status_code == 403: # Forbidden
                      QMessageBox.critical(self, "Close Failed", "You do not have permission to close this chat (only the creator can).")
                 elif e.response.status_code == 404: # Not Found
                      QMessageBox.critical(self, "Close Failed", "Chat not found. It might have already been closed or deleted.")
                 else:
                      QMessageBox.critical(self, "Close Failed", f"Server error closing chat: {e.response.status_code} - {e.response.text}")
                 self.statusBar().showMessage(f"Failed to close chat {chat_id[:8]}.")
            except (requests.exceptions.RequestException, ConnectionError, TimeoutError) as e:
                logger.exception(f"Network error closing chat {chat_id}:")
                QMessageBox.critical(self, "Close Failed", f"Network error: {e}")
                self.statusBar().showMessage(f"Failed to close chat {chat_id[:8]}.")
            except Exception as e:
                 logger.exception(f"Unexpected error closing chat {chat_id}:")
                 QMessageBox.critical(self, "Error", f"An unexpected error occurred: {e}")
                 self.statusBar().showMessage(f"Failed to close chat {chat_id[:8]}.")

    def cleanup_after_leave_or_close(self, chat_id):
         """Общие действия по очистке после выхода или закрытия чата."""
         logger.debug(f"Performing cleanup for chat {chat_id} after leave/close.")
         # 1. Закрываем вкладку, если она открыта
         self.close_tab_if_open(chat_id)

         # 2. Останавливаем WebSocket, если это был текущий чат
         if self.current_chat_id == chat_id:
             logger.info(f"Stopping WebSocket as chat {chat_id} is being left/closed.")
             self.ws_client.stop()
             self.current_chat_id = None
             self.statusBar().showMessage("No active chat.")


         # 3. Удаляем чат из списка
         self.remove_chat_from_list(chat_id)

         # 4. Удаляем из БД
         self.db_manager.delete_chat(chat_id)

         # 5. Удаляем ключ из памяти
         removed_key = self.chat_keys.pop(chat_id, None)
         if removed_key:
              logger.debug(f"Removed AES key for chat {chat_id} from memory cache.")

    def close_tab_if_open(self, chat_id):
         """Находит и закрывает вкладку для заданного chat_id."""
         for i in range(self.chat_tabs.count()):
            widget = self.chat_tabs.widget(i)
            if isinstance(widget, ChatTab) and widget.chat_id == chat_id:
                logger.debug(f"Found open tab for chat {chat_id} at index {i}. Closing it.")
                # Removing the tab might trigger on_tab_changed, handle gracefully
                # Set current_chat_id to None temporarily if it matches
                is_current = (self.current_chat_id == chat_id)
                if is_current: self.current_chat_id = None

                self.chat_tabs.removeTab(i)

                # Restore current_chat_id if it wasn't the one being closed,
                # as removeTab might trigger signals changing it.
                # This is a bit tricky, might need refinement based on exact signal order.
                # if not is_current and self.chat_tabs.count() > 0:
                #     current_widget = self.chat_tabs.currentWidget()
                #     if isinstance(current_widget, ChatTab):
                #          self.current_chat_id = current_widget.chat_id


                # Update tab bar visibility
                if self.chat_tabs.count() == 1 and isinstance(self.chat_tabs.widget(0), QLabel):
                     self.chat_tabs.tabBar().setVisible(False)
                elif self.chat_tabs.count() == 0:
                     self.chat_tabs.addTab(self.no_chat_widget, "")
                     self.chat_tabs.setTabEnabled(0, False)
                     self.chat_tabs.tabBar().setVisible(False)
                break # Exit loop once tab is found and removed


    def remove_chat_from_list(self, chat_id):
         """Удаляет чат из QListWidget."""
         for i in range(self.chats_list.count()):
             item = self.chats_list.item(i)
             if item.data(Qt.UserRole) == chat_id:
                 self.chats_list.takeItem(i)
                 logger.debug(f"Removed chat {chat_id} from list widget.")
                 break

    # --- Обработчики событий WebSocket ---

    @pyqtSlot()
    def on_ws_connected(self):
        """Обработчик успешного подключения WebSocket."""
        logger.info(f"WebSocket connected successfully for chat {self.current_chat_id}.")
        self.statusBar().showMessage(f"Connected to chat {self.current_chat_id[:8]}...")
        # Может быть, запросить статус шифрования или сообщения здесь?
        # If keys already exist, enable UI, otherwise wait for DH/encryption_ready
        current_tab = self.get_current_chat_tab()
        if current_tab and self.current_chat_id in self.chat_keys:
             current_tab.set_send_button_state(True)
             self.statusBar().showMessage(f"Chat {self.current_chat_id[:8]} is active and secure.")
        elif current_tab:
             current_tab.set_send_button_state(False)
             # Optionally add message like "Waiting for participant..." if not already present
             self.statusBar().showMessage(f"Connected to {self.current_chat_id[:8]}. Establishing secure channel...")



    @pyqtSlot()
    def on_ws_disconnected(self):
        """Обработчик отключения WebSocket."""
        # Check if disconnection was expected (e.g., leaving chat, closing tab)
        # The _stop_event in WebSocketClient helps distinguish graceful stops
        if self.ws_client._stop_event.is_set():
             logger.info(f"WebSocket disconnected gracefully for chat {self.current_chat_id}.")
             # Status bar message might be set by the action causing the disconnect
        else:
             logger.warning(f"WebSocket disconnected unexpectedly for chat {self.current_chat_id}.")
             self.statusBar().showMessage(f"Disconnected from chat {self.current_chat_id[:8]}. Retrying soon?") # Or indicate error
             # Disable input in the current tab
             current_tab = self.get_current_chat_tab()
             if current_tab:
                  current_tab.set_send_button_state(False)
                  current_tab.append_system_message("Connection lost.")
             # Optional: Implement automatic reconnection logic here
             # self.reconnect_timer.start(5000) # Example: try reconnecting after 5s

        # Clear current_chat_id ONLY if the disconnection wasn't part of switching tabs
        # This is tricky. Maybe only clear if no other tab is selected afterwards.


    @pyqtSlot(str)
    def on_ws_error(self, error_message: str):
        """Обработчик ошибок WebSocket."""
        logger.error(f"WebSocket Error: {error_message}")
        # Show error in status bar and maybe a dialog
        self.statusBar().showMessage(f"WebSocket Error: {error_message}")
        # Show non-critical error message unless it's a connection refusal etc.
        if "refused" in error_message.lower() or "timed out" in error_message.lower():
             QMessageBox.critical(self, "WebSocket Error", f"Connection Error: {error_message}\nPlease check server status and network connection.")
        else:
             QMessageBox.warning(self, "WebSocket Error", error_message)

        # Disable input in the current tab as connection is likely broken
        current_tab = self.get_current_chat_tab()
        if current_tab:
            current_tab.set_send_button_state(False)
            current_tab.append_system_message(f"Connection error: {error_message}")

    @pyqtSlot(str)
    def on_chat_closed_by_server(self, chat_id: str):
        """Обработчик события закрытия чата сервером (например, создателем)."""
        logger.info(f"Received signal that chat {chat_id} was closed by the server/creator.")
        QMessageBox.information(self, "Chat Closed", f"Chat {chat_id[:8]}... has been closed by the creator.")
        # Выполняем очистку так же, как при ручном выходе/закрытии
        self.cleanup_after_leave_or_close(chat_id)
        self.statusBar().showMessage(f"Chat {chat_id[:8]} closed by creator.")

    @pyqtSlot(dict)
    def on_user_left(self, data: dict):
        """Обработчик события выхода другого пользователя из чата."""
        chat_id = data.get("chat_id")
        user_id = data.get("user_id")
        logger.info(f"User {user_id} left chat {chat_id}.")

        # Находим вкладку и добавляем системное сообщение
        target_tab = self.find_chat_tab(chat_id)
        if target_tab:
            target_tab.append_system_message(f"User {user_id[:6]}... has left the chat.")
            # Чат с 1 участником -> шифрование больше не нужно/возможно?
            # Disable sending further messages as there's no recipient
            target_tab.set_send_button_state(False)
            target_tab.append_system_message("You are now alone in this chat.")
            self.statusBar().showMessage(f"Participant left chat {chat_id[:8]}.")
            # Update local status?
            self.db_manager.update_chat_status(chat_id, "alone")
            self.update_chat_list_item(chat_id, status="alone")



    # --- Завершение работы ---

    def closeEvent(self, event):
        """Обработчик закрытия главного окна."""
        logger.info("Close event triggered. Cleaning up...")
        # Останавливаем WebSocket клиент
        if self.ws_client.isRunning():
            logger.info("Stopping WebSocket client thread...")
            self.ws_client.stop()
            self.ws_client.wait(2000) # Wait max 2s for thread to finish
            if self.ws_client.isRunning():
                 logger.warning("WebSocket thread did not stop gracefully.")

        # Останавливаем фоновые задачи, если активны
        if self.encryption_worker and self.encryption_worker.isRunning():
            logger.info("Stopping active encryption worker...")
            self.encryption_worker.cancel()
            self.encryption_worker.wait(500)
        if self.decryption_worker and self.decryption_worker.isRunning():
            logger.info("Stopping active decryption worker...")
            self.decryption_worker.cancel()
            self.decryption_worker.wait(500)

        # Закрываем базу данных (не обязательно, т.к. соединения короткие)
        self.db_manager.close_db()

        # Опционально: Удалить файл БД при выходе?
        # self.db_manager.delete_db_file()

        logger.info("Cleanup finished. Exiting application.")
        event.accept() # Подтверждаем закрытие


# --- Точка входа ---
if __name__ == '__main__':
    app = QApplication(sys.argv)
    # Apply a style (optional)
    # app.setStyle('Fusion')
    main_window = MainWindow()
    main_window.show()
    sys.exit(app.exec_())