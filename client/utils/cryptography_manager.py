import os
from typing import Optional, Callable
from cryptography.hazmat.backends import default_backend

from crypto.base.modes import PaddingMode, CipherMode
from crypto.symmetric.camellia import CAMELLIA
from crypto.symmetric.magenta import MAGENTA
from utils.constants import EncryptionAlgorithm

class CryptographyManager:
    
    def __init__(self):
        self.backend = default_backend()

    def generate_iv(self, block_size=16):
        return os.urandom(block_size)

    def encrypt(self, algorithm: EncryptionAlgorithm, key: bytes, plaintext: bytes, 
                mode: CipherMode = CipherMode.CBC, padding_mode: PaddingMode = PaddingMode.PKCS7,
                iv: bytes = None, progress_callback: Optional[Callable[[int], None]] = None) -> tuple:        
        if algorithm == EncryptionAlgorithm.Camellia:
            return self._encrypt_camellia(key, plaintext, mode, padding_mode, iv, progress_callback)
        elif algorithm == EncryptionAlgorithm.MAGENTA:
            return self._encrypt_magenta(key, plaintext, mode, padding_mode, iv, progress_callback)
        else:
            raise ValueError(f"Encryption not implemented for {algorithm}")

    def decrypt(self, algorithm: EncryptionAlgorithm, key: bytes, ciphertext: bytes, 
                mode: CipherMode = CipherMode.CBC, padding_mode: PaddingMode = PaddingMode.PKCS7,
                iv: bytes = None, progress_callback: Optional[Callable[[int], None]] = None) -> bytes:     
        if algorithm == EncryptionAlgorithm.Camellia:
            return self._decrypt_camellia(key, ciphertext, mode, padding_mode, iv, progress_callback)
        elif algorithm == EncryptionAlgorithm.MAGENTA:
            return self._decrypt_magenta(key, ciphertext, mode, padding_mode, iv, progress_callback)
        else:
            raise ValueError(f"Decryption not implemented for {algorithm}")

    def _encrypt_camellia(self, key: bytes, plaintext: bytes, mode: CipherMode, 
                     padding_mode: PaddingMode, iv: bytes = None, progress_callback: Optional[Callable[[int], None]] = None) -> tuple:
        if iv is None:
            iv = self.generate_iv(16)
        cipher = CAMELLIA(key)
        ciphertext = cipher.encrypt(plaintext, mode=mode, iv=iv, padding=padding_mode, progress_callback=progress_callback)
        
        return ciphertext, iv

    def _decrypt_camellia(self, key: bytes, ciphertext: bytes, mode: CipherMode,
                     padding_mode: PaddingMode, iv: bytes, progress_callback: Optional[Callable[[int], None]] = None) -> bytes:
        cipher = CAMELLIA(key)
        plaintext = cipher.decrypt(ciphertext, mode=mode, iv=iv, padding=padding_mode, progress_callback=progress_callback)
        
        return plaintext

    def _encrypt_magenta(self, key: bytes, plaintext: bytes, mode: CipherMode,
                         padding_mode: PaddingMode, iv: bytes = None, progress_callback: Optional[Callable[[int], None]] = None) -> tuple:
        if iv is None:
            iv = self.generate_iv(16)
        cipher = MAGENTA(key)
        ciphertext = cipher.encrypt(plaintext, mode=mode, iv=iv, padding=padding_mode, progress_callback=progress_callback)
        
        return ciphertext, iv

    def _decrypt_magenta(self, key: bytes, ciphertext: bytes, mode: CipherMode,
                         padding_mode: PaddingMode, iv: bytes, progress_callback: Optional[Callable[[int], None]] = None) -> bytes:
        cipher = MAGENTA(key)
        plaintext = cipher.decrypt(ciphertext, mode=mode, iv=iv, padding=padding_mode, progress_callback=progress_callback)
        
        return plaintext
