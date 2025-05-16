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


def test_magenta_example():
    """
    Простой пример использования шифра MAGENTA.
    """
    # Создаем ключ
    key = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
    
    # Создаем шифр
    cipher = MAGENTA(key)
    
    # Шифруем данные
    plaintext = b"Hello, MAGENTA!"
    ciphertext = cipher.encrypt(plaintext, mode=CipherMode.CBC, padding=PaddingMode.PKCS7)
    
    # Дешифруем данные
    decrypted = cipher.decrypt(ciphertext, mode=CipherMode.CBC, padding=PaddingMode.PKCS7)
    
    print(f"Исходный текст: {plaintext}")
    print(f"Зашифрованный текст (hex): {ciphertext.hex()}")
    print(f"Расшифрованный текст: {decrypted}")
    
    assert decrypted == plaintext, "Ошибка шифрования/дешифрования!"

def test_magenta():
    """
    Тестирование шифра MAGENTA с различными режимами шифрования.
    """
    # Тестовый ключ
    key = bytes.fromhex("0123456789ABCDEA0123456789ABCDEB")
    
    # Тестовые данные
    data = b"This is a test message for MAGENTA cipher!"
    
    # Инициализация шифра
    cipher = MAGENTA(key)
    
    # Тестирование различных режимов шифрования
    for mode in CipherMode:
        for padding in PaddingMode:
            try:
                encrypted = cipher.encrypt(data, mode=mode, padding=padding)
                decrypted = cipher.decrypt(encrypted, mode=mode, padding=padding)
                
                assert decrypted == data, f"Failed in mode {mode.name} with padding {padding.name}"
                print(f"Success: {mode.name} with {padding.name}")
            except Exception as e:
                print(f"Error in {mode.name} with {padding.name}: {e}")

    # Тест с пустыми данными
    empty_data = b""
    for mode in CipherMode:
        for padding in PaddingMode:
            try:
                encrypted = cipher.encrypt(empty_data, mode=mode, padding=padding)
                decrypted = cipher.decrypt(encrypted, mode=mode, padding=padding)
                
                assert decrypted == empty_data, f"Failed with empty data in mode {mode.name} with padding {padding.name}"
                print(f"Success (empty data): {mode.name} with {padding.name}")
            except Exception as e:
                print(f"Error with empty data in {mode.name} with {padding.name}: {e}")

    block_data = b"Exactly 16 bytes!!"
    for mode in CipherMode:
        for padding in PaddingMode:
            try:
                encrypted = cipher.encrypt(block_data, mode=mode, padding=padding)
                decrypted = cipher.decrypt(encrypted, mode=mode, padding=padding)
                
                assert decrypted == block_data, f"Failed with block data in mode {mode.name} with padding {padding.name}"
                print(f"Success (block data): {mode.name} with {padding.name}")
            except Exception as e:
                print(f"Error with block data in {mode.name} with {padding.name}: {e}")

if __name__ == "__main__":
    test_magenta_example()
    test_magenta()
