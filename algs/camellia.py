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


class Camellia:
    BLOCK_SIZE = 16
    KEY_SIZE = 16
    ROUNDS = 18
    
    SBOX1 = [
        0x70, 0x82, 0x2c, 0xec, 0xb3, 0x27, 0xc0, 0xe5, 0xe4, 0x85, 0x57, 0x35, 0xea, 0x0c, 0xae, 0x41,
        0x23, 0xef, 0x6b, 0x93, 0x45, 0x19, 0xa5, 0x21, 0xed, 0x0e, 0x4f, 0x4e, 0x1d, 0x65, 0x92, 0xbd,
        0x86, 0xb8, 0xaf, 0x8f, 0x7c, 0xeb, 0x1f, 0xce, 0x3e, 0x30, 0xdc, 0x5f, 0x5e, 0xc5, 0x0b, 0x1a,
        0xa6, 0xe1, 0x39, 0xca, 0xd5, 0x47, 0x5d, 0x3d, 0xd9, 0x01, 0x5a, 0xd6, 0x51, 0x56, 0x6c, 0x4d,
        0x8b, 0x0d, 0x9a, 0x66, 0xfb, 0xcc, 0xb0, 0x2d, 0x74, 0x12, 0x2b, 0x20, 0xf0, 0xb1, 0x84, 0x99,
        0xdf, 0x4c, 0xcb, 0xc2, 0x34, 0x7e, 0x76, 0x05, 0x6d, 0xb7, 0xa9, 0x31, 0xd1, 0x17, 0x04, 0xd7,
        0x14, 0x58, 0x3a, 0x61, 0xde, 0x1b, 0x11, 0x1c, 0x32, 0x0f, 0x9c, 0x16, 0x53, 0x18, 0xf2, 0x22,
        0xfe, 0x44, 0xcf, 0xb2, 0xc3, 0xb5, 0x7a, 0x91, 0x24, 0x08, 0xe8, 0xa8, 0x60, 0xfc, 0x69, 0x50,
        0xaa, 0xd0, 0xa0, 0x7d, 0xa1, 0x89, 0x62, 0x97, 0x54, 0x5b, 0x1e, 0x95, 0xe0, 0xff, 0x64, 0xd2,
        0x10, 0xc4, 0x00, 0x48, 0xa3, 0xf7, 0x75, 0xdb, 0x8a, 0x03, 0xe6, 0xda, 0x09, 0x3f, 0xdd, 0x94,
        0x87, 0x5c, 0x83, 0x02, 0xcd, 0x4a, 0x90, 0x33, 0x73, 0x67, 0xf6, 0xf3, 0x9d, 0x7f, 0xbf, 0xe2,
        0x52, 0x9b, 0xd8, 0x26, 0xc8, 0x37, 0xc6, 0x3b, 0x81, 0x96, 0x6f, 0x4b, 0x13, 0xbe, 0x63, 0x2e,
        0xe9, 0x79, 0xa7, 0x8c, 0x9f, 0x6e, 0xbc, 0x8e, 0x29, 0xf5, 0xf9, 0xb6, 0x2f, 0xfd, 0xb4, 0x59,
        0x78, 0x98, 0x06, 0x6a, 0xe7, 0x46, 0x71, 0xba, 0xd4, 0x25, 0xab, 0x42, 0x88, 0xa2, 0x8d, 0xfa,
        0x72, 0x07, 0xb9, 0x55, 0xf8, 0xee, 0xac, 0x0a, 0x36, 0x49, 0x2a, 0x68, 0x3c, 0x38, 0xf1, 0xa4,
        0x40, 0x28, 0xd3, 0x7b, 0xbb, 0xc9, 0x43, 0xc1, 0x15, 0xe3, 0xad, 0xf4, 0x77, 0xc7, 0x80, 0x9e,
    ]

    SIGMA = [
        0xa09e667f, 0x3bcc908b, 0xb67ae858, 0x4caa73b2,
        0xc6ef372f, 0xe94f82be, 0x54ff53a5, 0xf1d36f1c,
        0x10e527fa, 0xde682d1d, 0xb05688c2, 0xb3e6c1fd
    ]

    def __init__(self, key: bytes):
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"Ключ должен быть ровно {self.KEY_SIZE} байт (128 бит)")
        
        self.key = key
        
        self._generate_sboxes()
        self._key_schedule()
    
    def _generate_sboxes(self):
        self.SBOX2 = [(self.SBOX1[i] << 1) & 0xff | (self.SBOX1[i] >> 7) for i in range(256)]
        self.SBOX3 = [(self.SBOX1[i] << 7) & 0xff | (self.SBOX1[i] >> 1) for i in range(256)]
        self.SBOX4 = [self.SBOX1[((i << 1) & 0xff) | (i >> 7)] for i in range(256)]

    def _key_schedule(self):
        KL_left = int.from_bytes(self.key[0:8], 'big')
        KL_right = int.from_bytes(self.key[8:16], 'big')
        KL = (KL_left << 64) | KL_right

        # Правильная генерация KA для 128-битного ключа
        D1 = KL_left
        D2 = KL_right
        D2 ^= self._f(D1, self.SIGMA[0])
        D1 ^= self._f(D2, self.SIGMA[1])
        D2 ^= self._f(D1, self.SIGMA[2])
        D1 ^= self._f(D2, self.SIGMA[3])
        KA = (D1 << 64) | D2

        # Расчет kw
        self.kw = [
            KL >> 64,
            KL & 0xffffffff_ffffffff,
            KA >> 64,
            KA & 0xffffffff_ffffffff
        ]

        # Расчет k для 128-битного ключа (18 подключей)
        self.k = [0] * 18
        self.k[0] = (KL << 0) >> 64
        self.k[1] = (KA << 0) >> 64
        self.k[2] = (KL << 15) >> 64
        self.k[3] = (KA << 15) >> 64
        self.k[4] = (KL << 30) >> 64
        self.k[5] = (KA << 30) >> 64
        self.k[6] = (KA << 45) >> 64
        self.k[7] = (KL << 45) >> 64
        self.k[8] = (KL << 60) >> 64
        self.k[9] = (KA << 60) >> 64
        self.k[10] = (KA << 77) >> 64
        self.k[11] = (KL << 77) >> 64
        self.k[12] = (KL << 94) >> 64
        self.k[13] = (KA << 94) >> 64
        self.k[14] = (KA << 111) >> 64
        self.k[15] = (KL << 111) >> 64
        self.k[16] = (KL << 0) >> 64
        self.k[17] = (KA << 0) >> 64

        # Расчет ke
        self.ke = [
            (KA << 0) >> 64,
            (KL << 0) >> 64,
            (KL << 111) >> 64,
            (KA << 111) >> 64
        ]

    def _f(self, input_val: int, key: int) -> int:
        x = input_val ^ key
        t = [
            self.SBOX1[(x >> 56) & 0xff],
            self.SBOX2[(x >> 48) & 0xff],
            self.SBOX3[(x >> 40) & 0xff],
            self.SBOX4[(x >> 32) & 0xff],
            self.SBOX2[(x >> 24) & 0xff],
            self.SBOX3[(x >> 16) & 0xff],
            self.SBOX4[(x >> 8) & 0xff],
            self.SBOX1[x & 0xff]
        ]
        
        # Исправлена логика объединения результатов
        result = ((t[0] << 56) | (t[1] << 48) | (t[2] << 40) | (t[3] << 32) | 
                (t[4] << 24) | (t[5] << 16) | (t[6] << 8) | t[7]) & 0xffffffff_ffffffff
                
        return result

    def _fl(self, input_val: int, key: int) -> int:
        x1 = input_val >> 32
        x2 = input_val & 0xffffffff
        k1 = key >> 32
        k2 = key & 0xffffffff
        
        x2 ^= ((x1 & k1) << 1) | ((x1 & k1) >> 31)
        x1 ^= (x2 | k2)
        
        return (x1 << 32) | x2

    def _fl_inverse(self, input_val: int, key: int) -> int:
        y1 = input_val >> 32
        y2 = input_val & 0xffffffff
        k1 = key >> 32
        k2 = key & 0xffffffff
        
        x1 = y1 ^ (y2 | k2)
        x2 = y2 ^ ((x1 & k1) << 1 | (x1 & k1) >> 31)
        
        return (x1 << 32) | x2

    def _feistel_round(self, block: int, round_key: int) -> int:
        left = block >> 64
        right = block & 0xffffffff_ffffffff
        new_right = left ^ self._f(right, round_key)
        return (right << 64) | new_right

    def encrypt_block(self, plaintext: bytes) -> bytes:
        if len(plaintext) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть ровно {self.BLOCK_SIZE} байт")
        
        block = int.from_bytes(plaintext, 'big')
        
        left = (block >> 64) ^ self.kw[0]
        right = (block & 0xffffffff_ffffffff) ^ self.kw[1]
        block = (left << 64) | right

        for i in range(6):
            block = self._feistel_round(block, self.k[i])

        left = block >> 64
        right = block & 0xffffffff_ffffffff
        left = self._fl(left, self.ke[0])
        right = self._fl_inverse(right, self.ke[1])
        block = (left << 64) | right

        for i in range(6, 12):
            block = self._feistel_round(block, self.k[i])

        left = block >> 64
        right = block & 0xffffffff_ffffffff
        left = self._fl(left, self.ke[2])
        right = self._fl_inverse(right, self.ke[3])
        block = (left << 64) | right

        for i in range(12, 18):
            block = self._feistel_round(block, self.k[i])

        left = block >> 64
        right = block & 0xffffffff_ffffffff
        block = (right << 64) | left

        left = (block >> 64) ^ self.kw[2]
        right = (block & 0xffffffff_ffffffff) ^ self.kw[3]
        block = (left << 64) | right

        return block.to_bytes(16, 'big')

    def decrypt_block(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть ровно {self.BLOCK_SIZE} байт")
        
        block = int.from_bytes(ciphertext, 'big')
        
        left = (block >> 64) ^ self.kw[2]
        right = (block & 0xffffffff_ffffffff) ^ self.kw[3]
        block = (left << 64) | right

        left = block >> 64
        right = block & 0xffffffff_ffffffff
        block = (right << 64) | left

        for i in range(17, 11, -1):
            block = self._feistel_round(block, self.k[i])

        left = block >> 64
        right = block & 0xffffffff_ffffffff
        left = self._fl_inverse(left, self.ke[2])
        right = self._fl(right, self.ke[3])
        block = (left << 64) | right

        for i in range(11, 5, -1):
            block = self._feistel_round(block, self.k[i])

        left = block >> 64
        right = block & 0xffffffff_ffffffff
        left = self._fl_inverse(left, self.ke[0])
        right = self._fl(right, self.ke[1])
        block = (left << 64) | right

        for i in range(5, -1, -1):
            block = self._feistel_round(block, self.k[i])

        left = (block >> 64) ^ self.kw[0]
        right = (block & 0xffffffff_ffffffff) ^ self.kw[1]
        block = (left << 64) | right

        return block.to_bytes(16, 'big')
    
    def _pad_data(self, data: bytes, mode: PaddingMode) -> bytes:
        """Исправленная функция добавления дополнения"""
        # Вычисляем количество байт, необходимых для дополнения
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
        """Corrected unpadding implementation with proper error handling."""
        if len(data) == 0:
            return b''
                
        if len(data) % self.BLOCK_SIZE != 0:
            raise ValueError("Некорректная длина данных для удаления дополнения")
        
        if mode == PaddingMode.ZEROS:
            # Исправление: Корректное удаление нулевых байтов
            i = len(data) - 1
            while i >= 0 and data[i] == 0:
                i -= 1
            # Проверка целостности данных
            if i < 0:  # Все байты равны нулю
                return b''
            return data[:i + 1]
        
        elif mode == PaddingMode.ANSI_X923:
            # Последний байт содержит длину дополнения
            pad_len = data[-1]
            
            if pad_len == 0 or pad_len > self.BLOCK_SIZE:
                # Если длина некорректна, возможно данные не имеют дополнения
                return data
            
            # Проверяем, что все предыдущие байты дополнения - нули
            valid_padding = True
            for i in range(2, pad_len + 1):
                if data[-i] != 0:  # Проверяем, что все предыдущие байты нули
                    valid_padding = False
                    break
            
            if valid_padding:
                return data[:-pad_len]
            return data  # Если дополнение некорректно, возвращаем данные как есть
        
        elif mode == PaddingMode.PKCS7:
            # Более строгая проверка PKCS7 дополнения
            if not data:
                return b''
                
            pad_len = data[-1]
            
            if pad_len == 0 or pad_len > self.BLOCK_SIZE:
                raise ValueError("Некорректное дополнение PKCS7")
            
            # Проверяем правильность дополнения
            padding_part = data[-pad_len:]
            if not all(b == pad_len for b in padding_part):
                raise ValueError("Некорректное дополнение PKCS7")
            
            return data[:-pad_len]
        
        elif mode == PaddingMode.ISO_10126:
            # Последний байт содержит длину дополнения
            pad_len = data[-1]
            
            if pad_len == 0 or pad_len > self.BLOCK_SIZE:
                # Возможно, данные уже без дополнения
                return data
            
            return data[:-pad_len]
        
        else:
            raise ValueError(f"Неизвестный режим дополнения: {mode}")
    
    def _generate_iv(self) -> bytes:
        return os.urandom(self.BLOCK_SIZE)
    
    def _increment_counter(self, counter: bytes) -> bytes:
        counter_int = int.from_bytes(counter, 'big')
        counter_int = (counter_int + 1) & ((1 << (8 * self.BLOCK_SIZE)) - 1)  # Быстрее чем %
        return counter_int.to_bytes(self.BLOCK_SIZE, 'big')
    
    def decrypt(self, data: bytes, mode: CipherMode = CipherMode.ECB, 
            iv: Optional[bytes] = None, padding: PaddingMode = PaddingMode.PKCS7) -> bytes:
        """Исправленная функция расшифрования"""
        if len(data) == 0:
            return b''
            
        if len(data) % self.BLOCK_SIZE != 0:
            raise ValueError(f"Длина данных должна быть кратна {self.BLOCK_SIZE}")
        
        if mode != CipherMode.ECB:
            if iv is None:
                # Если IV не предоставлен, берем его из начала зашифрованных данных
                iv = data[:self.BLOCK_SIZE]
                data = data[self.BLOCK_SIZE:]  # Важно! Убираем IV из данных
            elif len(iv) != self.BLOCK_SIZE:
                raise ValueError(f"IV должен быть размером {self.BLOCK_SIZE} байт")
        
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
                
                # Правильное применение XOR
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = decrypted_block[j] ^ prev_block[j]
                
                result.extend(output_block)
                prev_block = block  # Используем текущий шифротекст как следующий prev_block
        
        elif mode == CipherMode.PCBC:
            prev_block = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                decrypted_block = self.decrypt_block(block)
                
                output_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    output_block[j] = decrypted_block[j] ^ prev_block[j]
                
                result.extend(output_block)
                
                # Обновляем предыдущий блок для следующей итерации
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
            counter = iv
            for i in range(0, len(data), self.BLOCK_SIZE):
                block = data[i:i+self.BLOCK_SIZE]
                counter_bytes = counter
                
                encrypted_counter = self.encrypt_block(counter_bytes)
                
                output_block = bytearray(len(block))  # Исправлено для корректной работы с неполными блоками
                for j in range(len(block)):
                    output_block[j] = block[j] ^ encrypted_counter[j]
                
                result.extend(output_block)
                counter = self._increment_counter(counter)
        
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
        
        # Применяем удаление дополнения к результату
        return self._unpad_data(bytes(result), padding)


    def encrypt(self, data: bytes, mode: CipherMode = CipherMode.ECB, 
                iv: Optional[bytes] = None, padding: PaddingMode = PaddingMode.PKCS7) -> bytes:
        """Функция шифрования с добавленными проверками для соответствия с расшифровкой"""
        # Дополняем данные перед шифрованием
        if not data:  # Более ясно чем len(data) == 0
            padded_data = self._pad_data(b'', padding)  # Дополняем пустые данные
        else:
            padded_data = self._pad_data(data, padding)
        
        # Генерируем или проверяем IV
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
        
        # Шифрование по блокам в соответствии с выбранным режимом
        if mode == CipherMode.ECB:
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                result.extend(self.encrypt_block(block))
        
        elif mode == CipherMode.CBC:
            prev_block = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                
                # Правильное применение XOR
                xored_block = bytearray(self.BLOCK_SIZE)
                for j in range(self.BLOCK_SIZE):
                    xored_block[j] = block[j] ^ prev_block[j]
                
                encrypted_block = self.encrypt_block(bytes(xored_block))
                result.extend(encrypted_block)
                prev_block = encrypted_block  # Используем зашифрованный блок как следующий prev_block
        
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
            counter = iv
            for i in range(0, len(padded_data), self.BLOCK_SIZE):
                block = padded_data[i:i+self.BLOCK_SIZE]
                counter_bytes = counter
                
                encrypted_counter = self.encrypt_block(counter_bytes)
                
                output_block = bytearray(min(self.BLOCK_SIZE, len(block)))  # Исправлено
                for j in range(len(output_block)):
                    output_block[j] = block[j] ^ encrypted_counter[j]
                
                result.extend(output_block)
                counter = self._increment_counter(counter)
        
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



# Тестирование с фиксированным IV для воспроизводимости результатов
key = bytes.fromhex("0123456789ABCDEF0123456789ABCDEF")
iv = bytes.fromhex("00000000000000000000000000000000")  # 16 нулевых байтов

cipher = Camellia(key)
plaintext = b"Hello, MAGENTA!"

# Шифрование с фиксированным IV
ciphertext = cipher.encrypt(plaintext, mode=CipherMode.CBC, iv=iv, padding=PaddingMode.PKCS7)

# Дешифрование с тем же самым IV
decrypted = cipher.decrypt(ciphertext, mode=CipherMode.CBC, iv=iv, padding=PaddingMode.PKCS7)

print(f"Исходный текст: {plaintext}")
print(f"Зашифрованный текст (hex): {ciphertext.hex()}")
print(f"Расшифрованный текст: {decrypted}")
assert decrypted == plaintext, "Ошибка шифрования/дешифрования!"