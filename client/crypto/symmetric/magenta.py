from typing import List, Tuple

from crypto.base.cipher import SymmetricCipher

class MAGENTA(SymmetricCipher):
    BLOCK_SIZE = 16
    KEY_SIZE = 16
    ROUNDS = 6

    def __init__(self, key: bytes):
        super().__init__(key)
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

