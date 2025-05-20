from typing import List, Tuple

from crypto.base.cipher import SymmetricCipher

MASK8 = 0xFF
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
MASK128 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
C1 = 0xA09E667F3BCC908B
C2 = 0xB67AE8584CAA73B2
C3 = 0xC6EF372FE94F82BE
C4 = 0x54FF53A5F1D36F1C
C5 = 0x10E527FADE682D1D
C6 = 0xB05688C2B3E6C1FD

SBOX1 = [
    112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65,
    35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189,
    134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26,
    166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77,
    139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153,
    223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215,
    20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34,
    254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80,
    170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210,
    16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148,
    135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226,
    82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46,
    233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89,
    120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250,
    114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164,
    64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158
]

class CAMELLIA(SymmetricCipher):
    BLOCK_SIZE = 16
    KEY_SIZE = 16  # Базовый размер ключа (128 бит)
    ROUNDS = 18  # Для ключа 128 бит

    def __init__(self, key: bytes):
        super().__init__(key)
        self._validate_key(key)
        self._key_size = len(key)
        
        # Настройка количества раундов в зависимости от размера ключа
        if self._key_size == 16:
            self.ROUNDS = 18
        else:
            self.ROUNDS = 24
        
        # Подготовка раундовых ключей для шифрования
        self._prepare_keys()
    
    def _validate_key(self, key: bytes):
        """Проверка корректности ключа"""
        if len(key) not in [16, 24, 32]:
            raise ValueError(f"Ключ должен быть ровно 16, 24 или 32 байта (128, 192 или 256 бит)")
        
        # Проверка на слабые ключи
        if all(b == 0 for b in key):
            raise ValueError("Обнаружен слабый ключ: все нулевые байты недопустимы.")
    
    def _prepare_keys(self):
        """Подготовка ключей для шифрования и дешифрования"""
        # Ключ как целое число в little-endian представлении
        key_int = int.from_bytes(self.key, byteorder='little')
        
        # Ключ разбивается на 2 128-битные части KL и KR
        KL, KR = self._split_key(key_int)
            
        # Вычисляем 128-битные числа KA и KB
        KA, KB = self._calculate_KA_KB(KL, KR)
        
        # Вычисляем вспомогательные ключи для шифрования
        self._kw_enc, self._k_enc, self._ke_enc = self._calculate_help_keys(KL, KR, KA, KB, False)
        
        # Вычисляем вспомогательные ключи для дешифрования
        self._kw_dec, self._k_dec, self._ke_dec = self._calculate_help_keys(KL, KR, KA, KB, True)
    
    def _split_key(self, key: int) -> Tuple[int, int]:
        """Разбиение ключа на 2 части"""
        if self._key_size == 16:
            return key, 0
        elif self._key_size == 24:
            return key >> 64, (((key & MASK64) << 64) | (~(key & MASK64))) & MASK128
        return key >> 128, key & MASK128
    
    def _calculate_KA_KB(self, KL: int, KR: int) -> Tuple[int, int]:
        """Вычисление промежуточных ключей KA и KB"""
        D1 = (KL ^ KR) >> 64
        D2 = (KL ^ KR) & MASK64
        D2 = D2 ^ self._F(D1, C1)
        D1 = D1 ^ self._F(D2, C2)
        D1 = D1 ^ (KL >> 64)
        D2 = D2 ^ (KL & MASK64)
        D2 = D2 ^ self._F(D1, C3)
        D1 = D1 ^ self._F(D2, C4)
        KA = ((D1 << 64) & MASK128) | D2
        D1 = (KA ^ KR) >> 64
        D2 = (KA ^ KR) & MASK64
        D2 = D2 ^ self._F(D1, C5)
        D1 = D1 ^ self._F(D2, C6)
        KB = ((D1 << 64) & MASK128) | D2
        return KA, KB
    
    def _calculate_help_keys(self, KL: int, KR: int, KA: int, KB: int, dec: bool = False) -> Tuple[List[int], List[int], List[int]]:
        """Вычисление вспомогательных ключей"""
        if self._key_size == 16:
            kw = [0] * 4
            k = [0] * 18
            ke = [0] * 4

            kw[0] = self._shift(KL, 0, 128) >> 64
            kw[1] = self._shift(KL, 0, 128) & MASK64
            k[0] = self._shift(KA, 0, 128) >> 64
            k[1] = self._shift(KA, 0, 128) & MASK64
            k[2] = self._shift(KL, 15, 128) >> 64
            k[3] = self._shift(KL, 15, 128) & MASK64
            k[4] = self._shift(KA, 15, 128) >> 64
            k[5] = self._shift(KA, 15, 128) & MASK64
            ke[0] = self._shift(KA, 30, 128) >> 64
            ke[1] = self._shift(KA, 30, 128) & MASK64
            k[6] = self._shift(KL, 45, 128) >> 64
            k[7] = self._shift(KL, 45, 128) & MASK64
            k[8] = self._shift(KA, 45, 128) >> 64
            k[9] = self._shift(KL, 60, 128) & MASK64
            k[10] = self._shift(KA, 60, 128) >> 64
            k[11] = self._shift(KA, 60, 128) & MASK64
            ke[2] = self._shift(KL, 77, 128) >> 64
            ke[3] = self._shift(KL, 77, 128) & MASK64
            k[12] = self._shift(KL, 94, 128) >> 64
            k[13] = self._shift(KL, 94, 128) & MASK64
            k[14] = self._shift(KA, 94, 128) >> 64
            k[15] = self._shift(KA, 94, 128) & MASK64
            k[16] = self._shift(KL, 111, 128) >> 64
            k[17] = self._shift(KL, 111, 128) & MASK64
            kw[2] = self._shift(KA, 111, 128) >> 64
            kw[3] = self._shift(KA, 111, 128) & MASK64
            if dec:
                # Переворачиваем ключи для дешифрования
                kw[0], kw[2] = kw[2], kw[0]
                kw[1], kw[3] = kw[3], kw[1]
                k[0], k[17] = k[17], k[0]
                k[1], k[16] = k[16], k[1]
                k[2], k[15] = k[15], k[2]
                k[3], k[14] = k[14], k[3]
                k[4], k[13] = k[13], k[4]
                k[5], k[12] = k[12], k[5]
                k[6], k[11] = k[11], k[6]
                k[7], k[10] = k[10], k[7]
                k[8], k[9] = k[9], k[8]
                ke[0], ke[3] = ke[3], ke[0]
                ke[1], ke[2] = ke[2], ke[1]
        else:
            kw = [0] * 4
            k = [0] * 24
            ke = [0] * 6

            kw[0] = self._shift(KL, 0, 128) >> 64
            kw[1] = self._shift(KL, 0, 128) & MASK64
            k[0] = self._shift(KB, 0, 128) >> 64
            k[1] = self._shift(KB, 0, 128) & MASK64
            k[2] = self._shift(KR, 15, 128) >> 64
            k[3] = self._shift(KR, 15, 128) & MASK64
            k[4] = self._shift(KA, 15, 128) >> 64
            k[5] = self._shift(KA, 15, 128) & MASK64
            ke[0] = self._shift(KR, 30, 128) >> 64
            ke[1] = self._shift(KR, 30, 128) & MASK64
            k[6] = self._shift(KB, 30, 128) >> 64
            k[7] = self._shift(KB, 30, 128) & MASK64
            k[8] = self._shift(KL, 45, 128) >> 64
            k[9] = self._shift(KL, 45, 128) & MASK64
            k[10] = self._shift(KA, 45, 128) >> 64
            k[11] = self._shift(KA, 45, 128) & MASK64
            ke[2] = self._shift(KL, 60, 128) >> 64
            ke[3] = self._shift(KL, 60, 128) & MASK64
            k[12] = self._shift(KR, 60, 128) >> 64
            k[13] = self._shift(KR, 60, 128) & MASK64
            k[14] = self._shift(KB, 60, 128) >> 64
            k[15] = self._shift(KB, 60, 128) & MASK64
            k[16] = self._shift(KL, 77, 128) >> 64
            k[17] = self._shift(KL, 77, 128) & MASK64
            ke[4] = self._shift(KA, 77, 128) >> 64
            ke[5] = self._shift(KA, 77, 128) & MASK64
            k[18] = self._shift(KR, 94, 128) >> 64
            k[19] = self._shift(KR, 94, 128) & MASK64
            k[20] = self._shift(KA, 94, 128) >> 64
            k[21] = self._shift(KA, 94, 128) & MASK64
            k[22] = self._shift(KL, 111, 128) >> 64
            k[23] = self._shift(KL, 111, 128) & MASK64
            kw[2] = self._shift(KB, 111, 128) >> 64
            kw[3] = self._shift(KB, 111, 128) & MASK64
            if dec:
                # Переворачиваем ключи для дешифрования
                kw[0], kw[2] = kw[2], kw[0]
                kw[1], kw[3] = kw[3], kw[1]
                k[0], k[23] = k[23], k[0]
                k[1], k[22] = k[22], k[1]
                k[2], k[21] = k[21], k[2]
                k[3], k[20] = k[20], k[3]
                k[4], k[19] = k[19], k[4]
                k[5], k[18] = k[18], k[5]
                k[6], k[17] = k[17], k[6]
                k[7], k[16] = k[16], k[7]
                k[8], k[15] = k[15], k[8]
                k[9], k[14] = k[14], k[9]
                k[10], k[13] = k[13], k[10]
                k[11], k[12] = k[12], k[11]
                ke[0], ke[5] = ke[5], ke[0]
                ke[1], ke[4] = ke[4], ke[1]
                ke[2], ke[3] = ke[3], ke[2]

        return kw, k, ke
    
    def _shift(self, num: int, shift: int, num_size: int) -> int:
        """Циклический сдвиг битов"""
        shift %= num_size
        return ((num << shift) | (num >> (num_size - shift))) & ((1 << num_size) - 1)
    
    def _F(self, F_IN: int, KE: int) -> int:
        """Функция F для алгоритма Camellia"""
        x = F_IN ^ KE
        t1 = (x >> 56) & MASK8
        t2 = (x >> 48) & MASK8
        t3 = (x >> 40) & MASK8
        t4 = (x >> 32) & MASK8
        t5 = (x >> 24) & MASK8
        t6 = (x >> 16) & MASK8
        t7 = (x >> 8) & MASK8
        t8 = x & MASK8
        t1 = SBOX1[t1] & MASK8
        t2 = self._shift(SBOX1[t2], 1, 8) & MASK8
        t3 = self._shift(SBOX1[t3], 7, 8) & MASK8
        t4 = SBOX1[self._shift(t4, 1, 8)] & MASK8
        t5 = self._shift(SBOX1[t5], 1, 8) & MASK8
        t6 = self._shift(SBOX1[t6], 7, 8) & MASK8
        t7 = SBOX1[self._shift(t7, 1, 8)] & MASK8
        t8 = SBOX1[t8] & MASK8
        y1 = t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8
        y2 = t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8
        y3 = t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8
        y4 = t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7
        y5 = t1 ^ t2 ^ t6 ^ t7 ^ t8
        y6 = t2 ^ t3 ^ t5 ^ t7 ^ t8
        y7 = t3 ^ t4 ^ t5 ^ t6 ^ t8
        y8 = t1 ^ t4 ^ t5 ^ t6 ^ t7
        F_OUT = (y1 << 56) | (y2 << 48) | (y3 << 40) | (
                y4 << 32) | (y5 << 24) | (y6 << 16) | (y7 << 8) | y8

        return F_OUT
    
    def _FL(self, FL_IN: int, KE: int) -> int:
        """Функция FL для алгоритма Camellia"""
        x1 = FL_IN >> 32
        x2 = FL_IN & MASK32
        k1 = KE >> 32
        k2 = KE & MASK32
        x2 = x2 ^ self._shift(x1 & k1, 1, 32)
        x1 = x1 ^ (x2 | k2)
        FL_OUT = (x1 << 32) | x2

        return FL_OUT
    
    def _FLINV(self, FLINV_IN: int, KE: int) -> int:
        """Функция FLINV - обратная к FL"""
        y1 = FLINV_IN >> 32
        y2 = FLINV_IN & MASK32
        k1 = KE >> 32
        k2 = KE & MASK32
        y1 = y1 ^ (y2 | k2)
        y2 = y2 ^ self._shift(y1 & k1, 1, 32)
        FLINV_OUT = (y1 << 32) | y2

        return FLINV_OUT
    
    def encrypt_block(self, plaintext: bytes) -> bytes:
        """Шифрование одного блока данных"""
        if len(plaintext) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть ровно {self.BLOCK_SIZE} байт")
        
        # Преобразуем блок в числовое представление
        block = int.from_bytes(plaintext, byteorder='little')
        
        D1 = block >> 64  # Шифруемое сообщение делится на две 64-битные части
        D2 = block & MASK64

        D1 = D1 ^ self._kw_enc[0] & MASK64  # Предварительное забеливание
        D2 = D2 ^ self._kw_enc[1] & MASK64

        # Первые 6 раундов
        D2 = D2 ^ self._F(D1, self._k_enc[0]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[1]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_enc[2]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[3]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_enc[4]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[5]) & MASK64

        # Первое применение FL и FLINV
        D1 = self._FL(D1, self._ke_enc[0]) & MASK64
        D2 = self._FLINV(D2, self._ke_enc[1]) & MASK64

        # Следующие 6 раундов
        D2 = D2 ^ self._F(D1, self._k_enc[6]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[7]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_enc[8]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[9]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_enc[10]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[11]) & MASK64

        # Второе применение FL и FLINV
        D1 = self._FL(D1, self._ke_enc[2]) & MASK64
        D2 = self._FLINV(D2, self._ke_enc[3]) & MASK64

        # Последние 6 раундов для 128-битного ключа или первые 6 из 12 для 192/256-битного
        D2 = D2 ^ self._F(D1, self._k_enc[12]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[13]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_enc[14]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[15]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_enc[16]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_enc[17]) & MASK64

        # Дополнительные раунды для 192/256-битных ключей
        if self._key_size != 16:
            D1 = self._FL(D1, self._ke_enc[4]) & MASK64
            D2 = self._FLINV(D2, self._ke_enc[5]) & MASK64

            D2 = D2 ^ self._F(D1, self._k_enc[18]) & MASK64
            D1 = D1 ^ self._F(D2, self._k_enc[19]) & MASK64
            D2 = D2 ^ self._F(D1, self._k_enc[20]) & MASK64
            D1 = D1 ^ self._F(D2, self._k_enc[21]) & MASK64
            D2 = D2 ^ self._F(D1, self._k_enc[22]) & MASK64
            D1 = D1 ^ self._F(D2, self._k_enc[23]) & MASK64

        # Финальное забеливание
        D2 = D2 ^ self._kw_enc[2] & MASK64
        D1 = D1 ^ self._kw_enc[3] & MASK64

        # Собираем результат
        C = ((D2 << 64) | D1) & MASK128

        # Возвращаем байтовое представление
        return C.to_bytes(self.BLOCK_SIZE, byteorder='little')
    
    def decrypt_block(self, ciphertext: bytes) -> bytes:
        """Дешифрование одного блока данных"""
        if len(ciphertext) != self.BLOCK_SIZE:
            raise ValueError(f"Размер блока должен быть ровно {self.BLOCK_SIZE} байт")
        
        # Преобразуем блок в числовое представление
        block = int.from_bytes(ciphertext, byteorder='little')
        
        D1 = block >> 64
        D2 = block & MASK64

        D1 = D1 ^ self._kw_dec[0] & MASK64  # Предварительное забеливание
        D2 = D2 ^ self._kw_dec[1] & MASK64

        # Первые 6 раундов
        D2 = D2 ^ self._F(D1, self._k_dec[0]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[1]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_dec[2]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[3]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_dec[4]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[5]) & MASK64

        # Первое применение FL и FLINV
        D1 = self._FL(D1, self._ke_dec[0]) & MASK64
        D2 = self._FLINV(D2, self._ke_dec[1]) & MASK64

        # Следующие 6 раундов
        D2 = D2 ^ self._F(D1, self._k_dec[6]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[7]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_dec[8]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[9]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_dec[10]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[11]) & MASK64

        # Второе применение FL и FLINV
        D1 = self._FL(D1, self._ke_dec[2]) & MASK64
        D2 = self._FLINV(D2, self._ke_dec[3]) & MASK64

        # Последние 6 раундов для 128-битного ключа или первые 6 из 12 для 192/256-битного
        D2 = D2 ^ self._F(D1, self._k_dec[12]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[13]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_dec[14]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[15]) & MASK64
        D2 = D2 ^ self._F(D1, self._k_dec[16]) & MASK64
        D1 = D1 ^ self._F(D2, self._k_dec[17]) & MASK64

        # Дополнительные раунды для 192/256-битных ключей
        if self._key_size != 16:
            D1 = self._FL(D1, self._ke_dec[4]) & MASK64
            D2 = self._FLINV(D2, self._ke_dec[5]) & MASK64

            D2 = D2 ^ self._F(D1, self._k_dec[18]) & MASK64
            D1 = D1 ^ self._F(D2, self._k_dec[19]) & MASK64
            D2 = D2 ^ self._F(D1, self._k_dec[20]) & MASK64
            D1 = D1 ^ self._F(D2, self._k_dec[21]) & MASK64
            D2 = D2 ^ self._F(D1, self._k_dec[22]) & MASK64
            D1 = D1 ^ self._F(D2, self._k_dec[23]) & MASK64

        # Финальное забеливание
        D2 = D2 ^ self._kw_dec[2] & MASK64
        D1 = D1 ^ self._kw_dec[3] & MASK64

        # Собираем результат
        C = ((D2 << 64) | D1) & MASK128

        # Возвращаем байтовое представление
        return C.to_bytes(self.BLOCK_SIZE, byteorder='little')
