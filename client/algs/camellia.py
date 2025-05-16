MASK8 = 0xFF
MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
MASK128 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
MASK192 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
MASK256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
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
progress = 0


class Camellia:
    def __init__(self, key, dec=False):  # Ключ в виде байтов
        self._key_size = len(key)
        if self._key_size not in [16, 24, 32]:
            raise ValueError("Invalid Camellia key size. Key must be exactly 128/192/256 bits long.")
        self._key = int.from_bytes(key, byteorder='little')

        # Ключ разбивается на 2 128-битные части KL и KR
        KL, KR = self._split_key(self._key)

        # Вычисляем 128-битные числа KA и KB
        KA, KB = self._calculate_KA_KB(KL, KR)

        # Вычисляем вспомогательные 64-битные ключи kw1, ..., kw4, k1, ..., k24, ke1, ..., ke6
        # в зависимости от размера ключа
        self._kw, self._k, self._ke = self._calculate_help_keys(KL, KR, KA, KB, dec)

    def encode_block(self, block):
        block = int.from_bytes(block, byteorder='little')

        # Шифрование происходит по схеме Фейстеля с 18 этапами для 128 - битного ключа и 24 этапами для 192 - и
        # 256 - битных ключей. Каждые 6 этапов применяются функции FL и FLINV.

        D1 = block >> 64  # Шифруемое сообщение делится на две 64 - битные части
        D2 = block & MASK64

        D1 = D1 ^ self._kw[0] & MASK64  # Предварительное забеливание
        D2 = D2 ^ self._kw[1] & MASK64

        D2 = D2 ^ self.F(D1, self._k[0]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[1]) & MASK64
        D2 = D2 ^ self.F(D1, self._k[2]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[3]) & MASK64
        D2 = D2 ^ self.F(D1, self._k[4]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[5]) & MASK64

        D1 = self.FL(D1, self._ke[0]) & MASK64  # FL
        D2 = self.FLINV(D2, self._ke[1]) & MASK64  # FLINV

        D2 = D2 ^ self.F(D1, self._k[6]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[7]) & MASK64
        D2 = D2 ^ self.F(D1, self._k[8]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[9]) & MASK64
        D2 = D2 ^ self.F(D1, self._k[10]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[11]) & MASK64

        D1 = self.FL(D1, self._ke[2]) & MASK64  # FL
        D2 = self.FLINV(D2, self._ke[3]) & MASK64  # FLINV

        D2 = D2 ^ self.F(D1, self._k[12]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[13]) & MASK64
        D2 = D2 ^ self.F(D1, self._k[14]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[15]) & MASK64
        D2 = D2 ^ self.F(D1, self._k[16]) & MASK64
        D1 = D1 ^ self.F(D2, self._k[17]) & MASK64

        if self._key_size != 16:
            D1 = self.FL(D1, self._ke[4]) & MASK64  # FL
            D2 = self.FLINV(D2, self._ke[5]) & MASK64  # FLINV

            D2 = D2 ^ self.F(D1, self._k[18]) & MASK64
            D1 = D1 ^ self.F(D2, self._k[19]) & MASK64
            D2 = D2 ^ self.F(D1, self._k[20]) & MASK64
            D1 = D1 ^ self.F(D2, self._k[21]) & MASK64
            D2 = D2 ^ self.F(D1, self._k[22]) & MASK64
            D1 = D1 ^ self.F(D2, self._k[23]) & MASK64

        D2 = D2 ^ self._kw[2] & MASK64  # Финальное забеливание
        D1 = D1 ^ self._kw[3] & MASK64

        C = ((D2 << 64) | D1) & MASK128

        return C.to_bytes(self._key_size, byteorder='little')[:16]

    def _split_key(self, key):
        if self._key_size == 16:
            return key, 0
        elif self._key_size == 24:
            return key >> 64, (((key & MASK64) << 64) | (~(key & MASK64))) & MASK128
        return key >> 128, key & MASK128

    # Вычисляем 128-битные числа KA и KB. Переменные D1 и D2 64-битные.
    def _calculate_KA_KB(self, KL, KR):
        D1 = (KL ^ KR) >> 64
        D2 = (KL ^ KR) & MASK64
        D2 = D2 ^ self.F(D1, C1)
        D1 = D1 ^ self.F(D2, C2)
        D1 = D1 ^ (KL >> 64)
        D2 = D2 ^ (KL & MASK64)
        D2 = D2 ^ self.F(D1, C3)
        D1 = D1 ^ self.F(D2, C4)
        KA = ((D1 << 64) & MASK128) | D2
        D1 = (KA ^ KR) >> 64
        D2 = (KA ^ KR) & MASK64
        D2 = D2 ^ self.F(D1, C5)
        D1 = D1 ^ self.F(D2, C6)
        KB = ((D1 << 64) & MASK128) | D2
        return KA, KB

    def _calculate_help_keys(self, KL, KR, KA, KB, dec=False):
        if self._key_size == 16:
            kw = [0] * 4
            k = [0] * 18
            ke = [0] * 4

            kw[0] = self.shift(KL, 0, 128) >> 64
            kw[1] = self.shift(KL, 0, 128) & MASK64
            k[0] = self.shift(KA, 0, 128) >> 64
            k[1] = self.shift(KA, 0, 128) & MASK64
            k[2] = self.shift(KL, 15, 128) >> 64
            k[3] = self.shift(KL, 15, 128) & MASK64
            k[4] = self.shift(KA, 15, 128) >> 64
            k[5] = self.shift(KA, 15, 128) & MASK64
            ke[0] = self.shift(KA, 30, 128) >> 64
            ke[1] = self.shift(KA, 30, 128) & MASK64
            k[6] = self.shift(KL, 45, 128) >> 64
            k[7] = self.shift(KL, 45, 128) & MASK64
            k[8] = self.shift(KA, 45, 128) >> 64
            k[9] = self.shift(KL, 60, 128) & MASK64
            k[10] = self.shift(KA, 60, 128) >> 64
            k[11] = self.shift(KA, 60, 128) & MASK64
            ke[2] = self.shift(KL, 77, 128) >> 64
            ke[3] = self.shift(KL, 77, 128) & MASK64
            k[12] = self.shift(KL, 94, 128) >> 64
            k[13] = self.shift(KL, 94, 128) & MASK64
            k[14] = self.shift(KA, 94, 128) >> 64
            k[15] = self.shift(KA, 94, 128) & MASK64
            k[16] = self.shift(KL, 111, 128) >> 64
            k[17] = self.shift(KL, 111, 128) & MASK64
            kw[2] = self.shift(KA, 111, 128) >> 64
            kw[3] = self.shift(KA, 111, 128) & MASK64
            if dec:
                # swap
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

            kw[0] = self.shift(KL, 0, 128) >> 64
            kw[1] = self.shift(KL, 0, 128) & MASK64
            k[0] = self.shift(KB, 0, 128) >> 64
            k[1] = self.shift(KB, 0, 128) & MASK64
            k[2] = self.shift(KR, 15, 128) >> 64
            k[3] = self.shift(KR, 15, 128) & MASK64
            k[4] = self.shift(KA, 15, 128) >> 64
            k[5] = self.shift(KA, 15, 128) & MASK64
            ke[0] = self.shift(KR, 30, 128) >> 64
            ke[1] = self.shift(KR, 30, 128) & MASK64
            k[6] = self.shift(KB, 30, 128) >> 64
            k[7] = self.shift(KB, 30, 128) & MASK64
            k[8] = self.shift(KL, 45, 128) >> 64
            k[9] = self.shift(KL, 45, 128) & MASK64
            k[10] = self.shift(KA, 45, 128) >> 64
            k[11] = self.shift(KA, 45, 128) & MASK64
            ke[2] = self.shift(KL, 60, 128) >> 64
            ke[3] = self.shift(KL, 60, 128) & MASK64
            k[12] = self.shift(KR, 60, 128) >> 64
            k[13] = self.shift(KR, 60, 128) & MASK64
            k[14] = self.shift(KB, 60, 128) >> 64
            k[15] = self.shift(KB, 60, 128) & MASK64
            k[16] = self.shift(KL, 77, 128) >> 64
            k[17] = self.shift(KL, 77, 128) & MASK64
            ke[4] = self.shift(KA, 77, 128) >> 64
            ke[5] = self.shift(KA, 77, 128) & MASK64
            k[18] = self.shift(KR, 94, 128) >> 64
            k[19] = self.shift(KR, 94, 128) & MASK64
            k[20] = self.shift(KA, 94, 128) >> 64
            k[21] = self.shift(KA, 94, 128) & MASK64
            k[22] = self.shift(KL, 111, 128) >> 64
            k[23] = self.shift(KL, 111, 128) & MASK64
            kw[2] = self.shift(KB, 111, 128) >> 64
            kw[3] = self.shift(KB, 111, 128) & MASK64
            if dec:
                # swap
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

    def shift(self, num, shift, num_size):
        shift %= num_size
        return ((num << shift) | (num >> (num_size - shift))) & ((1 << num_size) - 1)

    # Вспомогательные функции
    def F(self, F_IN, KE):
        """
        Функция F использует 16 8 - битных переменных t1, ..., t8, y1, ..., y8 и 1 64 - битную переменную.
        :param F_IN: данные (64 бит)
        :param KE: ключ (64 бит)
        :return: 64-битное число
        """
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
        t2 = self.shift(SBOX1[t2], 1, 8) & MASK8
        t3 = self.shift(SBOX1[t3], 7, 8) & MASK8
        t4 = SBOX1[self.shift(t4, 1, 8)] & MASK8
        t5 = self.shift(SBOX1[t5], 1, 8) & MASK8
        t6 = self.shift(SBOX1[t6], 7, 8) & MASK8
        t7 = SBOX1[self.shift(t7, 1, 8)] & MASK8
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

    def FL(self, FL_IN, KE):
        """
        Функция FL использует 4 32 - битные переменные x1, x2, k1, k2.
        :param FL_IN: данные (64 бит)
        :param KE: ключ (64 бит)
        :return: 64-битное число
        """
        x1 = FL_IN >> 32
        x2 = FL_IN & MASK32
        k1 = KE >> 32
        k2 = KE & MASK32
        x2 = x2 ^ self.shift(x1 & k1, 1, 32)
        x1 = x1 ^ (x2 | k2)
        FL_OUT = (x1 << 32) | x2

        return FL_OUT

    def FLINV(self, FLINV_IN, KE):
        """
        Функция FLINV - обратная к FL
        """
        y1 = FLINV_IN >> 32
        y2 = FLINV_IN & MASK32
        k1 = KE >> 32
        k2 = KE & MASK32
        y1 = y1 ^ (y2 | k2)
        y2 = y2 ^ self.shift(y1 & k1, 1, 32)
        FLINV_OUT = (y1 << 32) | y2

        return FLINV_OUT


def xor_bytes(a, b, size):
    return (int.from_bytes(a, byteorder='little') ^ int.from_bytes(b, byteorder='little')) \
        .to_bytes(size, byteorder='little')


class ECB:
    def __init__(self, camellia):
        self.camellia = camellia
        self.bs = 16

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]

        for block in blocks:
            yield self.camellia.encode_block(block)

    def decode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]

        for block in blocks:
            yield self.camellia.encode_block(block)


class CBC:
    def __init__(self, camellia, c0):
        self.camellia = camellia
        self.c0 = c0
        self.bs = 16

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            prev = self.camellia.encode_block(xor_bytes(block, prev, self.bs))
            yield prev

    def decode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            yield xor_bytes(self.camellia.encode_block(block), prev, self.bs)
            prev = block


class OFB:
    def __init__(self, camellia, c0):
        self.camellia = camellia
        self.c0 = c0
        self.bs = 16

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            prev = self.camellia.encode_block(prev)
            yield xor_bytes(prev, block, self.bs)

    def decode(self, b_arr):
        return self.encode(b_arr)


class CFB:
    def __init__(self, camellia, c0):
        self.camellia = camellia
        self.c0 = c0
        self.bs = 16

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            prev = xor_bytes(self.camellia.encode_block(prev), block, self.bs)
            yield prev

    def decode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            yield xor_bytes(self.camellia.encode_block(prev), block, self.bs)
            prev = block


class PCBC:
    """
    Режим PCBC (Propagating Cipher Block Chaining)
    """
    def __init__(self, camellia, c0):
        self.camellia = camellia
        self.c0 = c0
        self.bs = 16

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            # XOR входного блока с предыдущим шифротекстом
            xored = xor_bytes(block, prev, self.bs)
            # Шифрование результата
            encrypted = self.camellia.encode_block(xored)
            # Обновление предыдущего значения (XOR исходного блока и шифротекста)
            prev = xor_bytes(block, encrypted, self.bs)
            yield encrypted

    def decode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            # Дешифрование текущего блока
            decrypted = self.camellia.encode_block(block)
            # XOR результата с предыдущим шифротекстом
            plaintext = xor_bytes(decrypted, prev, self.bs)
            # Обновление предыдущего значения (XOR исходного блока и расшифрованного блока)
            prev = xor_bytes(plaintext, block, self.bs)
            yield plaintext


class CTR:
    """
    Режим CTR (Counter)
    """
    def __init__(self, camellia, nonce):
        self.camellia = camellia
        self.nonce = nonce
        self.bs = 16

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        counter = 0

        for block in blocks:
            # Формирование блока счетчика (nonce + counter)
            counter_block = (int.from_bytes(self.nonce, byteorder='little') + counter) % (1 << 128)
            counter_bytes = counter_block.to_bytes(self.bs, byteorder='little')
            
            # Шифрование блока счетчика
            encrypted_counter = self.camellia.encode_block(counter_bytes)
            
            # XOR с открытым текстом
            yield xor_bytes(encrypted_counter, block, self.bs)
            counter += 1

    def decode(self, b_arr):
        # В режиме CTR шифрование и дешифрование идентичны
        return self.encode(b_arr)


class RandomDelta:
    """
    Режим Random Delta
    Этот режим похож на OFB, но с дополнительным случайным изменением для каждого блока
    """
    def __init__(self, camellia, c0, delta_function=None):
        self.camellia = camellia
        self.c0 = c0
        self.bs = 16
        
        # Если функция изменения не задана, используем простую функцию увеличения на 1
        if delta_function is None:
            self.delta_function = lambda x: ((int.from_bytes(x, byteorder='little') + 1) % (1 << 128)).to_bytes(self.bs, byteorder='little')
        else:
            self.delta_function = delta_function

    def encode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            # Шифрование предыдущего блока
            encrypted = self.camellia.encode_block(prev)
            # XOR с открытым текстом
            result = xor_bytes(encrypted, block, self.bs)
            # Применение дельта-функции для следующего блока
            prev = self.delta_function(encrypted)
            yield result

    def decode(self, b_arr):
        blocks = [b_arr[i: i + self.bs] for i in range(0, len(b_arr), self.bs)]
        prev = self.c0

        for block in blocks:
            # Шифрование предыдущего блока
            encrypted = self.camellia.encode_block(prev)
            # XOR с зашифрованным текстом
            result = xor_bytes(encrypted, block, self.bs)
            # Применение дельта-функции для следующего блока
            prev = self.delta_function(encrypted)
            yield result
import os
import time

def generate_random_bytes(length):
    """Генерация случайных байтов заданной длины"""
    return os.urandom(length)

def bytes_to_hex(data):
    """Преобразование байтов в шестнадцатеричную строку для отображения"""
    return data.hex()

def hex_to_bytes(hex_str):
    """Преобразование шестнадцатеричной строки в байты"""
    return bytes.fromhex(hex_str)

def test_encryption_decryption_ecb(key_size=16):
    """Тестирование шифрования и дешифрования в режиме ECB"""
    print(f"\n=== Тестирование ECB с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа и блока данных
    key = generate_random_bytes(key_size)
    # Генерируем блок, кратный размеру блока (16 байт)
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Шифрование
    cipher = Camellia(key)
    ecb_enc = ECB(cipher)
    encrypted = b''.join(list(ecb_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование
    cipher_dec = Camellia(key, dec=True)
    ecb_dec = ECB(cipher_dec)
    decrypted = b''.join(list(ecb_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")

def test_encryption_decryption_cbc(key_size=16):
    """Тестирование шифрования и дешифрования в режиме CBC"""
    print(f"\n=== Тестирование CBC с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа, IV и блока данных
    key = generate_random_bytes(key_size)
    iv = generate_random_bytes(16)  # Вектор инициализации
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"IV: {bytes_to_hex(iv)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Шифрование
    cipher = Camellia(key)
    cbc_enc = CBC(cipher, iv)
    encrypted = b''.join(list(cbc_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование
    cipher_dec = Camellia(key, dec=True)
    cbc_dec = CBC(cipher_dec, iv)
    decrypted = b''.join(list(cbc_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")

def test_encryption_decryption_ofb(key_size=16):
    """Тестирование шифрования и дешифрования в режиме OFB"""
    print(f"\n=== Тестирование OFB с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа, IV и блока данных
    key = generate_random_bytes(key_size)
    iv = generate_random_bytes(16)  # Вектор инициализации
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"IV: {bytes_to_hex(iv)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Шифрование
    cipher = Camellia(key)
    ofb_enc = OFB(cipher, iv)
    encrypted = b''.join(list(ofb_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование (в OFB шифрование и дешифрование идентичны)
    ofb_dec = OFB(cipher, iv)  # Используем тот же объект шифрования
    decrypted = b''.join(list(ofb_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")

def test_encryption_decryption_cfb(key_size=16):
    """Тестирование шифрования и дешифрования в режиме CFB"""
    print(f"\n=== Тестирование CFB с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа, IV и блока данных
    key = generate_random_bytes(key_size)
    iv = generate_random_bytes(16)  # Вектор инициализации
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"IV: {bytes_to_hex(iv)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Шифрование
    cipher = Camellia(key)
    cfb_enc = CFB(cipher, iv)
    encrypted = b''.join(list(cfb_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование
    cfb_dec = CFB(cipher, iv)  # Используем тот же объект шифрования
    decrypted = b''.join(list(cfb_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")

def test_encryption_decryption_pcbc(key_size=16):
    """Тестирование шифрования и дешифрования в режиме PCBC"""
    print(f"\n=== Тестирование PCBC с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа, IV и блока данных
    key = generate_random_bytes(key_size)
    iv = generate_random_bytes(16)  # Вектор инициализации
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"IV: {bytes_to_hex(iv)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Шифрование
    cipher = Camellia(key)
    pcbc_enc = PCBC(cipher, iv)
    encrypted = b''.join(list(pcbc_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование
    cipher_dec = Camellia(key, dec=True)
    pcbc_dec = PCBC(cipher_dec, iv)
    decrypted = b''.join(list(pcbc_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")


def test_encryption_decryption_ctr(key_size=16):
    """Тестирование шифрования и дешифрования в режиме CTR"""
    print(f"\n=== Тестирование CTR с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа, nonce и блока данных
    key = generate_random_bytes(key_size)
    nonce = generate_random_bytes(16)  # Nonce (часть счетчика)
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"Nonce: {bytes_to_hex(nonce)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Шифрование
    cipher = Camellia(key)
    ctr_enc = CTR(cipher, nonce)
    encrypted = b''.join(list(ctr_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование (в CTR шифрование и дешифрование идентичны)
    ctr_dec = CTR(cipher, nonce)  # Используем тот же объект шифрования
    decrypted = b''.join(list(ctr_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")


def test_encryption_decryption_random_delta(key_size=16):
    """Тестирование шифрования и дешифрования в режиме Random Delta"""
    print(f"\n=== Тестирование Random Delta с {key_size*8}-битным ключом ===")
    
    # Генерация случайного ключа, IV и блока данных
    key = generate_random_bytes(key_size)
    iv = generate_random_bytes(16)  # Вектор инициализации
    data = generate_random_bytes(32)  # 2 блока
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"IV: {bytes_to_hex(iv)}")
    print(f"Исходные данные: {bytes_to_hex(data)}")
    
    # Определение функции дельта
    def simple_delta(x):
        """Простая дельта-функция: увеличение на 1"""
        return ((int.from_bytes(x, byteorder='little') + 1) % (1 << 128)).to_bytes(16, byteorder='little')
    
    # Шифрование
    cipher = Camellia(key)
    rd_enc = RandomDelta(cipher, iv, simple_delta)
    encrypted = b''.join(list(rd_enc.encode(data)))
    print(f"Зашифрованные данные: {bytes_to_hex(encrypted)}")
    
    # Дешифрование
    rd_dec = RandomDelta(cipher, iv, simple_delta)  # Используем тот же объект шифрования
    decrypted = b''.join(list(rd_dec.decode(encrypted)))
    print(f"Расшифрованные данные: {bytes_to_hex(decrypted)}")
    
    # Проверка
    if data == decrypted:
        print("Тест пройден: Данные успешно зашифрованы и расшифрованы!")
    else:
        print("Тест не пройден: Расшифрованные данные не совпадают с исходными!")


def run_all_tests():
    """Запуск всех тестов для всех режимов шифрования"""
    print("\n=== Тестирование всех режимов шифрования Camellia ===")
    
    
    # Тестирование новых режимов
    test_encryption_decryption_ecb(16)
    test_encryption_decryption_cbc(16)
    test_encryption_decryption_ofb(16)
    test_encryption_decryption_cfb(16)
    test_encryption_decryption_pcbc(16)  # 128 бит
    test_encryption_decryption_ctr(16)  # 128 бит
    test_encryption_decryption_random_delta(16)  # 128 бит
    
    # Тестирование с разными размерами ключей
    test_encryption_decryption_ecb(24)
    test_encryption_decryption_cbc(24)
    test_encryption_decryption_ofb(24)
    test_encryption_decryption_cfb(24)
    test_encryption_decryption_pcbc(24)  # 192 бит
    test_encryption_decryption_ctr(24)  # 192 бит
    test_encryption_decryption_random_delta(24)  # 192 бит
    
    test_encryption_decryption_ecb(32)
    test_encryption_decryption_cbc(32)
    test_encryption_decryption_ofb(32)
    test_encryption_decryption_cfb(32)
    test_encryption_decryption_pcbc(32)  # 256 бит
    test_encryption_decryption_ctr(32)  # 256 бит
    test_encryption_decryption_random_delta(32)  # 256 бит

if __name__ == "__main__":
    run_all_tests()

import os

class PaddingModes:
    """
    Класс для реализации различных режимов набивки (padding)
    """
    @staticmethod
    def zeros_padding(data, block_size):
        """
        Режим набивки Zeros: добавляет нули в конец данных до кратности block_size
        
        Args:
            data (bytes): Входные данные
            block_size (int): Размер блока в байтах
            
        Returns:
            bytes: Дополненные данные
        """
        padding_length = block_size - (len(data) % block_size)
        if padding_length == block_size:
            return data
        return data + bytes([0] * padding_length)
    
    @staticmethod
    def zeros_unpadding(data):
        """
        Удаление набивки Zeros
        
        Args:
            data (bytes): Данные с набивкой
            
        Returns:
            bytes: Данные без набивки
        """
        # Для Zeros padding неточное определение конца данных,
        # так как могут быть настоящие нули в конце данных
        # Поэтому часто требуется знать исходную длину данных
        # Здесь мы просто удаляем нули с конца
        i = len(data) - 1
        while i >= 0 and data[i] == 0:
            i -= 1
        return data[:i+1]
    
    @staticmethod
    def ansi_x923_padding(data, block_size):
        """
        Режим набивки ANSI X.923: добавляет нули, а последний байт - длина набивки
        
        Args:
            data (bytes): Входные данные
            block_size (int): Размер блока в байтах
            
        Returns:
            bytes: Дополненные данные
        """
        padding_length = block_size - (len(data) % block_size)
        if padding_length == 0:
            padding_length = block_size
        return data + bytes([0] * (padding_length - 1)) + bytes([padding_length])
    
    @staticmethod
    def ansi_x923_unpadding(data):
        """
        Удаление набивки ANSI X.923
        
        Args:
            data (bytes): Данные с набивкой
            
        Returns:
            bytes: Данные без набивки
        """
        padding_length = data[-1]
        return data[:-padding_length]
    
    @staticmethod
    def pkcs7_padding(data, block_size):
        """
        Режим набивки PKCS7: добавляет байты, равные длине набивки
        
        Args:
            data (bytes): Входные данные
            block_size (int): Размер блока в байтах
            
        Returns:
            bytes: Дополненные данные
        """
        padding_length = block_size - (len(data) % block_size)
        if padding_length == 0:
            padding_length = block_size
        return data + bytes([padding_length] * padding_length)
    
    @staticmethod
    def pkcs7_unpadding(data):
        """
        Удаление набивки PKCS7
        
        Args:
            data (bytes): Данные с набивкой
            
        Returns:
            bytes: Данные без набивки
        """
        padding_length = data[-1]
        # Проверка корректности набивки (все байты набивки должны быть равны)
        for i in range(1, padding_length + 1):
            if data[-i] != padding_length:
                raise ValueError("Invalid PKCS7 padding")
        return data[:-padding_length]
    
    @staticmethod
    def iso_10126_padding(data, block_size):
        """
        Режим набивки ISO 10126: добавляет случайные байты, последний байт - длина набивки
        
        Args:
            data (bytes): Входные данные
            block_size (int): Размер блока в байтах
            
        Returns:
            bytes: Дополненные данные
        """
        padding_length = block_size - (len(data) % block_size)
        if padding_length == 0:
            padding_length = block_size
        random_padding = os.urandom(padding_length - 1)
        return data + random_padding + bytes([padding_length])
    
    @staticmethod
    def iso_10126_unpadding(data):
        """
        Удаление набивки ISO 10126
        
        Args:
            data (bytes): Данные с набивкой
            
        Returns:
            bytes: Данные без набивки
        """
        padding_length = data[-1]
        return data[:-padding_length]

# Интеграция с существующими режимами шифрования
class PaddedModeMixin:
    """
    Миксин для добавления поддержки набивки (padding) к режимам шифрования
    """
    def __init__(self, padding_mode=None):
        """
        Инициализация с выбранным режимом набивки
        
        Args:
            padding_mode (str): Режим набивки ("zeros", "ansi_x923", "pkcs7", "iso_10126")
        """
        self.padding_mode = padding_mode
        self.padding_handlers = {
            "zeros": (PaddingModes.zeros_padding, PaddingModes.zeros_unpadding),
            "ansi_x923": (PaddingModes.ansi_x923_padding, PaddingModes.ansi_x923_unpadding),
            "pkcs7": (PaddingModes.pkcs7_padding, PaddingModes.pkcs7_unpadding),
            "iso_10126": (PaddingModes.iso_10126_padding, PaddingModes.iso_10126_unpadding)
        }

    def _pad_data(self, data):
        """
        Применение набивки к данным
        """
        if self.padding_mode is None:
            return data
        
        padding_func, _ = self.padding_handlers.get(self.padding_mode, (None, None))
        if padding_func is None:
            raise ValueError(f"Unsupported padding mode: {self.padding_mode}")
        
        return padding_func(data, self.bs)
    
    def _unpad_data(self, data):
        """
        Удаление набивки из данных
        """
        if self.padding_mode is None:
            return data
        
        _, unpadding_func = self.padding_handlers.get(self.padding_mode, (None, None))
        if unpadding_func is None:
            raise ValueError(f"Unsupported padding mode: {self.padding_mode}")
        
        return unpadding_func(data)


# Обновленные классы режимов шифрования с поддержкой набивки
class PaddedECB(ECB, PaddedModeMixin):
    def __init__(self, camellia, padding_mode=None):
        ECB.__init__(self, camellia)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


class PaddedCBC(CBC, PaddedModeMixin):
    def __init__(self, camellia, c0, padding_mode=None):
        CBC.__init__(self, camellia, c0)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


class PaddedOFB(OFB, PaddedModeMixin):
    def __init__(self, camellia, c0, padding_mode=None):
        OFB.__init__(self, camellia, c0)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


class PaddedCFB(CFB, PaddedModeMixin):
    def __init__(self, camellia, c0, padding_mode=None):
        CFB.__init__(self, camellia, c0)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


class PaddedPCBC(PCBC, PaddedModeMixin):
    def __init__(self, camellia, c0, padding_mode=None):
        PCBC.__init__(self, camellia, c0)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


class PaddedCTR(CTR, PaddedModeMixin):
    def __init__(self, camellia, nonce, padding_mode=None):
        CTR.__init__(self, camellia, nonce)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


class PaddedRandomDelta(RandomDelta, PaddedModeMixin):
    def __init__(self, camellia, c0, delta_function=None, padding_mode=None):
        RandomDelta.__init__(self, camellia, c0, delta_function)
        PaddedModeMixin.__init__(self, padding_mode)
    
    def encode(self, b_arr):
        # Применяем набивку к данным
        padded_data = self._pad_data(b_arr)
        # Используем реализацию шифрования из родительского класса
        encrypted = b''.join(list(super().encode(padded_data)))
        return encrypted
    
    def decode(self, b_arr):
        # Используем реализацию дешифрования из родительского класса
        decrypted = b''.join(list(super().decode(b_arr)))
        # Удаляем набивку
        return self._unpad_data(decrypted)


# Тесты для режимов набивки
def test_padding_modes():
    """Тестирование различных режимов набивки"""
    print("\n=== Тестирование режимов набивки ===")
    
    # Тестовые данные
    test_data = b'This is a test string'  # 21 байт
    block_size = 16  # Размер блока в байтах
    
    print(f"Исходные данные ({len(test_data)} байт): {test_data}")
    
    # Тестирование Zeros padding
    zeros_padded = PaddingModes.zeros_padding(test_data, block_size)
    print(f"Zeros padding ({len(zeros_padded)} байт): {zeros_padded}")
    zeros_unpadded = PaddingModes.zeros_unpadding(zeros_padded)
    print(f"После удаления Zeros padding ({len(zeros_unpadded)} байт): {zeros_unpadded}")
    print(f"Корректно: {zeros_unpadded == test_data}")
    
    # Тестирование ANSI X.923 padding
    ansi_padded = PaddingModes.ansi_x923_padding(test_data, block_size)
    print(f"ANSI X.923 padding ({len(ansi_padded)} байт): {ansi_padded}")
    ansi_unpadded = PaddingModes.ansi_x923_unpadding(ansi_padded)
    print(f"После удаления ANSI X.923 padding ({len(ansi_unpadded)} байт): {ansi_unpadded}")
    print(f"Корректно: {ansi_unpadded == test_data}")
    
    # Тестирование PKCS7 padding
    pkcs7_padded = PaddingModes.pkcs7_padding(test_data, block_size)
    print(f"PKCS7 padding ({len(pkcs7_padded)} байт): {pkcs7_padded}")
    pkcs7_unpadded = PaddingModes.pkcs7_unpadding(pkcs7_padded)
    print(f"После удаления PKCS7 padding ({len(pkcs7_unpadded)} байт): {pkcs7_unpadded}")
    print(f"Корректно: {pkcs7_unpadded == test_data}")
    
    # Тестирование ISO 10126 padding
    iso_padded = PaddingModes.iso_10126_padding(test_data, block_size)
    print(f"ISO 10126 padding ({len(iso_padded)} байт): {iso_padded}")
    iso_unpadded = PaddingModes.iso_10126_unpadding(iso_padded)
    print(f"После удаления ISO 10126 padding ({len(iso_unpadded)} байт): {iso_unpadded}")
    print(f"Корректно: {iso_unpadded == test_data}")
    
    
def test_padded_encryption_ecb():
    """Тестирование шифрования ECB с различными режимами набивки"""
    print("\n=== Тестирование шифрования ECB с различными режимами набивки ===")
    
    # Генерация случайного ключа и данных
    key = generate_random_bytes(16)  # 128-битный ключ
    data = b'This is a test string that is not a multiple of the block size'  # 59 байт
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"Исходные данные ({len(data)} байт): {data}")
    
    # Создание шифратора Camellia
    cipher = Camellia(key)
    
    # Тестирование с разными режимами набивки
    padding_modes = ["zeros", "ansi_x923", "pkcs7", "iso_10126"]
    
    for mode in padding_modes:
        print(f"\nИспользуем режим набивки: {mode}")
        
        # Создание экземпляра ECB с набивкой
        ecb = PaddedECB(cipher, padding_mode=mode)
        
        # Шифрование
        encrypted = ecb.encode(data)
        print(f"Зашифрованные данные ({len(encrypted)} байт): {bytes_to_hex(encrypted)}")
        
        # Дешифрование
        cipher_dec = Camellia(key, dec=True)
        ecb_dec = PaddedECB(cipher_dec, padding_mode=mode)
        decrypted = ecb_dec.decode(encrypted)
        print(f"Расшифрованные данные ({len(decrypted)} байт): {decrypted}")
        
        # Проверка
        if data == decrypted:
            print(f"Тест для {mode} пройден: Данные успешно зашифрованы и расшифрованы!")
        else:
            print(f"Тест для {mode} не пройден: Расшифрованные данные не совпадают с исходными!")


def test_padded_encryption_cbc():
    """Тестирование шифрования CBC с различными режимами набивки"""
    print("\n=== Тестирование шифрования CBC с различными режимами набивки ===")
    
    # Генерация случайного ключа, IV и данных
    key = generate_random_bytes(16)  # 128-битный ключ
    iv = generate_random_bytes(16)   # Вектор инициализации
    data = b'This is a test string that is not a multiple of the block size'  # 59 байт
    
    print(f"Ключ: {bytes_to_hex(key)}")
    print(f"IV: {bytes_to_hex(iv)}")
    print(f"Исходные данные ({len(data)} байт): {data}")
    
    # Создание шифратора Camellia
    cipher = Camellia(key)
    
    # Тестирование с разными режимами набивки
    padding_modes = ["zeros", "ansi_x923", "pkcs7", "iso_10126"]
    
    for mode in padding_modes:
        print(f"\nИспользуем режим набивки: {mode}")
        
        # Создание экземпляра CBC с набивкой
        cbc = PaddedCBC(cipher, iv, padding_mode=mode)
        
        # Шифрование
        encrypted = cbc.encode(data)
        print(f"Зашифрованные данные ({len(encrypted)} байт): {bytes_to_hex(encrypted)}")
        
        # Дешифрование
        cipher_dec = Camellia(key, dec=True)
        cbc_dec = PaddedCBC(cipher_dec, iv, padding_mode=mode)
        decrypted = cbc_dec.decode(encrypted)
        print(f"Расшифрованные данные ({len(decrypted)} байт): {decrypted}")
        
        # Проверка
        if data == decrypted:
            print(f"Тест для {mode} пройден: Данные успешно зашифрованы и расшифрованы!")
        else:
            print(f"Тест для {mode} не пройден: Расшифрованные данные не совпадают с исходными!")


def run_padding_tests():
    """Запуск всех тестов для режимов набивки"""
    print("\n=== Тестирование режимов набивки для Camellia ===")
    
    # Тестирование режимов набивки
    test_padding_modes()
    
    # Тестирование шифрования с набивкой
    test_padded_encryption_ecb()
    test_padded_encryption_cbc()
    
    # Можно добавить тесты для других режимов шифрования с набивкой


if __name__ == "__main__":
    run_padding_tests()