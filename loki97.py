"""
LOKI97 — блочный шифр (сбалансированная сеть Файстеля, 16 раундов, блок 128 бит, ключ 128/192/256 бит).
Самостоятельная реализация на чистом Python по спецификации авторов (L. Brown, J. Pieprzyk, 1998).
Использует только стандартные средства языка, готовые криптографические библиотеки не применяются.

Проверка корректности: шифр совпадает с официальным тест-вектором спецификации
(ключ 000102...1F, открытый текст 000102...0F -> 75080E359F10FE640144B35C57128DAD)
и с контрольными значениями подключей SK[0]..SK[4] (см. OFFICIAL_VECTOR и self_test()).
"""
import os

MASK = (1 << 64) - 1
DELTA = 0x9E3779B97F4A7C15          # (sqrt(5) - 1) * 2^63 — «золотое сечение»

# Официальный тест-вектор из спецификации LOKI97 (ключ 256 бит)
OFFICIAL_VECTOR = {
    "key": bytes(range(32)).hex().upper(),                      # 000102...1F
    "plaintext": bytes(range(16)).hex().upper(),                # 000102...0F
    "ciphertext": "75080E359F10FE640144B35C57128DAD",
    "subkeys": ["ECB82110452BF90A", "592CD965E4168E33", "1A8E5818A655138C",
                "86E3263EBBBF339C", "AD6DFD04A887509B"],       # SK[0]..SK[4]
}


# ---------- S-блоки: возведение в куб в поле Галуа GF(2^n) ----------
def _gf_mul(a, b, poly, top):
    """Умножение в GF(2^n): top = 2^n, poly — неприводимый многочлен."""
    p = 0
    while b:
        if b & 1:
            p ^= a
        b >>= 1
        a <<= 1
        if a >= top:
            a ^= poly
    return p


def _sbox(i, xor_mask, poly, top):
    b = i ^ xor_mask                 # инверсия входа
    if b == 0:
        return 0
    r = _gf_mul(_gf_mul(b, b, poly, top), b, poly, top)   # b^3
    return r & 0xFF                  # результат усекается до 8 бит


S1 = [_sbox(i, 0x1FFF, 0x2911, 1 << 13) for i in range(1 << 13)]   # 13 бит -> 8 бит
S2 = [_sbox(i, 0x07FF, 0x0AA7, 1 << 11) for i in range(1 << 11)]   # 11 бит -> 8 бит

SA = [S1, S2, S1, S2, S2, S1, S2, S1]          # первый слой S-блоков
SB = [S2, S2, S1, S1, S2, S2, S1, S1]          # второй слой S-блоков
SB_KEYBITS = [3, 3, 5, 5, 3, 3, 5, 5]          # ключевые биты на каждый S-блок (всего 32)

# Функция расширения E: 64 бита -> 96 бит, (старший бит окна, ширина)
E_WINDOWS = [(4, 13), (58, 11), (52, 13), (42, 11), (34, 11), (28, 13), (18, 11), (12, 13)]


def _perm_p(x):
    """P: вход бит (63 - 8c - j) -> выход бит (56 - 8j + c). 63->56, 62->48, ... 55->57 ..."""
    out = 0
    for c in range(8):
        for j in range(8):
            out |= ((x >> (63 - 8 * c - j)) & 1) << (56 - 8 * j + c)
    return out


# P — фиксированная перестановка, поэтому заранее считаем таблицы по байтам
_P_TABLE = [[_perm_p(v << (8 * (7 - k))) for v in range(256)] for k in range(8)]


def P(x):
    r = 0
    for k in range(8):
        r |= _P_TABLE[k][(x >> (8 * (7 - k))) & 0xFF]
    return r


def f(a, b):
    """Раундовая функция f(A,B) = Sb(P(Sa(E(KP(A,B)))), B). A, B — 64-битные."""
    # KP: ключевая перестановка — МЛАДШИЕ 32 бита B решают, меняются ли биты половин A
    al, ar = a >> 32, a & 0xFFFFFFFF
    k = b & 0xFFFFFFFF
    left = (al & ~k & 0xFFFFFFFF) | (ar & k)
    right = (ar & ~k & 0xFFFFFFFF) | (al & k)
    x = (left << 32) | right
    # E + Sa: 8 перекрывающихся окон (13 или 11 бит) -> 8 байт
    x2 = (x << 64) | x                       # удвоенное слово, чтобы окна могли «заворачиваться» через бит 0
    g = 0
    for j, (top, width) in enumerate(E_WINDOWS):
        lo = (top - width + 1) % 64
        g = (g << 8) | SA[j][(x2 >> lo) & ((1 << width) - 1)]
    # P: диффузия
    h = P(g)
    # Sb: на вход каждого S-блока — 8 бит данных + «чистые» ключевые биты (из СТАРШИХ 32 бит B)
    kb = b >> 32                        # Sb берёт ключевые биты из СТАРШИХ 32 бит B
    out, pos = 0, 32
    for j in range(8):
        w = SB_KEYBITS[j]
        pos -= w
        kbits = (kb >> pos) & ((1 << w) - 1)
        byte = (h >> (56 - 8 * j)) & 0xFF
        out = (out << 8) | SB[j][(kbits << 8) | byte]
    return out


class LOKI97:
    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("Ключ должен быть 16, 24 или 32 байта")
        w = [int.from_bytes(key[i:i + 8], "big") for i in range(0, len(key), 8)]
        # инициализация [K4|K3|K2|K1] по размеру ключа
        if len(w) == 2:      # 128 бит: [Ka|Kb|f(Kb,Ka)|f(Ka,Kb)]
            w += [f(w[1], w[0]), f(w[0], w[1])]
        elif len(w) == 3:    # 192 бита: [Ka|Kb|Kc|f(Ka,Kb)]
            w += [f(w[0], w[1])]
        k4, k3, k2, k1 = w
        # ключевое расписание: 48 раундов несбалансированной сети Файстеля
        self.sk = []
        for i in range(1, 49):
            s = k4 ^ f((k1 + k3 + DELTA * i) & MASK, k2)
            self.sk.append(s)
            k4, k3, k2, k1 = k3, k2, k1, s

    def encrypt_block(self, block: bytes) -> bytes:
        assert len(block) == 16
        L = int.from_bytes(block[:8], "big")
        R = int.from_bytes(block[8:], "big")
        sk = self.sk
        for i in range(16):
            a = (R + sk[3 * i]) & MASK                       # R_{i-1} + SK_{3i-2}
            new_l = (a + sk[3 * i + 2]) & MASK               # L_i = a + SK_{3i}
            new_r = L ^ f(a, sk[3 * i + 1])                  # R_i = L_{i-1} xor f(a, SK_{3i-1})
            L, R = new_l, new_r
        return R.to_bytes(8, "big") + L.to_bytes(8, "big")  # шифртекст = [R16 | L16]

    def decrypt_block(self, block: bytes) -> bytes:
        assert len(block) == 16
        R = int.from_bytes(block[:8], "big")
        L = int.from_bytes(block[8:], "big")
        sk = self.sk
        for i in range(15, -1, -1):                          # раунды в обратном порядке
            t = (L - sk[3 * i + 2]) & MASK                   # t = L_i - SK_{3i}
            prev_r = (t - sk[3 * i]) & MASK                  # R_{i-1} = t - SK_{3i-2}
            prev_l = R ^ f(t, sk[3 * i + 1])                 # L_{i-1} = R_i xor f(t, SK_{3i-1})
            L, R = prev_l, prev_r
        return L.to_bytes(8, "big") + R.to_bytes(8, "big")


# ---------- режим ECB + дополнение PKCS#7 (для текста произвольной длины) ----------
def _pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def _unpad(data):
    n = data[-1]
    if not 1 <= n <= 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("Неверное дополнение (неправильный ключ?)")
    return data[:-n]


def encrypt(key: bytes, data: bytes) -> bytes:
    c = LOKI97(key)
    data = _pad(data)
    return b"".join(c.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))


def decrypt(key: bytes, data: bytes) -> bytes:
    c = LOKI97(key)
    return _unpad(b"".join(c.decrypt_block(data[i:i + 16]) for i in range(0, len(data), 16)))


# ---------- тесты ----------
def _bits_diff(a, b):
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def check_official_vector(verbose=True):
    """Сверка с официальным тест-вектором: подключи SK[0..4] и шифртекст."""
    v = OFFICIAL_VECTOR
    c = LOKI97(bytes.fromhex(v["key"]))
    sk = [f"{x:016X}" for x in c.sk[:5]]
    ct = c.encrypt_block(bytes.fromhex(v["plaintext"])).hex().upper()
    pt = c.decrypt_block(bytes.fromhex(ct)).hex().upper()
    ok = sk == v["subkeys"] and ct == v["ciphertext"] and pt == v["plaintext"]
    if verbose:
        print("  ключ        :", v["key"])
        print("  открытый    :", v["plaintext"])
        print("  ожидаемый   :", v["ciphertext"])
        print("  полученный  :", ct)
        for i in range(5):
            print(f"  SK[{i}] ожид. {v['subkeys'][i]}  получ. {sk[i]}  {'OK' if sk[i] == v['subkeys'][i] else 'ОШИБКА'}")
        print("  дешифрование:", pt, "OK" if pt == v["plaintext"] else "ОШИБКА")
        print("  РЕЗУЛЬТАТ:", "СОВПАДАЕТ с официальным вектором" if ok else "НЕ СОВПАДАЕТ")
    return ok


def self_test():
    print("== Тест 0: официальный тест-вектор спецификации ==")
    check_official_vector()
    print("== Тест 1: расшифрование возвращает исходный блок ==")
    for klen in (16, 24, 32):
        ok = True
        for _ in range(100):
            key, pt = os.urandom(klen), os.urandom(16)
            c = LOKI97(key)
            ok &= c.decrypt_block(c.encrypt_block(pt)) == pt
        print(f"  ключ {klen * 8} бит: {'OK' if ok else 'ОШИБКА'} (100 случайных блоков)")

    print("== Тест 2: разные ключи -> разные шифртексты ==")
    pt = b"0123456789ABCDEF"
    c1 = LOKI97(b"A" * 16).encrypt_block(pt)
    c2 = LOKI97(b"A" * 15 + b"B").encrypt_block(pt)
    print("  ключ 1:", c1.hex())
    print("  ключ 2:", c2.hex())
    print("  изменилось бит:", _bits_diff(c1, c2), "из 128")

    print("== Тест 3: лавинный эффект (1 бит открытого текста) ==")
    c = LOKI97(b"K" * 16)
    diffs = []
    for _ in range(200):
        p = bytearray(os.urandom(16))
        base = c.encrypt_block(bytes(p))
        bit = int.from_bytes(os.urandom(1), "big") % 128
        p[bit // 8] ^= 1 << (bit % 8)
        diffs.append(_bits_diff(base, c.encrypt_block(bytes(p))))
    print(f"  в среднем изменилось {sum(diffs) / len(diffs):.1f} бит из 128 (ожидается около 64)")

    print("== Тест 4: S-блоки сбалансированы по биту ==")
    print("  S1, нулевой бит выхода = 1:", sum(v & 1 for v in S1), "из", len(S1))
    print("  S2, нулевой бит выхода = 1:", sum(v & 1 for v in S2), "из", len(S2))

    print("== Тест 5: произвольный текст (ECB + PKCS#7) ==")
    key = b"This is a very secret key!!!!!!!"[:32]
    msg = "Привет, LOKI97! Hello, world.".encode("utf-8")
    ct = encrypt(key, msg)
    print("  текст:     ", msg.decode())
    print("  шифртекст: ", ct.hex())
    print("  расшифр.:  ", decrypt(key, ct).decode())


if __name__ == "__main__":
    self_test()
