"""
Бесключевая 128-битная хеш-функция на основе блочного шифра LOKI97 (файл loki97.py).

Схема: Меркл–Дамгор + функция сжатия Дэвиса–Мейера.
    H_0 = IV
    H_i = E_{m_i}(H_{i-1}) xor H_{i-1}
где m_i — i-й 128-битный блок сообщения, который используется как КЛЮЧ шифра LOKI97,
а H_{i-1} — предыдущее значение хеша, которое шифруется. Итог — H_n.

ВАЖНО: учебная реализация. 128 бит хеша дают лишь ~2^64 операций до поиска коллизии
(парадокс дней рождения), а ключевое расписание LOKI97 тяжёлое, поэтому хеш медленный.
Ключ шифра 128 бит, поэтому блок сообщения m_i = 16 байт (размер ключа), а H_i = 16 байт (размер блока).
"""
import sys
from loki97 import LOKI97

BLOCK = 16                                              # 128 бит
IV = bytes.fromhex("0123456789abcdeffedcba9876543210")  # фиксированная начальная константа


def _pad(data: bytes) -> bytes:
    """Дополнение Меркла–Дамгора: 0x80, нули, затем длина сообщения в битах (8 байт)."""
    bit_len = (len(data) * 8) & ((1 << 64) - 1)
    data += b"\x80"
    data += b"\x00" * ((BLOCK - 8 - len(data)) % BLOCK)   # доводим до 8 байт до границы блока
    return data + bit_len.to_bytes(8, "big")


def _compress(h: bytes, block: bytes) -> bytes:
    """Дэвис–Мейер: блок сообщения служит ключом, шифруем предыдущий хеш и добавляем его по XOR."""
    e = LOKI97(block).encrypt_block(h)
    return bytes(a ^ b for a, b in zip(e, h))


def loki97_hash(data: bytes) -> bytes:
    """Возвращает 16 байт (128 бит) хеша."""
    data = _pad(data)
    h = IV
    for i in range(0, len(data), BLOCK):
        h = _compress(h, data[i:i + BLOCK])
    return h


def hexdigest(data: bytes) -> str:
    return loki97_hash(data).hex()


def hmac_loki97(key: bytes, msg: bytes) -> bytes:
    """HMAC на базе хеш-функции Дэвиса–Мейера (размер блока хеша B = 16 байт).
    HMAC(K, m) = H((K xor opad) || H((K xor ipad) || m))"""
    if len(key) > BLOCK:
        key = loki97_hash(key)
    key = key.ljust(BLOCK, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return loki97_hash(opad + loki97_hash(ipad + msg))


# ---------- тесты ----------
def _bits_diff(a: bytes, b: bytes) -> int:
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def self_test():
    import os, time
    print("== Тест 1: примеры хешей ==")
    for s in ["", "abc", "Привет, LOKI97!", "The quick brown fox jumps over the lazy dog"]:
        print(f"  {s!r:48} -> {hexdigest(s.encode('utf-8'))}")

    print("== Тест 2: одинаковый вход даёт одинаковый хеш ==")
    print("  ", hexdigest(b"abc") == hexdigest(b"abc"))

    print("== Тест 3: разная длина сообщений (0..48 байт) даёт разные хеши ==")
    hs = {hexdigest(b"a" * n) for n in range(49)}
    print("  уникальных хешей:", len(hs), "из 49")

    print("== Тест 4: дополнение однозначно (abc и abc+нулевой байт) ==")
    print("  хеши различаются:", hexdigest(b"abc") != hexdigest(b"abc\x00"))

    print("== Тест 5: лавинный эффект (смена 1 бита сообщения) ==")
    diffs = []
    for _ in range(200):
        m = bytearray(os.urandom(40))
        base = loki97_hash(bytes(m))
        bit = os.urandom(1)[0] % (40 * 8)
        m[bit // 8] ^= 1 << (bit % 8)
        diffs.append(_bits_diff(base, loki97_hash(bytes(m))))
    print(f"  в среднем изменилось {sum(diffs) / len(diffs):.1f} бит из 128 (ожидается около 64)")

    print("== Тест 6: парадокс дней рождения на усечённом хеше (24 бита) ==")
    seen, n, t = {}, 0, time.time()
    while True:
        tag = loki97_hash(n.to_bytes(8, "big"))[:3]
        if tag in seen:
            print(f"  коллизия найдена за {n + 1} хешей: сообщения {seen[tag]} и {n}, усечённый хеш {tag.hex()}")
            break
        seen[tag] = n
        n += 1
    print(f"  (теория: около {int((3.14159 / 2 * 2 ** 24) ** 0.5)} хешей; время {time.time() - t:.1f} с)")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "-s":
        print(hexdigest(sys.argv[2].encode("utf-8")))
    elif len(sys.argv) == 2:
        with open(sys.argv[1], "rb") as f:
            print(hexdigest(f.read()))
    else:
        self_test()
