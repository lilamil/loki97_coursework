"""
Эксперименты для отчёта: тест-векторы, файлы, лавинный эффект, контроль целостности, скорость.
Запуск:  python experiments.py [vectors|files|avalanche|integrity|speed|all]
Все случайные данные берутся из генератора с фиксированным зерном (97), поэтому числа воспроизводимы.
"""
import hashlib, os, random, struct, sys, time, zipfile, zlib
import loki97
from loki97 import LOKI97
from loki97_hash import hexdigest
import loki97_cbc as cbc

DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_files")
PASSWORD = "Пароль-для-проекта-97"


def bits_diff(a: bytes, b: bytes) -> int:
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def flip(data: bytes, bit: int) -> bytes:
    d = bytearray(data)
    d[bit // 8] ^= 0x80 >> (bit % 8)
    return bytes(d)


# ---------- 1. тест-векторы ----------
def vectors():
    print("ПРОВЕРКА НА ОФИЦИАЛЬНОМ ТЕСТ-ВЕКТОРЕ LOKI97")
    ok = loki97.check_official_vector()
    return ok


# ---------- 2. файлы ----------
def make_png(path, w=96, h=96):
    rng = random.Random(5)
    raw = b""
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            row += bytes([(x * 255 // w), (y * 255 // h), (x * y) % 256 if rng.random() < 0.9 else rng.randrange(256)])
        raw += bytes(row)
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) \
          + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    open(path, "wb").write(png)


def make_files():
    os.makedirs(DIR, exist_ok=True)
    text = ("Криптография — наука о методах обеспечения конфиденциальности и целостности информации. "
            "Блочный шифр LOKI97 обрабатывает данные блоками по 128 бит. ") * 40
    open(os.path.join(DIR, "sample.txt"), "w", encoding="utf-8").write(text)
    make_png(os.path.join(DIR, "picture.png"))
    with zipfile.ZipFile(os.path.join(DIR, "archive.zip"), "w", zipfile.ZIP_DEFLATED) as z:
        z.write(os.path.join(DIR, "sample.txt"), "sample.txt")
        z.write(os.path.join(DIR, "picture.png"), "picture.png")
    open(os.path.join(DIR, "empty.bin"), "wb").write(b"")
    open(os.path.join(DIR, "one_byte.bin"), "wb").write(b"\x07")


def files():
    make_files()
    print("ТЕСТ НА ФАЙЛАХ: шифрование -> расшифрование -> сравнение")
    print(f"{'файл':<13}{'байт':>7}{'шифр.':>7}{'t шифр.':>9}{'t расш.':>9}  совпад.  хеш LOKI97 (до = после)")
    allok = True
    for name in ["sample.txt", "picture.png", "archive.zip", "empty.bin", "one_byte.bin"]:
        src = os.path.join(DIR, name)
        enc, dec = src + ".lk97", src + ".dec"
        t = time.time(); cbc.encrypt_file(src, enc, PASSWORD); te = time.time() - t
        t = time.time(); cbc.decrypt_file(enc, dec, PASSWORD); td = time.time() - t
        a, b = open(src, "rb").read(), open(dec, "rb").read()
        same = a == b and hashlib.sha256(a).hexdigest() == hashlib.sha256(b).hexdigest() and hexdigest(a) == hexdigest(b)
        allok &= same
        print(f"{name:<13}{len(a):>7}{os.path.getsize(enc):>7}{te:>8.1f}с{td:>8.1f}с  {'ДА' if same else 'НЕТ':<7}  {hexdigest(a)}")
    print("SHA-256 (hashlib, для независимой сверки):")
    for name in ["sample.txt", "picture.png", "archive.zip"]:
        a = open(os.path.join(DIR, name), "rb").read(); b = open(os.path.join(DIR, name) + ".dec", "rb").read()
        print(f"  {name:<12} до: {hashlib.sha256(a).hexdigest()[:24]}…  после: {hashlib.sha256(b).hexdigest()[:24]}…")
    print("ИТОГ:", "все файлы совпали побайтно" if allok else "ЕСТЬ РАСХОЖДЕНИЯ")
    return allok


# ---------- 3. лавинный эффект ----------
def avalanche(trials=1000):
    rng = random.Random(97)
    print("ЛАВИННЫЙ ЭФФЕКТ: изменение 1 бита (из 128 бит шифртекста)")
    # пример на официальных данных
    key = bytes(range(32)); pt = bytes(range(16)); base = LOKI97(key).encrypt_block(pt)
    print("Таблица 1. Изменён 1 бит ОТКРЫТОГО ТЕКСТА (ключ 256 бит, вектор из спецификации)")
    print(f"{'номер бита':>11}{'изменилось бит':>16}{'процент':>10}")
    for bit in [0, 1, 31, 63, 64, 100, 127]:
        d = bits_diff(base, LOKI97(key).encrypt_block(flip(pt, bit)))
        print(f"{bit:>11}{d:>16}{d / 128 * 100:>9.1f}%")
    print("Таблица 2. Изменён 1 бит КЛЮЧА (открытый текст из спецификации, ключ 256 бит)")
    print(f"{'номер бита':>11}{'изменилось бит':>16}{'процент':>10}")
    for bit in [0, 1, 63, 127, 128, 255]:
        d = bits_diff(base, LOKI97(flip(key, bit)).encrypt_block(pt))
        print(f"{bit:>11}{d:>16}{d / 128 * 100:>9.1f}%")
    print(f"Таблица 3. Статистика по {trials} случайным опытам (случайные ключ и блок)")
    print(f"{'что меняем':<22}{'ключ':>6}{'среднее бит':>13}{'среднее %':>11}{'мин':>5}{'макс':>6}")
    rows = []
    for what in ("бит открытого текста", "бит ключа"):
        for klen in (16, 32):
            ds = []
            for _ in range(trials):
                k, p = rng.randbytes(klen), rng.randbytes(16)
                c = LOKI97(k).encrypt_block(p)
                if what.startswith("бит откр"):
                    c2 = LOKI97(k).encrypt_block(flip(p, rng.randrange(128)))
                else:
                    c2 = LOKI97(flip(k, rng.randrange(klen * 8))).encrypt_block(p)
                ds.append(bits_diff(c, c2))
            m = sum(ds) / len(ds)
            print(f"{what:<22}{klen * 8:>6}{m:>13.2f}{m / 128 * 100:>10.2f}%{min(ds):>5}{max(ds):>6}")
            rows.append((what, klen * 8, m, min(ds), max(ds)))
    print("Для хеш-функции (смена 1 бита 40-байтового сообщения), 200 опытов:")
    ds = []
    for _ in range(200):
        msg = rng.randbytes(40)
        ds.append(bits_diff(bytes.fromhex(hexdigest(msg)), bytes.fromhex(hexdigest(flip(msg, rng.randrange(320))))))
    print(f"  среднее {sum(ds) / len(ds):.2f} бит из 128 ({sum(ds) / len(ds) / 128 * 100:.2f}%), мин {min(ds)}, макс {max(ds)}")
    return rows


# ---------- 4. контроль целостности ----------
def integrity():
    make_files()
    print("КОНТРОЛЬ ЦЕЛОСТНОСТИ (Encrypt-then-MAC, HMAC на хеше Дэвиса–Мейера)")
    src = os.path.join(DIR, "sample.txt"); enc = src + ".lk97"
    cbc.encrypt_file(src, enc, PASSWORD)
    blob = bytearray(open(enc, "rb").read())
    print(f"1) исходный файл {os.path.basename(enc)}: {len(blob)} байт")
    try:
        cbc.decrypt_file(enc, src + ".ok", PASSWORD); print("   расшифрование: успешно, целостность подтверждена")
    except cbc.IntegrityError as e:
        print("   ОШИБКА:", e)
    pos = 100
    blob[pos] ^= 0x01
    bad = src + ".tampered.lk97"; open(bad, "wb").write(bytes(blob))
    print(f"2) изменён 1 бит в байте №{pos} шифртекста")
    try:
        cbc.decrypt_file(bad, src + ".bad", PASSWORD); print("   расшифровано без предупреждения (ОШИБКА ПРОВЕРКИ)")
    except cbc.IntegrityError as e:
        print("   ВНИМАНИЕ:", e)
    print("   файл с результатом создан:", os.path.exists(src + ".bad"))
    for name, idx in (("IV", 4 + 16 + 3), ("тег", len(blob) - 2), ("соль", 6)):
        b2 = bytearray(open(enc, "rb").read()); b2[idx] ^= 0x80
        try:
            cbc.decrypt_bytes(PASSWORD, bytes(b2)); print(f"3) изменён байт ({name}): НЕ ОБНАРУЖЕНО")
        except cbc.IntegrityError:
            print(f"3) изменён байт ({name}): повреждение обнаружено")
    try:
        cbc.decrypt_bytes("неверный пароль", open(enc, "rb").read()); print("4) неверный пароль: НЕ ОБНАРУЖЕНО")
    except cbc.IntegrityError:
        print("4) неверный пароль: отказ (тег не совпал)")


# ---------- 5. скорость ----------
def speed():
    rng = random.Random(1)
    data = rng.randbytes(64 * 1024)
    key = rng.randbytes(16)
    print("ПРОИЗВОДИТЕЛЬНОСТЬ (чистый Python, данные 64 КБ)")
    c = LOKI97(key); blk = data[:16]
    t = time.time()
    for _ in range(2000): c.encrypt_block(blk)
    print(f"  блок LOKI97 (без развёртки ключа): {(time.time() - t) / 2000 * 1e6:.0f} мкс  (~{16 / ((time.time() - t) / 2000) / 1024:.0f} КБ/с)")
    t = time.time()
    for _ in range(300): LOKI97(key)
    print(f"  развёртка ключа: {(time.time() - t) / 300 * 1e6:.0f} мкс")
    t = time.time(); iv, ct = cbc.cbc_encrypt(key, data); te = time.time() - t
    t = time.time(); cbc.cbc_decrypt(key, iv, ct); td = time.time() - t
    print(f"  CBC шифрование: {te:.2f} с ({64 / te:.0f} КБ/с), расшифрование: {td:.2f} с ({64 / td:.0f} КБ/с)")
    t = time.time(); hexdigest(data); th = time.time() - t
    print(f"  хеш Дэвиса–Мейера: {th:.2f} с ({64 / th:.0f} КБ/с)")


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    steps = {"vectors": vectors, "files": files, "avalanche": avalanche, "integrity": integrity, "speed": speed}
    for k, fn in steps.items():
        if what in ("all", k):
            fn(); print()
