"""
Режим CBC для шифра LOKI97 + контроль целостности по схеме Encrypt-then-MAC.

Формат зашифрованного файла (.lk97):
    "LK97" (4) | соль (16) | IV (16) | шифртекст CBC (кратен 16) | тег HMAC (16)
Тег = HMAC_Дэвиса–Мейера(mac_key, всё, что стоит перед тегом) — то есть MAC считается от шифртекста.

Ключи получаются из пароля: простое растягивание пароля хеш-функцией (1000 итераций, случайная соль).
"""
import os
from loki97 import LOKI97
from loki97_hash import loki97_hash, hmac_loki97

MAGIC = b"LK97"
BS = 16          # размер блока шифра
SALT = 16
TAG = 16
ROUNDS = 1000


class IntegrityError(Exception):
    """Тег не совпал: шифртекст изменён или повреждён (либо неверный пароль)."""


# ---------- дополнение PKCS#7 ----------
def pkcs7_pad(data: bytes) -> bytes:
    n = BS - len(data) % BS
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BS:
        raise ValueError("неверная длина данных")
    n = data[-1]
    if not 1 <= n <= BS or data[-n:] != bytes([n]) * n:
        raise ValueError("неверное дополнение PKCS#7")
    return data[:-n]


# ---------- режим CBC ----------
def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def cbc_encrypt(key: bytes, data: bytes, iv: bytes = None):
    """Возвращает (iv, шифртекст). C_i = E_K(P_i xor C_{i-1}), C_0 = IV."""
    iv = iv or os.urandom(BS)                 # случайный вектор инициализации
    cipher = LOKI97(key)
    data = pkcs7_pad(data)
    prev, out = iv, []
    for i in range(0, len(data), BS):
        prev = cipher.encrypt_block(_xor(data[i:i + BS], prev))
        out.append(prev)
    return iv, b"".join(out)


def cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    """P_i = D_K(C_i) xor C_{i-1}."""
    cipher = LOKI97(key)
    prev, out = iv, []
    for i in range(0, len(ct), BS):
        block = ct[i:i + BS]
        out.append(_xor(cipher.decrypt_block(block), prev))
        prev = block
    return pkcs7_unpad(b"".join(out))


# ---------- ключи из пароля ----------
def derive_keys(password: str, salt: bytes):
    h = loki97_hash(salt + password.encode("utf-8"))
    for _ in range(ROUNDS):
        h = loki97_hash(h + salt + password.encode("utf-8"))
    return loki97_hash(b"enc" + h), loki97_hash(b"mac" + h)   # (ключ шифрования, ключ MAC), по 16 байт


def _same(a: bytes, b: bytes) -> bool:
    r = len(a) ^ len(b)
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0


# ---------- Encrypt-then-MAC ----------
def encrypt_bytes(password: str, data: bytes) -> bytes:
    salt = os.urandom(SALT)
    enc_key, mac_key = derive_keys(password, salt)
    iv, ct = cbc_encrypt(enc_key, data)
    body = MAGIC + salt + iv + ct
    return body + hmac_loki97(mac_key, body)


def decrypt_bytes(password: str, blob: bytes) -> bytes:
    if len(blob) < len(MAGIC) + SALT + BS + BS + TAG or blob[:4] != MAGIC:
        raise IntegrityError("файл не является контейнером LK97 или обрезан")
    body, tag = blob[:-TAG], blob[-TAG:]
    salt = body[4:4 + SALT]
    enc_key, mac_key = derive_keys(password, salt)
    if not _same(hmac_loki97(mac_key, body), tag):          # сначала проверяем MAC, потом расшифровываем
        raise IntegrityError("проверка целостности не пройдена: шифртекст изменён или повреждён (либо неверный пароль)")
    iv, ct = body[4 + SALT:4 + SALT + BS], body[4 + SALT + BS:]
    return cbc_decrypt(enc_key, iv, ct)


def encrypt_file(src: str, dst: str, password: str):
    with open(src, "rb") as f:
        data = f.read()
    with open(dst, "wb") as f:
        f.write(encrypt_bytes(password, data))


def decrypt_file(src: str, dst: str, password: str):
    with open(src, "rb") as f:
        blob = f.read()
    data = decrypt_bytes(password, blob)                    # при ошибке файл dst не создаётся
    with open(dst, "wb") as f:
        f.write(data)
