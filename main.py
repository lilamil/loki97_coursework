"""Главная программа проекта: шифр LOKI97, режим CBC, хеш Дэвиса — Мейера, контроль целостности.
Файлы loki97.py, loki97_hash.py, loki97_cbc.py, experiments.py должны лежать в одной папке.
Запуск: python main.py"""
import os
import loki97
import loki97_cbc as cbc
import loki97_hash
import experiments


def encrypt_file_menu():
    src = input("Путь к файлу для шифрования: ").strip().strip('"')
    password = input("Пароль: ")
    dst = src + ".lk97"
    cbc.encrypt_file(src, dst, password)
    print(f"Готово: {dst} ({os.path.getsize(dst)} байт). Формат: CBC + HMAC (Encrypt-then-MAC).")


def decrypt_file_menu():
    src = input("Путь к зашифрованному файлу (.lk97): ").strip().strip('"')
    password = input("Пароль: ")
    dst = src[:-5] + ".decrypted" if src.endswith(".lk97") else src + ".decrypted"
    try:
        cbc.decrypt_file(src, dst, password)
        print(f"Целостность подтверждена. Расшифрованный файл: {dst}")
    except cbc.IntegrityError as e:
        print("ВНИМАНИЕ:", e)
        print("Файл не расшифрован.")


def main():
    while True:
        print("\n=== LOKI97: шифрование, хеширование, контроль целостности ===")
        print("1 - зашифровать файл (CBC + HMAC)")
        print("2 - расшифровать файл (с проверкой целостности)")
        print("3 - хеш строки")
        print("4 - хеш файла")
        print("5 - проверка на официальном тест-векторе")
        print("6 - лавинный эффект")
        print("7 - демонстрация обнаружения изменённого файла")
        print("0 - выход")
        choice = input("Выбор: ").strip()
        try:
            if choice == "1":
                encrypt_file_menu()
            elif choice == "2":
                decrypt_file_menu()
            elif choice == "3":
                print("Хеш (128 бит):", loki97_hash.hexdigest(input("Строка: ").encode("utf-8")))
            elif choice == "4":
                with open(input("Путь к файлу: ").strip().strip('"'), "rb") as f:
                    print("Хеш (128 бит):", loki97_hash.hexdigest(f.read()))
            elif choice == "5":
                experiments.vectors()
            elif choice == "6":
                experiments.avalanche()
            elif choice == "7":
                experiments.integrity()
            elif choice == "0":
                break
            else:
                print("Нет такого пункта.")
        except Exception as e:
            print("Ошибка:", e)


if __name__ == "__main__":
    main()
