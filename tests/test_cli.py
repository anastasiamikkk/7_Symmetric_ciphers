# -*- coding: utf-8 -*-
"""Интеграционные тесты командной строки cli.py (отдельные процессы)."""

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from caesar import caesar_encrypt
from cbc import cbc_encrypt
from encoding import text_from_hex, text_to_hex
from feistel import feistel_encrypt
from vigenere import vigenere_encrypt, xor_encrypt
from vernam import vernam_encrypt

PROJECT_DIR = Path(__file__).resolve().parent.parent
CLI_PATH = PROJECT_DIR / "cli.py"

RUSSIAN_TEXT = (
    "Сетевые системы и приложения изучают передачу данных между устройствами. "
    "В лабораторной работе рассматриваются простые симметричные шифры: шифр Цезаря, "
    "шифр Вижинера и шифр Вернама. Частотный анализ позволяет восстановить текст, "
    "зашифрованный шифром Цезаря, не зная ключа, потому что самый частый символ "
    "в русском тексте — пробел."
)


class CliTests(unittest.TestCase):
    maxDiff = None

    def run_cli(self, *args: str, input_text: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-X", "utf8", str(CLI_PATH), *args],
            cwd=str(PROJECT_DIR),
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
        )

    def test_caesar_encrypt_decrypt_crack(self):
        plaintext = RUSSIAN_TEXT
        encrypted = self.run_cli("caesar-encrypt", "--key", "7", "--text", plaintext)
        self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
        ciphertext_hex = encrypted.stdout.strip()
        self.assertEqual(ciphertext_hex, text_to_hex(caesar_encrypt(7, plaintext)))

        decrypted = self.run_cli("caesar-decrypt", "--key", "7", "--text", ciphertext_hex)
        self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
        self.assertEqual(decrypted.stdout, plaintext + "\n")

        cracked = self.run_cli("caesar-crack", "--text", ciphertext_hex, "--show-key")
        self.assertEqual(cracked.returncode, 0, cracked.stderr)
        self.assertEqual(cracked.stdout, plaintext + "\n")
        self.assertIn("Найденный ключ: 7", cracked.stderr)

    def test_vigenere_and_xor_encrypt_decrypt(self):
        plaintext = "Привет, Вижинер и XOR-вариант!"
        key = "ключ"
        for enc_cmd, dec_cmd, func in (
            ("vigenere-encrypt", "vigenere-decrypt", vigenere_encrypt),
            ("vigenere-xor-encrypt", "vigenere-xor-decrypt", xor_encrypt),
        ):
            with self.subTest(command=enc_cmd):
                encrypted = self.run_cli(enc_cmd, "--key", key, "--text", plaintext)
                self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
                ciphertext_hex = encrypted.stdout.strip()
                self.assertEqual(ciphertext_hex, text_to_hex(func(key, plaintext)))
                decrypted = self.run_cli(dec_cmd, "--key", key, "--text", ciphertext_hex)
                self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
                self.assertEqual(decrypted.stdout, plaintext + "\n")

    def test_otp_key_encrypt_decrypt(self):
        plaintext = "Привет, мир!"  # 12 символов
        with tempfile.TemporaryDirectory() as temp_dir:
            key_file = Path(temp_dir) / "key.hex"
            generated = self.run_cli("otp-key", "--length", "12", "--output", str(key_file))
            self.assertEqual(generated.returncode, 0, generated.stderr)
            self.assertEqual(generated.stdout, "")
            key_hex = key_file.read_text(encoding="utf-8").strip()
            self.assertEqual(len(key_hex), 12 * 4)
            key = text_from_hex(key_hex)
            self.assertEqual(len(key), 12)

            encrypted = self.run_cli("otp-encrypt", "--key-file", str(key_file), "--text", plaintext)
            self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
            ciphertext_hex = encrypted.stdout.strip()
            self.assertEqual(ciphertext_hex, text_to_hex(vernam_encrypt(key, plaintext)))
            self.assertNotEqual(ciphertext_hex, text_to_hex(plaintext))

            decrypted = self.run_cli("otp-decrypt", "--key-file", str(key_file), "--text", ciphertext_hex)
            self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
            self.assertEqual(decrypted.stdout, plaintext + "\n")

            short = self.run_cli("otp-encrypt", "--key-file", str(key_file), "--text", "Привет")
            self.assertEqual(short.returncode, 2)
            self.assertIn("длина ключа", short.stderr)

        printed_key = self.run_cli("otp-key", "--length", "5")
        self.assertEqual(printed_key.returncode, 0, printed_key.stderr)
        self.assertEqual(len(printed_key.stdout.strip()), 5 * 4)

    def test_cbc_random_and_fixed_iv(self):
        plaintext = "Цепочка блоков CBC!"
        key = "секрет"
        encrypted = self.run_cli("cbc-encrypt", "--key", key, "--text", plaintext, "--show-iv")
        self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
        ciphertext_hex = encrypted.stdout.strip()
        match = re.search(r"^IV \(hex\): ([0-9a-f]+)$", encrypted.stderr, re.MULTILINE)
        self.assertIsNotNone(match, encrypted.stderr)
        iv_hex = match.group(1)
        self.assertEqual(len(iv_hex), len(key) * 4)
        data = text_from_hex(ciphertext_hex)
        self.assertEqual(data[:len(key)], text_from_hex(iv_hex))
        self.assertEqual(text_from_hex(ciphertext_hex), cbc_encrypt(key, plaintext, iv=text_from_hex(iv_hex)))

        decrypted = self.run_cli("cbc-decrypt", "--key", key, "--text", ciphertext_hex)
        self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
        self.assertEqual(decrypted.stdout, plaintext + "\n")

        second = self.run_cli("cbc-encrypt", "--key", key, "--text", plaintext)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertNotEqual(second.stdout.strip(), ciphertext_hex)

        repeated = self.run_cli("cbc-encrypt", "--key", key, "--text", plaintext, "--iv", iv_hex)
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(repeated.stdout.strip(), ciphertext_hex)

    def test_feistel_encrypt_decrypt(self):
        plaintext = "Сеть Фейстеля!"
        key = "секрет"
        encrypted = self.run_cli("feistel-encrypt", "--key", key, "--text", plaintext)
        self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
        ciphertext_hex = encrypted.stdout.strip()
        self.assertEqual(ciphertext_hex, text_to_hex(feistel_encrypt(key, plaintext)))
        decrypted = self.run_cli("feistel-decrypt", "--key", key, "--text", ciphertext_hex)
        self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
        self.assertEqual(decrypted.stdout, plaintext + "\n")

        encrypted8 = self.run_cli("feistel-encrypt", "--key", key, "--text", plaintext, "--rounds", "8")
        self.assertEqual(encrypted8.returncode, 0, encrypted8.stderr)
        self.assertEqual(encrypted8.stdout.strip(), text_to_hex(feistel_encrypt(key, plaintext, rounds=8)))
        decrypted8 = self.run_cli(
            "feistel-decrypt", "--key", key, "--text", encrypted8.stdout.strip(), "--rounds", "8"
        )
        self.assertEqual(decrypted8.returncode, 0, decrypted8.stderr)
        self.assertEqual(decrypted8.stdout, plaintext + "\n")

    def test_files_and_stdin(self):
        original = "Первая строка.\nВторая строка.\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "plain.txt"
            cipher_file = Path(temp_dir) / "cipher.hex"
            restored = Path(temp_dir) / "restored.txt"
            with open(source, "w", encoding="utf-8", newline="") as file:
                file.write(original)
            encrypted = self.run_cli(
                "caesar-encrypt", "--key", "3", "--input", str(source), "--output", str(cipher_file)
            )
            self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
            self.assertEqual(encrypted.stdout, "")
            self.assertEqual(
                cipher_file.read_text(encoding="utf-8").strip(),
                text_to_hex(caesar_encrypt(3, original)),
            )
            decrypted = self.run_cli(
                "caesar-decrypt", "--key", "3", "--input", str(cipher_file), "--output", str(restored)
            )
            self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
            self.assertEqual(decrypted.stdout, "")
            with open(restored, "r", encoding="utf-8", newline="") as file:
                self.assertEqual(file.read(), original)

        stdin_text = "Строка из stdin"
        encrypted = self.run_cli("caesar-encrypt", "--key", "3", input_text=stdin_text)
        self.assertEqual(encrypted.returncode, 0, encrypted.stderr)
        self.assertEqual(encrypted.stdout.strip(), text_to_hex(caesar_encrypt(3, stdin_text)))

    def test_errors_return_code_2(self):
        cases = [
            (("caesar-decrypt", "--key", "3", "--text", "123"), "hex"),
            (("vigenere-encrypt", "--key", "", "--text", "x"), "ключ"),
            (("feistel-decrypt", "--key", "k", "--text", text_to_hex("абв")), "чётной"),
            (("otp-decrypt", "--key-file", "no_such_file.hex", "--text", "0041"), "Ошибка"),
            (("cbc-decrypt", "--key", "key", "--text", text_to_hex(" short ")), "CBC"),
            (("cbc-encrypt", "--key", "key", "--text", "x", "--iv", text_to_hex("x")), "вектор"),
        ]
        for args, expected in cases:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("Ошибка:", result.stderr)
                self.assertIn(expected, result.stderr)

    def test_help_lists_all_commands(self):
        result = self.run_cli("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in (
            "caesar-encrypt", "caesar-decrypt", "caesar-crack",
            "vigenere-encrypt", "vigenere-decrypt",
            "vigenere-xor-encrypt", "vigenere-xor-decrypt",
            "otp-key", "otp-encrypt", "otp-decrypt",
            "cbc-encrypt", "cbc-decrypt", "feistel-encrypt", "feistel-decrypt",
        ):
            self.assertIn(command, result.stdout)


if __name__ == "__main__":
    unittest.main()
