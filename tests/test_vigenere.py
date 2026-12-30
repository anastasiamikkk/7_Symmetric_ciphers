# -*- coding: utf-8 -*-
"""Тесты шифра Вижинера и его XOR-варианта с повторяющимся ключом."""

import unittest

import vigenere
from vigenere import (
    decrypt,
    encrypt,
    vigenere_decrypt,
    vigenere_encrypt,
    vigenere_xor_decrypt,
    vigenere_xor_encrypt,
    xor_decrypt,
    xor_encrypt,
)


class VigenereTests(unittest.TestCase):
    def test_known_values(self):
        # A=65, B=66, C=67, D=68; коды складываются по модулю 65536.
        self.assertEqual(vigenere_encrypt("CD", "AB"), chr(132) + chr(134))
        self.assertEqual(vigenere_encrypt("C", "AB"), chr(132) + chr(133))
        self.assertEqual(vigenere_decrypt("CD", chr(132) + chr(134)), "AB")
        self.assertEqual(encrypt, vigenere_encrypt)
        self.assertEqual(decrypt, vigenere_decrypt)

    def test_roundtrip_russian_and_repeating_key(self):
        text = "Привет, мир! Это шифр Вижинера с ключом произвольной длины."
        for key in ("к", "ключ", "КЛЮЧ", "Вижинер-2026", "очень длинный ключ, длиннее текста"):
            with self.subTest(key=key):
                ciphertext = vigenere_encrypt(key, text)
                self.assertEqual(len(ciphertext), len(text))
                self.assertEqual(vigenere_decrypt(key, ciphertext), text)

    def test_key_is_repeated(self):
        text = "абвгдежзик"
        key = "ключ"
        expected = "".join(
            chr((ord(ch) + ord(key[i % len(key)])) % 65536)
            for i, ch in enumerate(text)
        )
        self.assertEqual(vigenere_encrypt(key, text), expected)

    def test_modulo_wraparound(self):
        text = chr(0xFFFF) + chr(0)
        ciphertext = vigenere_encrypt(chr(1) + chr(1), text)
        self.assertEqual(ciphertext, chr(0) + chr(1))
        self.assertEqual(vigenere_decrypt(chr(1) + chr(1), ciphertext), text)

    def test_empty_text(self):
        self.assertEqual(vigenere_encrypt("ключ", ""), "")
        self.assertEqual(vigenere_decrypt("ключ", ""), "")

    def test_invalid_arguments(self):
        for key in ("", None, 123, "\U0001F600"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    vigenere_encrypt(key, "текст")  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    vigenere_decrypt(key, "текст")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            vigenere_encrypt("ключ", "\U0001F600")
        with self.assertRaises(ValueError):
            vigenere_decrypt("ключ", 123)  # type: ignore[arg-type]


class XorVigenereTests(unittest.TestCase):
    def test_known_values(self):
        # 65 XOR 67 = 2, 66 XOR 68 = 6.
        self.assertEqual(xor_encrypt("CD", "AB"), chr(2) + chr(6))
        self.assertEqual(xor_encrypt("C", "AB"), chr(2) + chr(1))
        self.assertEqual(xor_decrypt("CD", chr(2) + chr(6)), "AB")
        self.assertEqual(xor_encrypt, vigenere_xor_encrypt)
        self.assertEqual(xor_decrypt, vigenere_xor_decrypt)

    def test_xor_is_self_inverse(self):
        text = "Привет, XOR-Вижинер! 123"
        key = "ключ"
        ciphertext = xor_encrypt(key, text)
        self.assertEqual(xor_decrypt(key, ciphertext), text)
        self.assertEqual(xor_encrypt(key, ciphertext), text)
        self.assertNotEqual(ciphertext, vigenere_encrypt(key, text))

    def test_roundtrip_various_keys(self):
        text = "Съешь же ещё этих мягких французских булок, да выпей чаю."
        for key in ("к", "ключ", "key", "  пробел  ", "длинный ключ длиннее текста"):
            with self.subTest(key=key):
                self.assertEqual(xor_decrypt(key, xor_encrypt(key, text)), text)

    def test_empty_text(self):
        self.assertEqual(xor_encrypt("ключ", ""), "")
        self.assertEqual(xor_decrypt("ключ", ""), "")

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            xor_encrypt("", "текст")
        with self.assertRaises(ValueError):
            xor_encrypt("ключ", "\U0001F600")
        with self.assertRaises(ValueError):
            xor_decrypt("ключ", 123)  # type: ignore[arg-type]

    def test_aliases_exported(self):
        self.assertIn("vigenere_encrypt", vigenere.__all__)
        self.assertIn("xor_encrypt", vigenere.__all__)


if __name__ == "__main__":
    unittest.main()
