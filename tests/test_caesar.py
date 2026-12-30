# -*- coding: utf-8 -*-
"""Тесты обобщённого шифра Цезаря и его взлома частотным анализом."""

import unittest

from caesar import (
    caesar_decrypt,
    caesar_encrypt,
    crack_caesar,
    decrypt,
    encrypt,
    find_caesar_key,
    frequency_table,
)

RUSSIAN_TEXT = (
    "Сетевые системы и приложения изучают передачу данных между устройствами. "
    "В лабораторной работе рассматриваются простые симметричные шифры: шифр Цезаря, "
    "шифр Вижинера и шифр Вернама. Частотный анализ позволяет восстановить текст, "
    "зашифрованный шифром Цезаря, не зная ключа, потому что самый частый символ "
    "в русском тексте — пробел."
)
ENGLISH_TEXT = (
    "Symmetric ciphers use the same secret key for both encryption and decryption. "
    "The Caesar cipher shifts every character by the same amount, so the frequencies "
    "of characters in the ciphertext are equal to the frequencies in the plaintext. "
    "The most frequent character in a long English text is usually the space."
)


class CaesarTests(unittest.TestCase):
    def test_starter_example(self):
        self.assertEqual(encrypt(2, "Hello!"), "Jgnnq#")
        self.assertEqual(decrypt(2, "Jgnnq#"), "Hello!")

    def test_roundtrip_various_keys(self):
        text = "Привет, мир!\nHello, 123 — ёЁ."
        for key in (0, 1, 7, 65535, 65536, 100000, -1, -3, -100000):
            with self.subTest(key=key):
                ciphertext = caesar_encrypt(key, text)
                self.assertEqual(caesar_decrypt(key, ciphertext), text)

    def test_modulo_65536_wraparound(self):
        self.assertEqual(caesar_encrypt(2, chr(0xFFFF)), chr(1))
        self.assertEqual(caesar_decrypt(2, chr(1)), chr(0xFFFF))
        self.assertEqual(caesar_encrypt(2, chr(0)), chr(2))
        self.assertEqual(caesar_decrypt(2, chr(0)), chr(65534))
        self.assertEqual(caesar_encrypt(65536, "без сдвига"), "без сдвига")

    def test_empty_text(self):
        self.assertEqual(caesar_encrypt(5, ""), "")
        self.assertEqual(caesar_decrypt(5, ""), "")

    def test_invalid_arguments(self):
        for key in (True, 1.5, "3", None):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    caesar_encrypt(key, "текст")  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    caesar_decrypt(key, "текст")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            caesar_encrypt(1, "\U0001F600")
        with self.assertRaises(ValueError):
            caesar_decrypt(1, 123)  # type: ignore[arg-type]

    def test_frequency_table(self):
        self.assertEqual(frequency_table("аааббв"), [("а", 3), ("б", 2), ("в", 1)])
        self.assertEqual(frequency_table("аааббв", limit=2), [("а", 3), ("б", 2)])
        self.assertEqual(frequency_table("ба"), [("а", 1), ("б", 1)])
        for bad_limit in (0, -1, 2.5, True):
            with self.subTest(limit=bad_limit):
                with self.assertRaises(ValueError):
                    frequency_table("текст", limit=bad_limit)  # type: ignore[arg-type]

    def test_crack_russian_text(self):
        ciphertext = caesar_encrypt(7, RUSSIAN_TEXT)
        self.assertEqual(find_caesar_key(ciphertext), 7)
        self.assertEqual(crack_caesar(ciphertext), RUSSIAN_TEXT)

    def test_crack_english_text_and_negative_key(self):
        key = -4
        ciphertext = caesar_encrypt(key, ENGLISH_TEXT)
        self.assertEqual(find_caesar_key(ciphertext), key % 65536)
        self.assertEqual(crack_caesar(ciphertext), ENGLISH_TEXT)

    def test_crack_large_key_is_normalized(self):
        key = 65536 + 12345
        ciphertext = caesar_encrypt(key, RUSSIAN_TEXT)
        self.assertEqual(find_caesar_key(ciphertext), 12345)
        self.assertEqual(crack_caesar(ciphertext), RUSSIAN_TEXT)

    def test_crack_text_without_spaces(self):
        text = RUSSIAN_TEXT.replace(" ", "")
        ciphertext = caesar_encrypt(11, text)
        self.assertEqual(crack_caesar(ciphertext), text)

    def test_crack_invalid_input(self):
        with self.assertRaises(ValueError):
            find_caesar_key("")
        with self.assertRaises(ValueError):
            crack_caesar("\U0001F600")


if __name__ == "__main__":
    unittest.main()
