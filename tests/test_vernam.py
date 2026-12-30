# -*- coding: utf-8 -*-
"""Тесты шифра Вернама и одноразового блокнота (OTP)."""

import unittest

import vernam
from vernam import (
    decrypt,
    encrypt,
    generate_key,
    otp_decrypt,
    otp_encrypt,
    otp_generate_key,
    vernam_decrypt,
    vernam_encrypt,
)


class VernamTests(unittest.TestCase):
    def test_known_values(self):
        # 65 XOR 67 = 2, 66 XOR 68 = 6; XOR обратен сам себе.
        self.assertEqual(vernam_encrypt("CD", "AB"), chr(2) + chr(6))
        self.assertEqual(vernam_decrypt("CD", chr(2) + chr(6)), "AB")
        self.assertEqual(vernam_decrypt("CD", vernam_encrypt("CD", "AB")), "AB")
        self.assertEqual(encrypt, vernam_encrypt)
        self.assertEqual(decrypt, vernam_decrypt)
        self.assertEqual(otp_encrypt, vernam_encrypt)
        self.assertEqual(otp_decrypt, vernam_decrypt)
        self.assertEqual(otp_generate_key, generate_key)

    def test_generate_key(self):
        self.assertEqual(generate_key(0), "")
        for length in (1, 2, 16, 64):
            with self.subTest(length=length):
                key = generate_key(length)
                self.assertEqual(len(key), length)
                self.assertTrue(all(0 <= ord(ch) <= 0xFFFF for ch in key))
        self.assertNotEqual(generate_key(24), generate_key(24))

    def test_roundtrip_with_random_key(self):
        text = "Совершенно секретное сообщение № 1!\nHello, OTP!"
        key = generate_key(len(text))
        ciphertext = vernam_encrypt(key, text)
        self.assertEqual(len(ciphertext), len(text))
        self.assertEqual(vernam_decrypt(key, ciphertext), text)
        self.assertEqual(otp_decrypt(key, otp_encrypt(key, text)), text)

    def test_key_must_match_text_length(self):
        with self.assertRaises(ValueError):
            vernam_encrypt("короткий", "длинный текст")
        with self.assertRaises(ValueError):
            vernam_encrypt("слишком длинный ключ", "текст")
        with self.assertRaises(ValueError):
            vernam_decrypt("", "непустой текст")
        self.assertEqual(vernam_encrypt("", ""), "")
        self.assertEqual(vernam_decrypt("", ""), "")

    def test_different_keys_give_different_ciphertexts(self):
        text = "Одинаковый текст для проверки"
        key1 = generate_key(len(text))
        key2 = key1[:-1] + chr((ord(key1[-1]) + 1) % 65536)
        self.assertNotEqual(vernam_encrypt(key1, text), vernam_encrypt(key2, text))

    def test_two_time_pad_leaks_xor_of_plaintexts(self):
        key = generate_key(6)
        first = "Привет"
        second = "Секрет"
        cipher1 = vernam_encrypt(key, first)
        cipher2 = vernam_encrypt(key, second)
        leaked = "".join(chr(ord(a) ^ ord(b)) for a, b in zip(cipher1, cipher2))
        expected = "".join(chr(ord(a) ^ ord(b)) for a, b in zip(first, second))
        self.assertEqual(leaked, expected)

    def test_invalid_arguments(self):
        for length in (-1, 1.5, "3", True, None):
            with self.subTest(length=length):
                with self.assertRaises(ValueError):
                    generate_key(length)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            vernam_encrypt(None, "a")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            vernam_encrypt("\U0001F600", "a")
        with self.assertRaises(ValueError):
            vernam_encrypt("a", "\U0001F600")
        with self.assertRaises(ValueError):
            vernam_decrypt("a", 123)  # type: ignore[arg-type]
        self.assertIn("otp_encrypt", vernam.__all__)


if __name__ == "__main__":
    unittest.main()
