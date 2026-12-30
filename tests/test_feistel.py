# -*- coding: utf-8 -*-
"""Тесты учебной сети Фейстеля."""

import unittest

from encoding import text_from_hex, text_to_hex
from feistel import (
    DEFAULT_ROUNDS,
    feistel_decrypt,
    feistel_encrypt,
)

# Контрольный вектор для feistel_encrypt("key", "test", rounds=16).
KNOWN_VECTOR_HEX = "3a4c9b33511fa40d7c831f5f"


class FeistelTests(unittest.TestCase):
    def test_known_vector(self):
        ciphertext = feistel_encrypt("key", "test", rounds=16)
        self.assertEqual(text_to_hex(ciphertext), KNOWN_VECTOR_HEX)
        self.assertEqual(feistel_decrypt("key", text_from_hex(KNOWN_VECTOR_HEX), rounds=16), "test")

    def test_roundtrip(self):
        texts = [
            "",
            "а",
            "аб",
            "Привет, мир!",
            "Hello, World!",
            "Строка\nс переводом строки и\tтабуляцией.",
            "".join(chr(code) for code in (0, 1, 0x20, 0x7F, 0xABCD, 0xFFFE, 0xFFFF)),
        ]
        for key in ("к", "ключ", "secret", "Ключ С Пробелом"):
            for text in texts:
                with self.subTest(key=key, length=len(text)):
                    ciphertext = feistel_encrypt(key, text)
                    self.assertEqual(len(ciphertext) % 2, 0)
                    self.assertEqual(feistel_decrypt(key, ciphertext), text)

    def test_default_rounds(self):
        ciphertext = feistel_encrypt("ключ", "проверка")
        self.assertEqual(ciphertext, feistel_encrypt("ключ", "проверка", rounds=DEFAULT_ROUNDS))
        self.assertEqual(feistel_decrypt("ключ", ciphertext), "проверка")

    def test_deterministic_and_key_dependent(self):
        text = "Сеть Фейстеля"
        first = feistel_encrypt("ключ", text)
        second = feistel_encrypt("ключ", text)
        other = feistel_encrypt("другой ключ", text)
        self.assertEqual(first, second)
        self.assertNotEqual(first, other)
        self.assertNotEqual(first, text)

    def test_rounds_affect_result(self):
        text = "Раунды"
        self.assertNotEqual(
            feistel_encrypt("ключ", text, rounds=8),
            feistel_encrypt("ключ", text, rounds=16),
        )
        ciphertext = feistel_encrypt("ключ", text, rounds=8)
        self.assertEqual(feistel_decrypt("ключ", ciphertext, rounds=8), text)

    def test_blocks_are_independent(self):
        # Как и в базовой сети Фейстеля без сцепления, одинаковые блоки
        # (пары символов) шифруются одинаково — это учебное свойство.
        ciphertext = feistel_encrypt("ключ", "абаб")
        self.assertEqual(ciphertext[0:2], ciphertext[2:4])
        self.assertEqual(feistel_decrypt("ключ", ciphertext), "абаб")

    def test_wrong_key_does_not_restore_text(self):
        text = "Секретное сообщение"
        ciphertext = feistel_encrypt("правильный ключ", text)
        try:
            restored = feistel_decrypt("неправильный ключ", ciphertext)
        except ValueError:
            return
        self.assertNotEqual(restored, text)

    def test_invalid_ciphertext(self):
        for bad in ("", "а", "абв"):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):
                    feistel_decrypt("ключ", bad)
        with self.assertRaises(ValueError):
            feistel_decrypt("ключ", "\U0001F600")
        with self.assertRaises(ValueError):
            feistel_decrypt("ключ", 123)  # type: ignore[arg-type]

    def test_invalid_key_rounds_and_text(self):
        for key in ("", None, 123, "\U0001F600"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    feistel_encrypt(key, "текст")  # type: ignore[arg-type]
        for rounds in (0, -1, 65, True, 2.5, "16"):
            with self.subTest(rounds=rounds):
                with self.assertRaises(ValueError):
                    feistel_encrypt("ключ", "текст", rounds=rounds)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    feistel_decrypt("ключ", "аб", rounds=rounds)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            feistel_encrypt("ключ", "\U0001F600")
        with self.assertRaises(ValueError):
            feistel_encrypt("ключ", 123)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
