# -*- coding: utf-8 -*-
"""Тесты режима цепочки блоков CBC на основе XOR-шифра."""

import unittest

from cbc import (
    cbc_decrypt,
    cbc_encrypt,
    generate_iv,
    split_iv_and_ciphertext,
)


class CbcTests(unittest.TestCase):
    def test_known_vector(self):
        # key="key1", IV="IV00", plaintext="test" (4 символа = 1 блок).
        # Дополнение: "test" + chr(4)*4. C0 = P0 XOR IV XOR K = "VV:u";
        # C1 = pad XOR C0 XOR K = "97G@"; результат = IV || C0 || C1.
        data = cbc_encrypt("key1", "test", iv="IV00")
        self.assertEqual(data, "IV00VV:u97G@")
        self.assertEqual(cbc_decrypt("key1", data), "test")
        iv, ciphertext = split_iv_and_ciphertext("key1", data)
        self.assertEqual(iv, "IV00")
        self.assertEqual(ciphertext, "VV:u97G@")

    def test_roundtrip_different_lengths(self):
        key = "секрет"  # длина ключа = размер блока = 6
        texts = [
            "",
            "а",
            "ровно6",
            "123456",
            "текст длиннее одного блока",
            "Строка с\nпереводом строки и\tтабуляцией.",
            "x" * 100,
        ]
        for text in texts:
            with self.subTest(length=len(text)):
                data = cbc_encrypt(key, text)
                self.assertEqual(len(data) % len(key), 0)
                self.assertGreaterEqual(len(data), 2 * len(key))
                self.assertEqual(cbc_decrypt(key, data), text)

    def test_random_iv_makes_ciphertext_randomized(self):
        key = "ключ"
        text = "Одинаковый текст"
        first = cbc_encrypt(key, text)
        second = cbc_encrypt(key, text)
        self.assertNotEqual(first, second)
        self.assertNotEqual(first[:len(key)], second[:len(key)])
        self.assertEqual(cbc_decrypt(key, first), text)
        self.assertEqual(cbc_decrypt(key, second), text)

    def test_fixed_iv_is_deterministic(self):
        key = "ключ"
        iv = "АБВГ"
        first = cbc_encrypt(key, "Повторяемый текст", iv=iv)
        second = cbc_encrypt(key, "Повторяемый текст", iv=iv)
        self.assertEqual(first, second)
        self.assertTrue(first.startswith(iv))

    def test_chaining_changes_repeated_blocks(self):
        key = "key1"
        iv = "IV00"
        # Три одинаковых блока открытого текста (по 4 символа) + полный блок дополнения.
        data = cbc_encrypt(key, "AAAA" + "AAAA" + "AAAA", iv=iv)
        ciphertext = data[len(key):]
        blocks = [ciphertext[i:i + len(key)] for i in range(0, len(ciphertext), len(key))]
        self.assertEqual(len(blocks), 4)
        # Без цепочки одинаковые блоки дали бы одинаковый шифротекст; с цепочкой
        # соседние одинаковые блоки шифруются по-разному. (Для учебного XOR-шифра
        # E_K(X)=X XOR K цепочка линейна, поэтому полного перемешивания нет:
        # в частности, C2 = IV при P1 = P2; это отмечено в README.)
        self.assertNotEqual(blocks[0], blocks[1])
        self.assertNotEqual(blocks[1], blocks[2])
        self.assertEqual(cbc_decrypt(key, data), "AAAAAAAAAAAA")

    def test_generate_iv(self):
        for length in (1, 4, 16):
            iv = generate_iv(length)
            self.assertEqual(len(iv), length)
            self.assertTrue(all(0 <= ord(ch) <= 0xFFFF for ch in iv))
        for bad in (0, -1, 65536, True, 2.5, "4"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    generate_iv(bad)  # type: ignore[arg-type]

    def test_tampered_padding_is_detected(self):
        key = "key1"
        data = cbc_encrypt(key, "test", iv="IV00")
        corrupted = data[:-1] + chr(ord(data[-1]) ^ 1)
        with self.assertRaises(ValueError):
            cbc_decrypt(key, corrupted)

    def test_invalid_ciphertext_lengths(self):
        key = "key1"
        valid = cbc_encrypt(key, "test", iv="IV00")
        for bad in ("", "IV00", "IV00VV:u9", valid[:-1], valid + "x"):
            with self.subTest(length=len(bad)):
                with self.assertRaises(ValueError):
                    cbc_decrypt(key, bad)
                with self.assertRaises(ValueError):
                    split_iv_and_ciphertext(key, bad)

    def test_invalid_key_iv_and_text(self):
        with self.assertRaises(ValueError):
            cbc_encrypt("", "текст")
        with self.assertRaises(ValueError):
            cbc_decrypt("", "данные")
        with self.assertRaises(ValueError):
            cbc_encrypt("x" * 65536, "текст")
        with self.assertRaises(ValueError):
            cbc_encrypt("key1", "текст", iv="abc")
        with self.assertRaises(ValueError):
            cbc_encrypt("key1", "текст", iv="абвгд")
        with self.assertRaises(ValueError):
            cbc_encrypt("key1", "текст", iv="\U0001F600")
        with self.assertRaises(ValueError):
            cbc_encrypt("key1", "\U0001F600")
        with self.assertRaises(ValueError):
            cbc_encrypt("key1", 123)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cbc_decrypt("key1", 123)  # type: ignore[arg-type]

    def test_block_size_one(self):
        key = "к"
        for text in ("", "а", "абвг"):
            with self.subTest(text=text):
                data = cbc_encrypt(key, text)
                self.assertEqual(cbc_decrypt(key, data), text)
                self.assertEqual(len(data) % 1, 0)


if __name__ == "__main__":
    unittest.main()
