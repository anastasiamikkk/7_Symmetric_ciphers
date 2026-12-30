# -*- coding: utf-8 -*-
"""Тесты hex-кодирования кодовых единиц Unicode (BMP)."""

import unittest

from encoding import text_from_hex, text_to_hex, validate_bmp


class EncodingTests(unittest.TestCase):
    def test_roundtrip(self):
        text = "Привет, мир!\n\tHello, 123 × — ёЁ"
        self.assertEqual(text_from_hex(text_to_hex(text)), text)

    def test_known_hex_values(self):
        self.assertEqual(text_to_hex("AB"), "00410042")
        self.assertEqual(text_to_hex("я"), "044f")
        self.assertEqual(text_from_hex("0041\n0042\t"), "AB")
        self.assertEqual(text_from_hex("  "), "")

    def test_special_codes(self):
        text = chr(0x0000) + chr(0xFFFF) + chr(0x0020)
        self.assertEqual(text_to_hex(text), "0000ffff0020")
        self.assertEqual(text_from_hex("0000ffff0020"), text)

    def test_empty_string(self):
        self.assertEqual(text_to_hex(""), "")
        self.assertEqual(text_from_hex(""), "")

    def test_validate_bmp(self):
        self.assertEqual(validate_bmp("обычный текст"), "обычный текст")
        with self.assertRaises(ValueError):
            validate_bmp("\U0001F600", "текст")
        with self.assertRaises(ValueError):
            validate_bmp(123, "текст")

    def test_invalid_hex(self):
        for value in ("123", "zzzz", "0041004", "12g4"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    text_from_hex(value)
        with self.assertRaises(ValueError):
            text_from_hex(None)  # type: ignore[arg-type]

    def test_non_bmp_symbol_rejected(self):
        with self.assertRaises(ValueError):
            text_to_hex("emoji \U0001F600")


if __name__ == "__main__":
    unittest.main()
