#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Шифр Вернама и одноразовый блокнот (One-Time Pad, OTP).

Шифр Вернама складывает каждый символ открытого текста с соответствующим
символом ключа операцией XOR: c[i] = m[i] XOR k[i]. Операция XOR обратна
самой себе (m[i] = c[i] XOR k[i]), а результат XOR двух 16-битных кодов
снова лежит в диапазоне 0x0000..0xFFFF.

Чтобы шифр обладал абсолютной стойкостью (одноразовый блокнот), ключ должен:
  1) иметь ту же длину, что и сообщение (в этой реализации длина проверяется);
  2) состоять из равномерно случайных символов (generate_key использует
     криптографически стойкий генератор secrets);
  3) использоваться только один раз и храниться в секрете.

Повторное использование ключа OTP раскрывает открытый текст: для двух
шифротекстов c1 = m1 XOR k и c2 = m2 XOR k их XOR равен m1 XOR m2 и уже не
зависит от ключа. Шифр Вернама с более коротким ключом, повторяемым по кругу,
реализован в vigenere.py (xor_encrypt / xor_decrypt).
"""

from __future__ import annotations

import secrets

from encoding import MODULUS, validate_bmp


def generate_key(length: int) -> str:
    """Сгенерировать случайный ключ OTP длины length (символы 0x0000..0xFFFF)."""
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("длина ключа должна быть целым числом")
    if length < 0:
        raise ValueError("длина ключа не может быть отрицательной")
    return "".join(chr(secrets.randbelow(MODULUS)) for _ in range(length))


def _validate_pair(key: str, text: str, what: str) -> None:
    if not isinstance(key, str):
        raise ValueError("ключ должен быть строкой")
    validate_bmp(key, "ключ")
    validate_bmp(text, what)
    if len(key) != len(text):
        raise ValueError(
            f"длина ключа ({len(key)}) должна совпадать с длиной текста ({len(text)}): "
            "в шифре Вернама ключ используется посимвольно и не повторяется"
        )


def vernam_encrypt(key: str, text: str) -> str:
    """Зашифровать текст шифром Вернама: c[i] = m[i] XOR k[i]."""
    _validate_pair(key, text, "текст")
    return "".join(chr(ord(ch) ^ ord(key[index])) for index, ch in enumerate(text))


def vernam_decrypt(key: str, ciphertext: str) -> str:
    """Расшифровать текст шифра Вернама: m[i] = c[i] XOR k[i]."""
    _validate_pair(key, ciphertext, "шифротекст")
    return "".join(chr(ord(ch) ^ ord(key[index])) for index, ch in enumerate(ciphertext))


# Имена из методички: encrypt(k, m) и decrypt(k, c).
encrypt = vernam_encrypt
decrypt = vernam_decrypt

# Явные имена для дополнительного задания «OTP (one time pad)».
otp_generate_key = generate_key
otp_encrypt = vernam_encrypt
otp_decrypt = vernam_decrypt

__all__ = [
    "encrypt",
    "decrypt",
    "generate_key",
    "vernam_encrypt",
    "vernam_decrypt",
    "otp_generate_key",
    "otp_encrypt",
    "otp_decrypt",
]
