#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Шифр Вижинера и его вариант с операцией XOR (повторяющийся ключ).

Ключ — строка произвольной длины. Его коды ord(k[i]) «размножаются» на всю
длину текста по кругу: для позиции i берётся key[i % len(key)]. В классическом
варианте из методички коды складываются по модулю 65536, в варианте XOR —
складываются побитово исключающим ИЛИ. Оба варианта обратимы: для расшифровки
из кода символа вычитается код ключа (по модулю) либо повторно применяется XOR.

Важно: повторяющийся ключ (как в Вижинере, так и в XOR-варианте) не является
одноразовым блокнотом; при достаточной длине шифротекста он уязвим к анализу.
Стойкий вариант с одноразовым случайным ключом реализован в модуле vernam.py.
"""

from __future__ import annotations

from encoding import MODULUS, validate_bmp


def _validate_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError("ключ должен быть строкой")
    if not key:
        raise ValueError("ключ не должен быть пустым")
    return validate_bmp(key, "ключ")


def vigenere_encrypt(key: str, text: str) -> str:
    """Зашифровать текст шифром Вижинера: c[i] = (m[i] + k[i mod n]) mod 65536."""
    _validate_key(key)
    validate_bmp(text, "текст")
    key_len = len(key)
    return "".join(
        chr((ord(ch) + ord(key[index % key_len])) % MODULUS)
        for index, ch in enumerate(text)
    )


def vigenere_decrypt(key: str, ciphertext: str) -> str:
    """Расшифровать текст шифра Вижинера: m[i] = (c[i] - k[i mod n]) mod 65536."""
    _validate_key(key)
    validate_bmp(ciphertext, "шифротекст")
    key_len = len(key)
    return "".join(
        chr((ord(ch) - ord(key[index % key_len])) % MODULUS)
        for index, ch in enumerate(ciphertext)
    )


def xor_encrypt(key: str, text: str) -> str:
    """Зашифровать текст повторяющимся ключом с операцией XOR (шифр Виженера-XOR)."""
    _validate_key(key)
    validate_bmp(text, "текст")
    key_len = len(key)
    return "".join(
        chr(ord(ch) ^ ord(key[index % key_len]))
        for index, ch in enumerate(text)
    )


def xor_decrypt(key: str, ciphertext: str) -> str:
    """Расшифровать текст, зашифрованный повторяющимся ключом с операцией XOR.

    XOR обратен сам себе, поэтому расшифрование совпадает с зашифрованием.
    """
    return xor_encrypt(key, ciphertext)


# Имена из методички: encrypt(k, m) и decrypt(k, c).
encrypt = vigenere_encrypt
decrypt = vigenere_decrypt

# Синонимы с явным указанием режима.
vigenere_xor_encrypt = xor_encrypt
vigenere_xor_decrypt = xor_decrypt

__all__ = [
    "encrypt",
    "decrypt",
    "vigenere_encrypt",
    "vigenere_decrypt",
    "xor_encrypt",
    "xor_decrypt",
    "vigenere_xor_encrypt",
    "vigenere_xor_decrypt",
]
