#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Шифр цепочки блоков (Cipher Block Chaining, CBC) на основе XOR-шифра.

Размер блока равен длине ключа. Открытый текст дополняется до длины, кратной
размеру блока (см. padding.py), после чего каждый блок шифруется так:

    C[0] = P[0] XOR IV  XOR K
    C[i] = P[i] XOR C[i-1] XOR K,  i > 0

Здесь E_K(X) = X XOR K — шифрование блока ключом (XOR-вариант из методички),
IV — случайный вектор инициализации той же длины, что и ключ. Первый блок
«смешивается» со случайным IV, а каждый следующий — с предыдущим блоком
шифротекста, поэтому одинаковые блоки открытого текста дают разные блоки
шифротекста.

Расшифрование обратно:

    P[i] = C[i] XOR C[i-1] XOR K,  где C[-1] = IV.

Как и сказано в методичке, IV не является секретом и передаётся вместе с
шифротекстом: функции возвращают одну строку IV || C[0] || C[1] || ...,
первые len(key) символов которой — IV. В файл/консоль результат сохраняется
в hex-представлении (см. encoding.py).
"""

from __future__ import annotations

import secrets

from encoding import MODULUS, validate_bmp
from padding import pad_text, unpad_text


def _validate_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError("ключ должен быть строкой")
    if not key:
        raise ValueError("ключ не должен быть пустым")
    if len(key) >= MODULUS:
        raise ValueError(
            f"длина ключа должна быть не больше {MODULUS - 1} символов: "
            "размер блока равен длине ключа и кодируется одним символом дополнения"
        )
    return validate_bmp(key, "ключ")


def _validate_iv(iv: str, block_size: int) -> str:
    if not isinstance(iv, str):
        raise ValueError("вектор инициализации должен быть строкой")
    validate_bmp(iv, "вектор инициализации")
    if len(iv) != block_size:
        raise ValueError(
            f"длина вектора инициализации ({len(iv)}) должна совпадать "
            f"с длиной ключа ({block_size})"
        )
    return iv


def generate_iv(length: int) -> str:
    """Сгенерировать случайный IV из length символов (коды 0x0000..0xFFFF)."""
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("длина вектора инициализации должна быть целым числом")
    if not 1 <= length < MODULUS:
        raise ValueError(f"длина вектора инициализации должна быть в диапазоне 1..{MODULUS - 1}")
    return "".join(chr(secrets.randbelow(MODULUS)) for _ in range(length))


def _xor_three(left: str, middle: str, right: str) -> str:
    """Поблочно вычислить left XOR middle XOR right (все строки одной длины)."""
    return "".join(
        chr(ord(a) ^ ord(b) ^ ord(c))
        for a, b, c in zip(left, middle, right)
    )


def split_iv_and_ciphertext(key: str, data: str) -> tuple[str, str]:
    """Разделить результат cbc_encrypt на IV и собственно шифротекст."""
    _validate_key(key)
    validate_bmp(data, "шифротекст")
    block_size = len(key)
    if len(data) % block_size != 0 or len(data) < 2 * block_size:
        raise ValueError(
            "шифротекст CBC должен состоять из IV и хотя бы одного блока: "
            f"длина {len(data)} не кратна размеру блока {block_size} или слишком мала"
        )
    return data[:block_size], data[block_size:]


def cbc_encrypt(key: str, plaintext: str, iv: str | None = None) -> str:
    """Зашифровать текст в режиме CBC; вернуть IV || шифротекст.

    Если iv не задан, генерируется случайный вектор инициализации длины ключа.
    Для воспроизводимости (например, в тестах) можно передать собственный IV.
    """
    _validate_key(key)
    validate_bmp(plaintext, "текст")
    block_size = len(key)
    current_iv = generate_iv(block_size) if iv is None else _validate_iv(iv, block_size)

    padded = pad_text(plaintext, block_size)
    previous = current_iv
    cipher_blocks: list[str] = []
    for offset in range(0, len(padded), block_size):
        block = padded[offset:offset + block_size]
        encrypted = _xor_three(block, previous, key)
        cipher_blocks.append(encrypted)
        previous = encrypted
    return current_iv + "".join(cipher_blocks)


def cbc_decrypt(key: str, data: str) -> str:
    """Расшифровать строку IV || шифротекст, созданную функцией cbc_encrypt."""
    _validate_key(key)
    iv, ciphertext = split_iv_and_ciphertext(key, data)
    block_size = len(key)

    previous = iv
    plain_blocks: list[str] = []
    for offset in range(0, len(ciphertext), block_size):
        block = ciphertext[offset:offset + block_size]
        plain_blocks.append(_xor_three(block, previous, key))
        previous = block
    return unpad_text("".join(plain_blocks), block_size)


__all__ = [
    "generate_iv",
    "split_iv_and_ciphertext",
    "cbc_encrypt",
    "cbc_decrypt",
]
