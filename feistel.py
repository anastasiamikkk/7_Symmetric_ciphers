#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Сеть Фейстеля (дополнительное задание (*)).

Учебная сбалансированная сеть Фейстеля с 32-битным блоком: блок — это пара
16-битных кодовых единиц (L, R), то есть два символа BMP. За один раунд:

    L' = R
    R' = L XOR F(R, K_i)

где F — раундовая функция, а K_i — раундовый подключ. Для 16 раундов
шифрование и расшифрование используют один и тот же алгоритм, но подключи
K_i применяются в прямом и обратном порядке:

    encryption: for i = 0..r-1:  (L, R) = (R, L XOR F(R, K_i))
    decryption: for i = r-1..0:  (L, R) = (R XOR F(L, K_i), L)

Обратимость сети Фейстеля не зависит от обратимости F: F может быть любой
функцией. В этой реализации подключи выводятся из строкового ключа с помощью
HMAC-SHA-256, а F(R, K_i) = первые 16 бит HMAC-SHA-256(K_i, R). Текст
дополняется до чётной длины (padding.py, размер блока 2).

Важно: 32-битный блок выбран для наглядности и работы с символами, а не для
промышленной стойкости — это учебная реализация. В реальных системах
используются стандартизованные шифры (AES и др.) с блоками 128 бит.
"""

from __future__ import annotations

import hashlib
import hmac

from encoding import validate_bmp
from padding import pad_text, unpad_text

DEFAULT_ROUNDS = 16
MAX_ROUNDS = 64
BLOCK_SIZE = 2


def _validate_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError("ключ должен быть строкой")
    if not key:
        raise ValueError("ключ не должен быть пустым")
    return validate_bmp(key, "ключ")


def _validate_rounds(rounds: int) -> int:
    if isinstance(rounds, bool) or not isinstance(rounds, int):
        raise ValueError("число раундов должно быть целым числом")
    if not 1 <= rounds <= MAX_ROUNDS:
        raise ValueError(f"число раундов должно быть в диапазоне 1..{MAX_ROUNDS}")
    return rounds


def _key_material(key: str) -> bytes:
    """Представить ключ как последовательность 16-битных кодов (big-endian)."""
    return b"".join(ord(ch).to_bytes(2, "big") for ch in key)


def _derive_round_keys(key: str, rounds: int) -> list[bytes]:
    material = _key_material(key)
    return [
        hmac.new(
            material,
            b"feistel-round:" + index.to_bytes(2, "big"),
            hashlib.sha256,
        ).digest()[:2]
        for index in range(rounds)
    ]


def _round_function(right: int, round_key: bytes) -> int:
    """F(R, K): 16-битное значение из HMAC-SHA-256 с ключом K."""
    digest = hmac.new(
        round_key,
        b"F:" + right.to_bytes(2, "big"),
        hashlib.sha256,
    ).digest()
    return int.from_bytes(digest[:2], "big")


def _crypt_blocks(text: str, round_keys: list[bytes], decrypt: bool) -> str:
    result: list[str] = []
    for offset in range(0, len(text), BLOCK_SIZE):
        left = ord(text[offset])
        right = ord(text[offset + 1])
        for round_key in reversed(round_keys) if decrypt else round_keys:
            if decrypt:
                left, right = right ^ _round_function(left, round_key), left
            else:
                left, right = right, left ^ _round_function(right, round_key)
        result.append(chr(left))
        result.append(chr(right))
    return "".join(result)


def feistel_encrypt(key: str, plaintext: str, rounds: int = DEFAULT_ROUNDS) -> str:
    """Зашифровать текст сетью Фейстеля; вернуть последовательность 32-битных блоков."""
    _validate_key(key)
    _validate_rounds(rounds)
    validate_bmp(plaintext, "текст")
    padded = pad_text(plaintext, BLOCK_SIZE)
    return _crypt_blocks(padded, _derive_round_keys(key, rounds), decrypt=False)


def feistel_decrypt(key: str, ciphertext: str, rounds: int = DEFAULT_ROUNDS) -> str:
    """Расшифровать текст, зашифрованный функцией feistel_encrypt."""
    _validate_key(key)
    _validate_rounds(rounds)
    validate_bmp(ciphertext, "шифротекст")
    if len(ciphertext) % BLOCK_SIZE != 0:
        raise ValueError(
            f"длина шифротекста ({len(ciphertext)}) должна быть чётной: "
            "блок сети Фейстеля состоит из двух символов"
        )
    decrypted = _crypt_blocks(ciphertext, _derive_round_keys(key, rounds), decrypt=True)
    return unpad_text(decrypted, BLOCK_SIZE)


__all__ = [
    "DEFAULT_ROUNDS",
    "MAX_ROUNDS",
    "BLOCK_SIZE",
    "feistel_encrypt",
    "feistel_decrypt",
]
