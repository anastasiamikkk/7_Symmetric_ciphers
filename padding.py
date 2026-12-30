#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Дополнение текста до кратности размеру блока (аналог PKCS#7).

Шифры работы работают с кодовыми единицами Unicode 0x0000..0xFFFF, а не с
байтами, поэтому и дополнение строится из символов: если до размера блока
не хватает pad_len символов (1 <= pad_len <= block_size), в конец текста
добавляется ровно pad_len символов с кодом pad_len. При расшифровке длина
дополнения читается из последнего символа и проверяется по всем символам.
"""

from __future__ import annotations

from encoding import MODULUS, validate_bmp


def validate_block_size(block_size: int) -> int:
    """Проверить размер блока: целое число от 1 до 65535."""
    if isinstance(block_size, bool) or not isinstance(block_size, int):
        raise ValueError("размер блока должен быть целым числом")
    if not 1 <= block_size < MODULUS:
        raise ValueError(f"размер блока должен быть в диапазоне 1..{MODULUS - 1}")
    return block_size


def pad_text(text: str, block_size: int) -> str:
    """Дополнить текст до длины, кратной block_size."""
    validate_block_size(block_size)
    validate_bmp(text, "текст")
    # Если текст уже кратен размеру блока, добавляется полный блок дополнения.
    pad_len = block_size - (len(text) % block_size)
    return text + chr(pad_len) * pad_len


def unpad_text(padded: str, block_size: int) -> str:
    """Удалить и проверить дополнение, добавленное функцией pad_text."""
    validate_block_size(block_size)
    validate_bmp(padded, "расшифрованный текст")
    if not padded or len(padded) % block_size != 0:
        raise ValueError(
            "длина расшифрованного текста должна быть ненулевой и кратной размеру блока"
        )
    pad_len = ord(padded[-1])
    if not 1 <= pad_len <= block_size:
        raise ValueError(
            f"некорректное дополнение: последний символ имеет код {pad_len}, "
            f"ожидалось от 1 до {block_size}"
        )
    expected = chr(pad_len) * pad_len
    if padded[-pad_len:] != expected:
        raise ValueError("некорректное дополнение: символы в конце текста не совпадают")
    return padded[:-pad_len]
