#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Кодирование строк в hex-представление кодовых единиц Unicode (0000..FFFF).

Все шифры лабораторной работы работают с кодовыми единицами 16-битного
диапазона BMP (0x0000..0xFFFF), как и описано в методичке: символы
преобразуются функциями ord()/chr(), а шифротекст может содержать
непечатаемые символы. Для безопасного вывода в консоль, сохранения в файл
и передачи между процессами используется hex-представление: каждому символу
соответствуют ровно 4 шестнадцатеричные цифры его кода.
"""

from __future__ import annotations

MODULUS = 65536


def validate_bmp(value: str, what: str = "текст") -> str:
    """Проверить, что строка состоит из символов диапазона 0x0000..0xFFFF."""
    if not isinstance(value, str):
        raise ValueError(f"{what} должен быть строкой")
    for ch in value:
        if ord(ch) >= MODULUS:
            raise ValueError(
                f"{what}: символ {ch!r} (U+{ord(ch):04X}) вне диапазона 0000..FFFF; "
                "шифры работают с 16-битными кодовыми единицами"
            )
    return value


def text_to_hex(text: str) -> str:
    """Преобразовать строку в hex-строку кодовых единиц (4 hex-цифры на символ)."""
    validate_bmp(text)
    return "".join(f"{ord(ch):04x}" for ch in text)


def text_from_hex(value: str) -> str:
    """Преобразовать hex-строку кодовых единиц обратно в строку.

    Пробелы, переводы строк и табуляция игнорируются, поэтому hex можно
    хранить в файле с переносами строк. Каждая группа из 4 hex-цифр задаёт
    один символ Unicode в диапазоне 0000..FFFF.
    """
    if not isinstance(value, str):
        raise ValueError("hex-представление должно быть строкой")
    cleaned = "".join(value.split())
    if not cleaned:
        return ""
    if len(cleaned) % 4 != 0:
        raise ValueError(
            "hex-строка должна состоять из групп по 4 hex-цифры; "
            f"получено {len(cleaned)} hex-цифр"
        )
    chars: list[str] = []
    for position in range(0, len(cleaned), 4):
        chunk = cleaned[position:position + 4]
        try:
            code = int(chunk, 16)
        except ValueError as error:
            raise ValueError(f"некорректная группа hex-цифр {chunk!r} (позиция {position + 1})") from error
        if not 0 <= code < MODULUS:
            raise ValueError(f"код {chunk} вне диапазона 0000..FFFF")
        chars.append(chr(code))
    return "".join(chars)
