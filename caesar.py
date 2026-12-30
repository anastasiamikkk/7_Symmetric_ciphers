#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Обобщённый шифр Цезаря и его взлом частотным анализом.

Шифр Цезаря из методички: каждый символ строки (код ord(c)) смещается на
целое число key по модулю 65536; результат снова превращается в символ chr().
Дешифрование вычитает ключ по тому же модулю. Модуль 65536 удерживает коды
в пределах 16-битного диапазона BMP, поэтому chr() всегда применима.

Взлом: частотный анализ. Шифр Цезаря заменяет каждый символ одним и тем же
символом, поэтому частоты символов в шифротексте совпадают с частотами
исходного текста. В обычном тексте самый частый символ — пробел; кроме того,
для выбора лучшего варианта используется оценка по частотам букв русского и
английского языков (она помогает и на текстах без пробелов).
"""

from __future__ import annotations

from collections import Counter

from encoding import MODULUS, validate_bmp

SPACE_CODE = ord(" ")

# Частоты символов (в условных единицах на 1000 символов текста).
RUSSIAN_FREQ: dict[str, float] = {
    " ": 175.0,
    "о": 109.7, "е": 84.5, "а": 80.1, "и": 73.5, "н": 67.0, "т": 62.6,
    "с": 54.7, "р": 47.3, "в": 45.4, "л": 44.0, "к": 34.9, "м": 32.1,
    "д": 29.8, "п": 28.1, "у": 26.2, "я": 20.1, "ы": 19.0, "ь": 17.4,
    "г": 17.0, "з": 16.5, "б": 15.9, "ч": 14.4, "й": 12.1, "х": 9.7,
    "ж": 9.4, "ш": 7.3, "ю": 6.4, "ц": 4.8, "щ": 3.6, "э": 3.2,
    "ф": 2.6, "ъ": 0.4, "ё": 0.4,
}
ENGLISH_FREQ: dict[str, float] = {
    " ": 180.0,
    "e": 127.0, "t": 91.0, "a": 82.0, "o": 75.0, "i": 70.0, "n": 67.0,
    "s": 63.0, "h": 61.0, "r": 60.0, "d": 43.0, "l": 40.0, "c": 28.0,
    "u": 28.0, "m": 24.0, "w": 24.0, "f": 22.0, "g": 20.0, "y": 20.0,
    "p": 19.0, "b": 15.0, "v": 10.0, "k": 8.0, "j": 2.0, "x": 2.0,
    "q": 1.0, "z": 1.0,
}
COMBINED_FREQ: dict[str, float] = {**RUSSIAN_FREQ, **ENGLISH_FREQ}
# Частые буквы-цели для дополнительных кандидатов (тексты без пробелов).
COMMON_TARGETS = "оеаинтсрвлetаoinshrdlu"

PUNCTUATION = set(".,!?;:-—–…«»\"'()[]{}<>/\\|_+=*&^%$#@`~")
CONTROL_SYMBOLS = set("\n\r\t")


def caesar_encrypt(key: int, text: str) -> str:
    """Зашифровать текст обобщённым шифром Цезаря: c = (ord(m) + key) mod 65536."""
    if isinstance(key, bool) or not isinstance(key, int):
        raise ValueError("ключ шифра Цезаря должен быть целым числом")
    validate_bmp(text)
    shift = key % MODULUS
    return "".join(chr((ord(ch) + shift) % MODULUS) for ch in text)


def caesar_decrypt(key: int, ciphertext: str) -> str:
    """Расшифровать текст шифра Цезаря: m = (ord(c) - key) mod 65536."""
    if isinstance(key, bool) or not isinstance(key, int):
        raise ValueError("ключ шифра Цезаря должен быть целым числом")
    validate_bmp(ciphertext)
    shift = key % MODULUS
    return "".join(chr((ord(ch) - shift) % MODULUS) for ch in ciphertext)


# Имена из методички: encrypt(k, m) и decrypt(k, c).
encrypt = caesar_encrypt
decrypt = caesar_decrypt


def frequency_table(text: str, limit: int | None = None) -> list[tuple[str, int]]:
    """Вернуть символы текста и число их вхождений по убыванию частоты."""
    if limit is not None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit должен быть положительным целым числом или None")
    counts = Counter(text)
    # При равной частоте порядок стабилизируем по коду символа.
    ordered = sorted(counts.items(), key=lambda item: (-item[1], ord(item[0])))
    return ordered[:limit] if limit is not None else ordered


def score_text(text: str) -> float:
    """Оценка «похожести на осмысленный текст» по частотам символов.

    Чем выше оценка, тем больше в тексте частых букв и пробелов и меньше
    редких/управляющих символов. Используется как критерий выбора ключа.
    """
    score = 0.0
    for ch in text:
        low = ch.lower()
        weight = COMBINED_FREQ.get(low)
        if weight is not None:
            score += weight
            continue
        if ch in CONTROL_SYMBOLS:
            score += 30.0
        elif ch.isalpha():
            # Буква, которой нет в таблицах (например, из другого алфавита).
            score -= 25.0
        elif ch in PUNCTUATION:
            score -= 1.5
        elif ch.isdigit():
            score -= 2.0
        elif ord(ch) < 32 or 0xD800 <= ord(ch) <= 0xDFFF:
            # Управляющие символы и суррогаты — признак неверного ключа.
            score -= 150.0
        else:
            score -= 10.0
    return score


def find_caesar_key(ciphertext: str) -> int:
    """Подобрать ключ шифра Цезаря частотным анализом без знания ключа.

    Основная гипотеза: самый частый символ шифротекста соответствует пробелу.
    Так как c = (m + key) mod 65536, то key = (ord(c) - ord(' ')) mod 65536.
    Дополнительно рассматриваются отображения частых символов шифротекста в
    частые буквы русского и английского алфавитов (key = ord(c) - ord(буква));
    из всех кандидатов выбирается ключ, дающий расшифровку с максимальной
    оценкой score_text.
    """
    validate_bmp(ciphertext, "шифротекст")
    if not ciphertext:
        raise ValueError("шифротекст пуст — частотный анализ невозможен")
    table = frequency_table(ciphertext)
    top_chars = [ch for ch, _ in table[:10]]
    candidates: list[int] = []
    seen: set[int] = set()

    def add_candidate(key: int) -> None:
        normalized = key % MODULUS
        if normalized not in seen:
            seen.add(normalized)
            candidates.append(normalized)

    # Приоритетные кандидаты: самый частый символ шифротекста — пробел,
    # то есть key = ord(шифросимвол) - ord(' ') (mod 65536).
    for ch in top_chars[:5]:
        add_candidate(ord(ch) - SPACE_CODE)
    # Дополнительные кандидаты: частый символ шифротекста соответствует
    # частой букве открытого текста: key = ord(шифросимвол) - ord(буква).
    # Это помогает и на текстах без пробелов.
    target_codes = [ord(ch) for ch in dict.fromkeys(COMMON_TARGETS)]
    for ch in top_chars[:5]:
        for target in target_codes:
            add_candidate(ord(ch) - target)

    best_key = candidates[0]
    best_score = score_text(caesar_decrypt(best_key, ciphertext))
    for key in candidates[1:]:
        current = score_text(caesar_decrypt(key, ciphertext))
        if current > best_score + 1e-9:
            best_key, best_score = key, current
    return best_key


def crack_caesar(ciphertext: str) -> str:
    """Восстановить текст, зашифрованный шифром Цезаря, без знания ключа."""
    return caesar_decrypt(find_caesar_key(ciphertext), ciphertext)


crack = crack_caesar
