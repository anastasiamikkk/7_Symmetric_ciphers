#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Командная строка для всех шифров лабораторной работы № 7.

Соглашение о форматах:
  * открытый текст, ключи-пароли (--key) и результаты расшифрования — обычные
    строки UTF-8 (символы BMP, 0x0000..0xFFFF);
  * шифротекст, ключ OTP, вектор инициализации (--iv) — hex-представление
    кодовых единиц: по 4 hex-цифры на символ (см. encoding.py).

Примеры:
  python -X utf8 cli.py caesar-encrypt --key 7 --text "Привет, мир!"
  python -X utf8 cli.py caesar-crack --text "0427043a043e043d..." --show-key
  python -X utf8 cli.py vigenere-encrypt --key "ключ" --text "Привет!"
  python -X utf8 cli.py vigenere-xor-encrypt --key "ключ" --text "Привет!"
  python -X utf8 cli.py otp-key --length 16 --output key.hex
  python -X utf8 cli.py otp-encrypt --key-file key.hex --text "Привет!"
  python -X utf8 cli.py cbc-encrypt --key "секрет" --text "Привет!" --show-iv
  python -X utf8 cli.py feistel-encrypt --key "секрет" --text "Привет!"
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from caesar import (
    caesar_decrypt,
    caesar_encrypt,
    find_caesar_key,
)
from cbc import cbc_decrypt, cbc_encrypt, split_iv_and_ciphertext
from encoding import text_from_hex, text_to_hex
from feistel import DEFAULT_ROUNDS, feistel_decrypt, feistel_encrypt
from vigenere import (
    vigenere_decrypt,
    vigenere_encrypt,
    xor_decrypt,
    xor_encrypt,
)
from vernam import generate_key, vernam_decrypt, vernam_encrypt


def _read_text_file(path: str) -> str:
    """Прочитать UTF-8 файл, не преобразуя переводы строк."""
    with open(path, "r", encoding="utf-8", newline="") as file:
        return file.read()


def _write_text_file(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as file:
        file.write(text)


def _add_input_options(parser: argparse.ArgumentParser, text_help: str) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--text", help=text_help + " (если не указан --input, читается stdin)")
    group.add_argument("--input", metavar="FILE", help="файл с входными данными (UTF-8); по умолчанию stdin")


def _add_output_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="файл для записи результата (UTF-8); по умолчанию результат выводится в stdout",
    )


def _read_data(args: argparse.Namespace) -> str:
    if args.text is not None:
        return args.text
    if args.input is not None:
        return _read_text_file(args.input)
    return sys.stdin.read()


def _read_hex_data(args: argparse.Namespace) -> str:
    return text_from_hex(_read_data(args))


def _emit(result: str, args: argparse.Namespace) -> None:
    if args.output:
        _write_text_file(args.output, result)
    else:
        sys.stdout.write(result + "\n")


# ---------- Обработчики подкоманд ----------

def cmd_caesar_encrypt(args: argparse.Namespace) -> str:
    return text_to_hex(caesar_encrypt(args.key, _read_data(args)))


def cmd_caesar_decrypt(args: argparse.Namespace) -> str:
    return caesar_decrypt(args.key, _read_hex_data(args))


def cmd_caesar_crack(args: argparse.Namespace) -> str:
    ciphertext = _read_hex_data(args)
    key = find_caesar_key(ciphertext)
    if args.show_key:
        print(f"Найденный ключ: {key}", file=sys.stderr)
    return caesar_decrypt(key, ciphertext)


def cmd_vigenere_encrypt(args: argparse.Namespace) -> str:
    return text_to_hex(vigenere_encrypt(args.key, _read_data(args)))


def cmd_vigenere_decrypt(args: argparse.Namespace) -> str:
    return vigenere_decrypt(args.key, _read_hex_data(args))


def cmd_vigenere_xor_encrypt(args: argparse.Namespace) -> str:
    return text_to_hex(xor_encrypt(args.key, _read_data(args)))


def cmd_vigenere_xor_decrypt(args: argparse.Namespace) -> str:
    return xor_decrypt(args.key, _read_hex_data(args))


def cmd_otp_key(args: argparse.Namespace) -> str | None:
    key_hex = text_to_hex(generate_key(args.length))
    if args.output:
        _write_text_file(args.output, key_hex + "\n")
        return None
    return key_hex


def cmd_otp_encrypt(args: argparse.Namespace) -> str:
    key = text_from_hex(_read_text_file(args.key_file))
    return text_to_hex(vernam_encrypt(key, _read_data(args)))


def cmd_otp_decrypt(args: argparse.Namespace) -> str:
    key = text_from_hex(_read_text_file(args.key_file))
    return vernam_decrypt(key, _read_hex_data(args))


def cmd_cbc_encrypt(args: argparse.Namespace) -> str:
    iv = text_from_hex(args.iv) if args.iv is not None else None
    data = cbc_encrypt(args.key, _read_data(args), iv=iv)
    if args.show_iv:
        iv_value, _ = split_iv_and_ciphertext(args.key, data)
        print(f"IV (hex): {text_to_hex(iv_value)}", file=sys.stderr)
    return text_to_hex(data)


def cmd_cbc_decrypt(args: argparse.Namespace) -> str:
    return cbc_decrypt(args.key, _read_hex_data(args))


def cmd_feistel_encrypt(args: argparse.Namespace) -> str:
    return text_to_hex(feistel_encrypt(args.key, _read_data(args), rounds=args.rounds))


def cmd_feistel_decrypt(args: argparse.Namespace) -> str:
    return feistel_decrypt(args.key, _read_hex_data(args), rounds=args.rounds)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description=(
            "Шифры лабораторной работы № 7: обобщённый Цезарь и его взлом, "
            "Вижинер (сложение и XOR), Вернам/OTP, цепочка блоков CBC, сеть Фейстеля."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Форматы: открытый текст и --key — обычные строки UTF-8 (BMP); "
            "шифротекст, --iv и файл ключа OTP — hex по 4 цифры на символ.\n"
            "Если не указаны --text/--input, данные читаются из stdin; "
            "результат по умолчанию выводится в stdout."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="КОМАНДА")

    # --- Цезарь ---
    p = subparsers.add_parser("caesar-encrypt", help="обобщённый шифр Цезаря: зашифровать")
    p.add_argument("--key", type=int, required=True, help="целочисленный сдвиг (любое целое, приводится по mod 65536)")
    _add_input_options(p, "открытый текст")
    _add_output_option(p)
    p.set_defaults(handler=cmd_caesar_encrypt)

    p = subparsers.add_parser("caesar-decrypt", help="обобщённый шифр Цезаря: расшифровать")
    p.add_argument("--key", type=int, required=True, help="целочисленный сдвиг")
    _add_input_options(p, "шифротекст в hex")
    _add_output_option(p)
    p.set_defaults(handler=cmd_caesar_decrypt)

    p = subparsers.add_parser("caesar-crack", help="взлом шифра Цезаря частотным анализом без ключа")
    _add_input_options(p, "шифротекст в hex")
    _add_output_option(p)
    p.add_argument("--show-key", action="store_true", help="вывести найденный ключ в stderr")
    p.set_defaults(handler=cmd_caesar_crack)

    # --- Вижинер ---
    p = subparsers.add_parser("vigenere-encrypt", help="шифр Вижинера (сложение по mod 65536): зашифровать")
    p.add_argument("--key", required=True, help="ключевая строка произвольной длины")
    _add_input_options(p, "открытый текст")
    _add_output_option(p)
    p.set_defaults(handler=cmd_vigenere_encrypt)

    p = subparsers.add_parser("vigenere-decrypt", help="шифр Вижинера (сложение): расшифровать")
    p.add_argument("--key", required=True, help="ключевая строка")
    _add_input_options(p, "шифротекст в hex")
    _add_output_option(p)
    p.set_defaults(handler=cmd_vigenere_decrypt)

    p = subparsers.add_parser("vigenere-xor-encrypt", help="Вижинер с операцией XOR (повторяющийся ключ): зашифровать")
    p.add_argument("--key", required=True, help="ключевая строка произвольной длины")
    _add_input_options(p, "открытый текст")
    _add_output_option(p)
    p.set_defaults(handler=cmd_vigenere_xor_encrypt)

    p = subparsers.add_parser("vigenere-xor-decrypt", help="Вижинер с операцией XOR: расшифровать")
    p.add_argument("--key", required=True, help="ключевая строка")
    _add_input_options(p, "шифротекст в hex")
    _add_output_option(p)
    p.set_defaults(handler=cmd_vigenere_xor_decrypt)

    # --- Вернам / OTP ---
    p = subparsers.add_parser("otp-key", help="сгенерировать случайный ключ OTP (secrets) и вывести его в hex")
    p.add_argument("--length", type=int, required=True, help="длина ключа в символах (равна длине сообщения)")
    p.add_argument("--output", metavar="FILE", help="файл для сохранения ключа (hex); по умолчанию stdout")
    p.set_defaults(handler=cmd_otp_key)

    p = subparsers.add_parser("otp-encrypt", help="шифр Вернама / OTP: зашифровать")
    p.add_argument("--key-file", required=True, metavar="FILE", help="файл ключа в hex; длина ключа должна совпадать с длиной текста")
    _add_input_options(p, "открытый текст")
    _add_output_option(p)
    p.set_defaults(handler=cmd_otp_encrypt)

    p = subparsers.add_parser("otp-decrypt", help="шифр Вернама / OTP: расшифровать")
    p.add_argument("--key-file", required=True, metavar="FILE", help="файл ключа в hex")
    _add_input_options(p, "шифротекст в hex")
    _add_output_option(p)
    p.set_defaults(handler=cmd_otp_decrypt)

    # --- CBC ---
    p = subparsers.add_parser("cbc-encrypt", help="цепочка блоков CBC (XOR + случайный IV): зашифровать")
    p.add_argument("--key", required=True, help="ключ; его длина равна размеру блока")
    p.add_argument("--iv", help="вектор инициализации в hex (длина равна длине ключа); по умолчанию случайный")
    _add_input_options(p, "открытый текст")
    _add_output_option(p)
    p.add_argument("--show-iv", action="store_true", help="вывести IV (hex) в stderr")
    p.set_defaults(handler=cmd_cbc_encrypt)

    p = subparsers.add_parser("cbc-decrypt", help="цепочка блоков CBC: расшифровать")
    p.add_argument("--key", required=True, help="ключ; его длина равна размеру блока")
    _add_input_options(p, "шифротекст в hex (IV || блоки)")
    _add_output_option(p)
    p.set_defaults(handler=cmd_cbc_decrypt)

    # --- Фейстель ---
    p = subparsers.add_parser("feistel-encrypt", help="сеть Фейстеля (32-битный блок, 2 символа): зашифровать")
    p.add_argument("--key", required=True, help="ключ-строка")
    p.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS, help=f"число раундов (по умолчанию {DEFAULT_ROUNDS})")
    _add_input_options(p, "открытый текст")
    _add_output_option(p)
    p.set_defaults(handler=cmd_feistel_encrypt)

    p = subparsers.add_parser("feistel-decrypt", help="сеть Фейстеля: расшифровать")
    p.add_argument("--key", required=True, help="ключ-строка")
    p.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS, help=f"число раундов (по умолчанию {DEFAULT_ROUNDS})")
    _add_input_options(p, "шифротекст в hex")
    _add_output_option(p)
    p.set_defaults(handler=cmd_feistel_decrypt)

    return parser


def configure_streams() -> None:
    """Настроить UTF-8 для stdin/stdout/stderr (особенно важно для Windows)."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def main(argv: Sequence[str] | None = None) -> int:
    configure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = args.handler(args)
    except (ValueError, OSError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2
    if result is not None:
        _emit(result, args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
