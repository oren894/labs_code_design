#!/usr/bin/env python3
"""Vigenere decryption: python3 vigenere_decrypt.py KEY input_file output_file
Only English letters are shifted; every other character is copied as-is and
does not advance the key position."""
import sys


def decrypt(text: str, key: str) -> str:
    key = key.lower()
    out, i = [], 0
    for ch in text:
        if ch.isalpha() and ch.isascii():
            base = ord('A') if ch.isupper() else ord('a')
            shift = ord(key[i % len(key)]) - ord('a')
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            i += 1
        else:
            out.append(ch)
    return ''.join(out)


if __name__ == "__main__":
    key, in_path, out_path = sys.argv[1:4]
    with open(in_path, encoding="utf-8") as f:
        text = f.read()
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(decrypt(text, key))
