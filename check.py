#!/usr/bin/env python3
"""Check your answer to a puzzle.

    python check.py 01 "your answer"

Needs nothing but Python 3. Answers aren't case-sensitive and spaces are
ignored, so "22, 80" and "22,80" count as the same answer.
"""

import hashlib
import sys

# SHA-256 of "packet-puzzles/<number>/<answer>". This only keeps you from
# spoiling an answer by glancing at this file; it isn't meant to be secure.
ANSWERS = {
    "01": "d03c788ca3b70330213bf1a7a91f3216294de82f3da8ea805b14e8a0b4bd2657",
    "02": "b83876e2d02abb086ec4ca5514c32863c6fd17b835efad54c6e0fd22f118c788",
    "03": "434df047ffd2548360bde5ddf1bd26f657bc1caa68d51e8a2c8c1cf034975904",
    "04": "4d07c682506df7807938887ed7dbb6fd28ffadd7e39e1b9ffb118f039de9727f",
    "05": "cb2f81ff22f91f92bd55730b454a21fffb77c3a4da3074552b55bf6dfc154ec4",
    "06": "802fb4ff4faca66a4ee25f2bc99c9ed85ffde630b60bdc1bcfc41972acd48fa5",
}


def normalize(answer):
    return "".join(answer.split()).lower()


def digest(number, answer):
    return hashlib.sha256(f"packet-puzzles/{number}/{normalize(answer)}".encode()).hexdigest()


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print('usage: python check.py <puzzle number> "<your answer>"')
        return 2
    number = args[0].zfill(2)
    if number not in ANSWERS:
        print(f"There's no puzzle {args[0]}. They go from 01 to {max(ANSWERS)}.")
        return 2
    if digest(number, args[1]) == ANSWERS[number]:
        print("Correct.")
        return 0
    print("Not quite. Check the answer format in the puzzle's README and try again.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
