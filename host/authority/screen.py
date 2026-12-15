"""The device's screens for a message, computed exactly as
main/authority_pages.c does, so the host knows in advance what the device
will show, and whether it will refuse.

The device chooses every line break itself and never puts one next to a
space, so each space sits inside a line where it is visible and the lines
read back as exactly the message.  Text with no such break point within a
line's width (for example "a b a b a b ...") cannot be shown that way, and
the device refuses it.
"""

from typing import List, Optional, Tuple

from .font import ADVANCE, XDELTA

TEXT_WIDTH = 228
TEXT_LINES = 5
BODY_MAX = 100  # a page body is shorter than this
INF = float('inf')


def text_lines(s: str):
    x, lines = 0, 1
    for ch in s:
        if ch == '\n':
            lines, x = lines + 1, 0
            continue
        c = ord(ch)
        if not 0x20 <= c <= 0x7E:
            return INF
        if x + XDELTA[c - 0x20] > TEXT_WIDTH - 1:
            lines, x = lines + 1, 0
        x += ADVANCE[c - 0x20]
    return lines


def fits(body: str) -> bool:
    return len(body) < BODY_MAX and text_lines(body) <= TEXT_LINES


class _Overflow(Exception):
    pass


def _value_pages(title: str, head: str, value: str) -> List[Tuple[str, str]]:
    pages, pos, first = [], 0, True
    while True:
        body = f'{head}:' if first else f'{head} (cont.):'
        lines, start = text_lines(body), pos
        while pos < len(value) and lines < TEXT_LINES:
            n = 0
            while pos + n < len(value) and len(body) + 1 + (n + 1) < BODY_MAX and \
                    text_lines(value[pos:pos + n + 1]) == 1:
                n += 1
            if n == 0:
                break
            if pos + n < len(value):
                while n > 1 and (value[pos + n - 1] == ' ' or value[pos + n] == ' '):
                    n -= 1
                if value[pos + n - 1] == ' ' or value[pos + n] == ' ':
                    break
            body += '\n' + value[pos:pos + n]
            pos += n
            lines += 1
        if pos == start and pos < len(value):
            raise _Overflow
        if not fits(body):
            raise _Overflow
        pages.append((title, body))
        first = False
        if pos >= len(value):
            return pages


def message_pages(context: str, index: int, message: str, hash32: bytes) -> Optional[List[Tuple[str, str]]]:
    """The pages the device shows before signing, or None if it would refuse."""
    try:
        pages = _value_pages('Sign', 'Sign for', context)
        if index:
            pages.append(('Sign', f'Using your key:\n#{index}'))
        pages += _value_pages('Message', 'Message', message)
        pages.append(('Confirm', f'Sign this message?\nID {hash32[:4].hex()}'))
    except _Overflow:
        return None
    return pages if all(fits(b) for _, b in pages) else None
