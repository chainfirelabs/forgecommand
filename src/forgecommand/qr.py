"""A small, dependency-free QR Code encoder (Stage 17a.2, D-028 addendum).

Byte mode only, error correction level M, versions 1 to 10, with the standard's mask selection (the mask whose penalty score is lowest; the first on a
tie).  That is enough for a device sign-in link or a long passphrase and keeps ForgeCommand free of a third-party dependency for something that only
ever draws a picture of text the person is about to be shown anyway.

``encode(text)`` returns a ``QrCode``; ``QrCode.svg()`` is the picture for the dashboard (it is shown as an image, never inserted as markup) and
``QrCode.terminal()`` is the picture for a terminal (Unicode half blocks, two modules per character row).

Nothing here stores, logs or sends the text it encodes.
"""
from __future__ import annotations

from dataclasses import dataclass

MIN_VERSION = 1
MAX_VERSION = 10
ECC_LEVEL = "M"
_ECC_FORMAT_BITS = 0   # level M
# Index by version (0 is unused): error correction codewords per block, and number of blocks, for level M.
_ECC_CODEWORDS_PER_BLOCK = (-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
_NUM_BLOCKS = (-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5)


class QrTooLong(ValueError):
    """The text does not fit in the largest supported code."""


def _raw_data_modules(version: int) -> int:
    result = (16 * version + 128) * version + 64
    if version >= 2:
        align = version // 7 + 2
        result -= (25 * align - 10) * align - 55
        if version >= 7:
            result -= 36
    return result


def _data_codewords(version: int) -> int:
    return _raw_data_modules(version) // 8 - _ECC_CODEWORDS_PER_BLOCK[version] * _NUM_BLOCKS[version]


def capacity_bytes(version: int) -> int:
    """How many bytes of text a code of this version holds in byte mode at level M."""
    count_bits = 8 if version <= 9 else 16
    return (_data_codewords(version) * 8 - 4 - count_bits) // 8


# ------------------------------------------------------------------------------------------------ Reed-Solomon over GF(256)
def _gf_multiply(x: int, y: int) -> int:
    result = 0
    for bit in range(7, -1, -1):
        result = (result << 1) ^ ((result >> 7) * 0x11D)
        result ^= ((y >> bit) & 1) * x
    return result & 0xFF


def _generator(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for index in range(degree):
            result[index] = _gf_multiply(result[index], root)
            if index + 1 < degree:
                result[index] ^= result[index + 1]
        root = _gf_multiply(root, 2)
    return result


def _remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for index, coefficient in enumerate(divisor):
            result[index] ^= _gf_multiply(coefficient, factor)
    return result


# ------------------------------------------------------------------------------------------------ the code
@dataclass(frozen=True)
class QrCode:
    version: int
    mask: int
    modules: tuple[tuple[bool, ...], ...]   # modules[y][x]; True is a dark module

    @property
    def size(self) -> int:
        return len(self.modules)

    def svg(self, border: int = 4) -> str:
        """The code as a small SVG picture (dark modules on a white square, with the quiet zone)."""
        total = self.size + 2 * border
        parts: list[str] = []
        for y, row in enumerate(self.modules):
            x = 0
            while x < self.size:
                if row[x]:
                    start = x
                    while x < self.size and row[x]:
                        x += 1
                    parts.append(f"M{start + border},{y + border}h{x - start}v1h-{x - start}z")
                else:
                    x += 1
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" width="{total * 6}" height="{total * 6}" shape-rendering="crispEdges">'
                f'<rect width="{total}" height="{total}" fill="#ffffff"/><path d="{"".join(parts)}" fill="#000000"/></svg>')

    def terminal(self, border: int = 2) -> str:
        """The code for a terminal: half blocks, two module rows to a line.  Light modules (and the quiet zone) are the filled ones, so the code is
        dark on light on a terminal with a dark background."""
        size = self.size
        def dark(x: int, y: int) -> bool:
            return 0 <= x < size and 0 <= y < size and self.modules[y][x]
        lines = []
        for y in range(-border, size + border, 2):
            line = []
            for x in range(-border, size + border):
                top, bottom = dark(x, y), dark(x, y + 1)
                line.append(" " if top and bottom else "▄" if top else "▀" if bottom else "█")
            lines.append("".join(line))
        return "\n".join(lines)


def _bits(value: int, count: int) -> list[int]:
    return [(value >> index) & 1 for index in range(count - 1, -1, -1)]


def _version_for(length: int) -> int:
    for version in range(MIN_VERSION, MAX_VERSION + 1):
        if length <= capacity_bytes(version):
            return version
    raise QrTooLong(f"{length} bytes do not fit in a version-{MAX_VERSION} QR code ({capacity_bytes(MAX_VERSION)} bytes at level {ECC_LEVEL}).")


def _codewords(data: bytes, version: int) -> list[int]:
    bits: list[int] = _bits(0b0100, 4) + _bits(len(data), 8 if version <= 9 else 16)
    for byte in data:
        bits += _bits(byte, 8)
    capacity = _data_codewords(version) * 8
    bits += [0] * min(4, capacity - len(bits))
    bits += [0] * (-len(bits) % 8)
    words = [int("".join(map(str, bits[index:index + 8])), 2) for index in range(0, len(bits), 8)]
    pad = 0xEC
    while len(words) < _data_codewords(version):
        words.append(pad)
        pad ^= 0xEC ^ 0x11
    blocks, parity = _NUM_BLOCKS[version], _ECC_CODEWORDS_PER_BLOCK[version]
    raw = _raw_data_modules(version) // 8
    short_blocks = blocks - raw % blocks
    short_length = raw // blocks
    divisor = _generator(parity)
    split: list[list[int]] = []
    position = 0
    for index in range(blocks):
        length = short_length - parity + (0 if index < short_blocks else 1)
        chunk = words[position:position + length]
        position += length
        check = _remainder(chunk, divisor)
        split.append(chunk + ([0] if index < short_blocks else []) + check)   # a short block gets a placeholder that interleaving skips
    out: list[int] = []
    for index in range(len(split[-1])):
        for number, block in enumerate(split):
            if index != short_length - parity or number >= short_blocks:
                out.append(block[index])
    return out


class _Builder:
    def __init__(self, version: int) -> None:
        self.version = version
        self.size = version * 4 + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.function = [[False] * self.size for _ in range(self.size)]
        self._draw_function_patterns()

    def _set(self, x: int, y: int, dark: bool) -> None:
        self.modules[y][x] = dark
        self.function[y][x] = True

    def _finder(self, cx: int, cy: int) -> None:
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < self.size and 0 <= y < self.size:
                    distance = max(abs(dx), abs(dy))
                    self._set(x, y, distance not in (2, 4))

    def _alignment(self, cx: int, cy: int) -> None:
        for dy in range(-2, 3):
            for dx in range(-2, 3):
                self._set(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

    def _alignment_positions(self) -> list[int]:
        if self.version == 1:
            return []
        count = self.version // 7 + 2
        step = (self.version * 8 + count * 3 + 5) // (count * 4 - 4) * 2
        return [6] + [self.size - 7 - index * step for index in range(count - 2, -1, -1)]

    def _draw_function_patterns(self) -> None:
        for index in range(self.size):
            self._set(6, index, index % 2 == 0)
            self._set(index, 6, index % 2 == 0)
        self._finder(3, 3)
        self._finder(self.size - 4, 3)
        self._finder(3, self.size - 4)
        positions = self._alignment_positions()
        last = len(positions) - 1
        for i, cy in enumerate(positions):
            for j, cx in enumerate(positions):
                if not ((i == 0 and j == 0) or (i == 0 and j == last) or (i == last and j == 0)):
                    self._alignment(cx, cy)
        self._format(0)   # reserves the format areas; rewritten with the real mask later
        self._version_info()

    def _format(self, mask: int) -> None:
        data = _ECC_FORMAT_BITS << 3 | mask
        remainder = data
        for _ in range(10):
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537)
        bits = (data << 10 | remainder) ^ 0x5412
        bit = lambda index: ((bits >> index) & 1) != 0   # noqa: E731
        for index in range(6):
            self._set(8, index, bit(index))
        self._set(8, 7, bit(6))
        self._set(8, 8, bit(7))
        self._set(7, 8, bit(8))
        for index in range(9, 15):
            self._set(14 - index, 8, bit(index))
        for index in range(8):
            self._set(self.size - 1 - index, 8, bit(index))
        for index in range(8, 15):
            self._set(8, self.size - 15 + index, bit(index))
        self._set(8, self.size - 8, True)

    def _version_info(self) -> None:
        if self.version < 7:
            return
        remainder = self.version
        for _ in range(12):
            remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1F25)
        bits = self.version << 12 | remainder
        for index in range(18):
            dark = ((bits >> index) & 1) != 0
            a, b = self.size - 11 + index % 3, index // 3
            self._set(a, b, dark)
            self._set(b, a, dark)

    def place(self, codewords: list[int]) -> None:
        index = 0
        total = len(codewords) * 8
        right = self.size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vertical in range(self.size):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = self.size - 1 - vertical if upward else vertical
                    if not self.function[y][x] and index < total:
                        self.modules[y][x] = ((codewords[index >> 3] >> (7 - (index & 7))) & 1) != 0
                        index += 1
            right -= 2

    @staticmethod
    def _inverted(mask: int, x: int, y: int) -> bool:
        if mask == 0:
            return (x + y) % 2 == 0
        if mask == 1:
            return y % 2 == 0
        if mask == 2:
            return x % 3 == 0
        if mask == 3:
            return (x + y) % 3 == 0
        if mask == 4:
            return (x // 3 + y // 2) % 2 == 0
        if mask == 5:
            return x * y % 2 + x * y % 3 == 0
        if mask == 6:
            return (x * y % 2 + x * y % 3) % 2 == 0
        return ((x + y) % 2 + x * y % 3) % 2 == 0

    def apply_mask(self, mask: int) -> None:
        for y in range(self.size):
            for x in range(self.size):
                if not self.function[y][x] and self._inverted(mask, x, y):
                    self.modules[y][x] = not self.modules[y][x]

    # -- the standard's four penalty rules, scored the way the reference encoder (libqrencode) scores them, so the same mask is chosen
    @staticmethod
    def _runs(line: list[bool]) -> list[int]:
        """Run lengths along one row or column, starting with a light run (zero long when the line starts dark), so odd positions are dark runs."""
        runs = [0] if line[0] else []
        length = 1
        for index in range(1, len(line)):
            if line[index] != line[index - 1]:
                runs.append(length)
                length = 1
            else:
                length += 1
        runs.append(length)
        return runs

    @staticmethod
    def _line_penalty(runs: list[int]) -> int:
        result = 0
        count = len(runs)
        for index, run in enumerate(runs):
            if run >= 5:
                result += 3 + (run - 5)
            if index & 1 and index >= 3 and index < count - 2 and run % 3 == 0:
                unit = run // 3
                if runs[index - 2] == unit and runs[index - 1] == unit and runs[index + 1] == unit and runs[index + 2] == unit:
                    if index == 3 or runs[index - 3] >= 4 * unit:
                        result += 40
                    elif index + 4 >= count or runs[index + 3] >= 4 * unit:
                        result += 40
        return result

    def penalty(self) -> int:
        size, modules = self.size, self.modules
        result = 0
        for y in range(size):
            result += self._line_penalty(self._runs(modules[y]))
        for x in range(size):
            result += self._line_penalty(self._runs([modules[y][x] for y in range(size)]))
        for y in range(size - 1):
            for x in range(size - 1):
                if modules[y][x] == modules[y][x + 1] == modules[y + 1][x] == modules[y + 1][x + 1]:
                    result += 3
        dark = sum(sum(1 for value in row if value) for row in modules)
        total = size * size
        ratio = ((200 * dark + total) // total) // 2
        return result + abs(ratio - 50) // 5 * 10


def encode(text: str | bytes) -> QrCode:
    """The smallest QR code (versions 1 to 10, level M, byte mode) that holds ``text``; raises ``QrTooLong`` when none does."""
    data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    version = _version_for(len(data))
    codewords = _codewords(data, version)
    best: tuple[int, int, list[list[bool]]] | None = None
    for mask in range(8):
        builder = _Builder(version)
        builder.place(codewords)
        builder.apply_mask(mask)
        builder._format(mask)
        score = builder.penalty()
        if best is None or score < best[0]:
            best = (score, mask, builder.modules)
    assert best is not None
    return QrCode(version, best[1], tuple(tuple(row) for row in best[2]))
