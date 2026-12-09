"""
Минимален генератор на QR код (ISO/IEC 18004), байтов режим, версии 1–40,
нива на корекция L/M/Q/H, изход като SVG.

Алгоритъмът и таблиците следват библиотеката "QR Code generator" на
Project Nayuki (MIT License, https://www.nayuki.io/page/qr-code-generator-library).
Модулът е включен, за да няма външна зависимост; в реален проект може да се
замени с пакета `qrcode` или `segno` от PyPI.
"""
from __future__ import annotations

ECL_ORDINAL = {"L": 0, "M": 1, "Q": 2, "H": 3}
ECL_FORMAT_BITS = {"L": 1, "M": 0, "Q": 3, "H": 2}

ECC_CODEWORDS_PER_BLOCK = (
    (-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28),
    (-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    (-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
)
NUM_ERROR_CORRECTION_BLOCKS = (
    (-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),
    (-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49),
    (-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68),
    (-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81),
)


# ---------------------------- GF(2^8) и Рийд–Соломон ----------------------
def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


# ---------------------------- Помощни функции -------------------------------
def _num_raw_data_modules(ver: int) -> int:
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        numalign = ver // 7 + 2
        result -= (25 * numalign - 10) * numalign - 55
        if ver >= 7:
            result -= 36
    return result


def _num_data_codewords(ver: int, ecl: str) -> int:
    e = ECL_ORDINAL[ecl]
    return (_num_raw_data_modules(ver) // 8
            - ECC_CODEWORDS_PER_BLOCK[e][ver] * NUM_ERROR_CORRECTION_BLOCKS[e][ver])


def _alignment_positions(ver: int) -> list[int]:
    if ver == 1:
        return []
    numalign = ver // 7 + 2
    step = (ver * 8 + numalign * 3 + 5) // (numalign * 4 - 4) * 2
    size = ver * 4 + 17
    result = [size - 7 - i * step for i in range(numalign - 1)] + [6]
    return list(reversed(result))


def _bit(x: int, i: int) -> bool:
    return ((x >> i) & 1) != 0


class QrCode:
    def __init__(self, data: bytes, ecl: str = "M"):
        # 1) Избор на най-малката версия, в която се побират данните
        for ver in range(1, 41):
            cc_bits = 8 if ver <= 9 else 16
            used_bits = 4 + cc_bits + len(data) * 8
            if used_bits <= _num_data_codewords(ver, ecl) * 8:
                break
        else:
            raise ValueError("Данните са твърде дълги за QR код")
        # Повишаване на нивото на корекция, ако се побира в същата версия
        for new_ecl in ("M", "Q", "H"):
            if ECL_ORDINAL[new_ecl] > ECL_ORDINAL[ecl] and used_bits <= _num_data_codewords(ver, new_ecl) * 8:
                ecl = new_ecl
        self.version, self.ecl = ver, ecl
        self.size = ver * 4 + 17

        # 2) Битов поток: режим 0100 (байтов), брояч, данни, терминатор, допълване
        bits: list[int] = []
        def append(val: int, n: int) -> None:
            bits.extend((val >> i) & 1 for i in reversed(range(n)))
        append(0x4, 4)
        append(len(data), cc_bits)
        for b in data:
            append(b, 8)
        capacity = _num_data_codewords(ver, ecl) * 8
        append(0, min(4, capacity - len(bits)))
        append(0, -len(bits) % 8)
        pad = 0xEC
        while len(bits) < capacity:
            append(pad, 8)
            pad ^= 0xEC ^ 0x11
        codewords = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]

        # 3) Корекция на грешки (Рийд–Соломон) и преплитане на блоковете
        allcodewords = self._add_ecc_and_interleave(codewords)

        # 4) Матрица: функционални шаблони, данни, маска с най-малко наказателни точки
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.isfunction = [[False] * self.size for _ in range(self.size)]
        self._draw_function_patterns()
        self._draw_codewords(allcodewords)
        best_mask, min_penalty = 0, None
        for m in range(8):
            self._apply_mask(m)
            self._draw_format_bits(m)
            p = self._penalty()
            if min_penalty is None or p < min_penalty:
                best_mask, min_penalty = m, p
            self._apply_mask(m)  # XOR отново = връщане към немаскирано
        self.mask = best_mask
        self._apply_mask(best_mask)
        self._draw_format_bits(best_mask)

    # ---- корекция на грешки
    def _add_ecc_and_interleave(self, data: list[int]) -> list[int]:
        e = ECL_ORDINAL[self.ecl]
        numblocks = NUM_ERROR_CORRECTION_BLOCKS[e][self.version]
        blockecclen = ECC_CODEWORDS_PER_BLOCK[e][self.version]
        rawcodewords = _num_raw_data_modules(self.version) // 8
        numshortblocks = numblocks - rawcodewords % numblocks
        shortblocklen = rawcodewords // numblocks
        blocks, divisor, k = [], _rs_divisor(blockecclen), 0
        for i in range(numblocks):
            n = shortblocklen - blockecclen + (0 if i < numshortblocks else 1)
            dat = data[k:k + n]
            k += n
            ecc = _rs_remainder(dat, divisor)
            if i < numshortblocks:
                dat = dat + [0]
            blocks.append(dat + ecc)
        result = []
        for i in range(len(blocks[0])):
            for j, blk in enumerate(blocks):
                if i != shortblocklen - blockecclen or j >= numshortblocks:
                    result.append(blk[i])
        return result

    # ---- функционални шаблони
    def _set_function(self, x: int, y: int, dark: bool) -> None:
        self.modules[y][x] = dark
        self.isfunction[y][x] = True

    def _draw_function_patterns(self) -> None:
        for i in range(self.size):
            self._set_function(6, i, i % 2 == 0)
            self._set_function(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (self.size - 4, 3), (3, self.size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    xx, yy = cx + dx, cy + dy
                    if 0 <= xx < self.size and 0 <= yy < self.size:
                        self._set_function(xx, yy, max(abs(dx), abs(dy)) not in (2, 4))
        pos = _alignment_positions(self.version)
        n = len(pos)
        for i in range(n):
            for j in range(n):
                if (i, j) in ((0, 0), (0, n - 1), (n - 1, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self._set_function(pos[i] + dx, pos[j] + dy, max(abs(dx), abs(dy)) != 1)
        self._draw_format_bits(0)
        self._draw_version()

    def _draw_format_bits(self, mask: int) -> None:
        data = ECL_FORMAT_BITS[self.ecl] << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        for i in range(0, 6):
            self._set_function(8, i, _bit(bits, i))
        self._set_function(8, 7, _bit(bits, 6))
        self._set_function(8, 8, _bit(bits, 7))
        self._set_function(7, 8, _bit(bits, 8))
        for i in range(9, 15):
            self._set_function(14 - i, 8, _bit(bits, i))
        for i in range(0, 8):
            self._set_function(self.size - 1 - i, 8, _bit(bits, i))
        for i in range(8, 15):
            self._set_function(8, self.size - 15 + i, _bit(bits, i))
        self._set_function(8, self.size - 8, True)   # винаги тъмен модул

    def _draw_version(self) -> None:
        if self.version < 7:
            return
        rem = self.version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = self.version << 12 | rem
        for i in range(18):
            bit = _bit(bits, i)
            a, b = self.size - 11 + i % 3, i // 3
            self._set_function(a, b, bit)
            self._set_function(b, a, bit)

    # ---- данни и маски
    def _draw_codewords(self, data: list[int]) -> None:
        i = 0
        right = self.size - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(self.size):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = (self.size - 1 - vert) if upward else vert
                    if not self.isfunction[y][x] and i < len(data) * 8:
                        self.modules[y][x] = _bit(data[i >> 3], 7 - (i & 7))
                        i += 1
            right -= 2

    _MASKS = (
        lambda x, y: (x + y) % 2 == 0,
        lambda x, y: y % 2 == 0,
        lambda x, y: x % 3 == 0,
        lambda x, y: (x + y) % 3 == 0,
        lambda x, y: (x // 3 + y // 2) % 2 == 0,
        lambda x, y: x * y % 2 + x * y % 3 == 0,
        lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
        lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
    )

    def _apply_mask(self, mask: int) -> None:
        f = self._MASKS[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self.isfunction[y][x] and f(x, y):
                    self.modules[y][x] = not self.modules[y][x]

    def _penalty(self) -> int:
        size, m, result = self.size, self.modules, 0
        lines = [m[y] for y in range(size)] + [[m[y][x] for y in range(size)] for x in range(size)]
        finder_a = [True, False, True, True, True, False, True, False, False, False, False]
        finder_b = finder_a[::-1]
        for line in lines:
            run_color, run_len = line[0], 1
            for c in line[1:]:
                if c == run_color:
                    run_len += 1
                else:
                    if run_len >= 5:
                        result += 3 + run_len - 5
                    run_color, run_len = c, 1
            if run_len >= 5:
                result += 3 + run_len - 5
            for i in range(size - 10):
                seg = line[i:i + 11]
                if seg == finder_a or seg == finder_b:
                    result += 40
        for y in range(size - 1):
            for x in range(size - 1):
                c = m[y][x]
                if c == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    result += 3
        dark = sum(sum(row) for row in m)
        total = size * size
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        result += max(k, 0) * 10
        return result

    # ---- изход
    def to_svg(self, border: int = 4, module_px: int = 6) -> str:
        dim = self.size + 2 * border
        parts = []
        for y in range(self.size):
            for x in range(self.size):
                if self.modules[y][x]:
                    parts.append(f"M{x + border},{y + border}h1v1h-1z")
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" '
                f'width="{dim * module_px}" height="{dim * module_px}" shape-rendering="crispEdges" '
                f'role="img" aria-label="QR код">'
                f'<rect width="100%" height="100%" fill="#fff"/>'
                f'<path d="{"".join(parts)}" fill="#000"/></svg>')


def svg_for(text: str, ecl: str = "M") -> str:
    return QrCode(text.encode("utf-8"), ecl).to_svg()
