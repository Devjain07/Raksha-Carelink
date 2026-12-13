"""Self-contained ISO/IEC 18004 QR Code SVG encoder (Byte mode, ECC Level M, Versions 1-10)."""

from __future__ import annotations

from typing import Sequence

_VERSION_SPECS: list[tuple[int, int, list[tuple[int, int]], list[int]]] = [
    (1, 10, [(1, 16)], []),
    (2, 16, [(1, 28)], [6, 18]),
    (3, 26, [(1, 44)], [6, 22]),
    (4, 18, [(2, 32)], [6, 26]),
    (5, 24, [(2, 43)], [6, 30]),
    (6, 16, [(4, 27)], [6, 34]),
    (7, 18, [(4, 31)], [6, 22, 38]),
    (8, 22, [(2, 38), (2, 39)], [6, 24, 42]),
    (9, 22, [(3, 36), (2, 37)], [6, 26, 46]),
    (10, 26, [(4, 43), (1, 44)], [6, 28, 50]),
]

_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_val = 1
for _i in range(255):
    _GF_EXP[_i] = _val
    _GF_LOG[_val] = _i
    _val <<= 1
    if _val & 0x100:
        _val ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        next_poly = [0] * (len(poly) + 1)
        root = _GF_EXP[i]
        for j, coef in enumerate(poly):
            next_poly[j] ^= coef
            next_poly[j + 1] ^= _gf_mul(coef, root)
        poly = next_poly
    return poly


def _rs_remainder(data: Sequence[int], ec_count: int) -> list[int]:
    gen = _rs_generator_poly(ec_count)
    res = list(data) + [0] * ec_count
    for i in range(len(data)):
        coef = res[i]
        if coef != 0:
            for j in range(1, len(gen)):
                res[i + j] ^= _gf_mul(gen[j], coef)
    return res[len(data) :]


def _bch_format_bits(ec_level_bits: int, mask_id: int) -> int:
    data = (ec_level_bits << 3) | mask_id
    rem = data << 10
    poly = 0b10100110111
    for i in range(14, 9, -1):
        if (rem >> i) & 1:
            rem ^= poly << (i - 10)
    return ((data << 10) | rem) ^ 0b101010000010010


def _bch_version_bits(version: int) -> int:
    rem = version << 12
    poly = 0b1111100100101
    for i in range(17, 11, -1):
        if (rem >> i) & 1:
            rem ^= poly << (i - 12)
    return (version << 12) | rem


def _choose_version(byte_len: int) -> tuple[int, int, list[tuple[int, int]], list[int]]:
    for version, ec_count, blocks, align in _VERSION_SPECS:
        total_data = sum(cnt * sz for cnt, sz in blocks)
        cc_bits = 8 if version <= 9 else 16
        max_bytes = (total_data * 8 - 4 - cc_bits) // 8
        if byte_len <= max_bytes:
            return version, ec_count, blocks, align
    raise ValueError(f"Payload too large for QR versions 1-10 ({byte_len} bytes)")


def _encode_codewords(payload: bytes, version: int, ec_count: int, blocks_spec: list[tuple[int, int]]) -> list[int]:
    total_data = sum(cnt * sz for cnt, sz in blocks_spec)
    cc_bits = 8 if version <= 9 else 16
    bits: list[int] = []

    def push_bits(val: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            bits.append((val >> shift) & 1)

    push_bits(0b0100, 4)
    push_bits(len(payload), cc_bits)
    for b in payload:
        push_bits(b, 8)
    rem_bits = total_data * 8 - len(bits)
    push_bits(0, min(4, max(0, rem_bits)))
    while len(bits) % 8 != 0:
        bits.append(0)

    data_bytes = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        data_bytes.append(val)

    pad_cycle = (0xEC, 0x11)
    idx = 0
    while len(data_bytes) < total_data:
        data_bytes.append(pad_cycle[idx % 2])
        idx += 1

    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    pos = 0
    for count, block_size in blocks_spec:
        for _ in range(count):
            blk = data_bytes[pos : pos + block_size]
            pos += block_size
            data_blocks.append(blk)
            ec_blocks.append(_rs_remainder(blk, ec_count))

    interleaved: list[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for blk in data_blocks:
            if i < len(blk):
                interleaved.append(blk[i])
    for i in range(ec_count):
        for ec in ec_blocks:
            interleaved.append(ec[i])
    return interleaved


def _build_base_matrix(version: int, align_coords: list[int]) -> tuple[list[list[int | None]], list[list[bool]]]:
    size = version * 4 + 17
    matrix: list[list[int | None]] = [[None] * size for _ in range(size)]
    is_func: list[list[bool]] = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, val: int) -> None:
        matrix[r][c] = val
        is_func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    set_func(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    set_func(r, c, 1)
                else:
                    set_func(r, c, 0)

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        set_func(6, i, bit)
        set_func(i, 6, bit)

    for r in align_coords:
        for c in align_coords:
            if (r <= 8 and c <= 8) or (r <= 8 and c >= size - 9) or (r >= size - 9 and c <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    bit = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    set_func(r + dr, c + dc, bit)

    set_func(4 * version + 9, 8, 1)

    for i in range(9):
        if i != 6:
            set_func(8, i, 0)
            set_func(i, 8, 0)
    for i in range(8):
        set_func(8, size - 1 - i, 0)
    for i in range(7):
        set_func(size - 1 - i, 8, 0)

    if version >= 7:
        vbits = _bch_version_bits(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            a = size - 11 + (i % 3)
            b = i // 3
            set_func(a, b, bit)
            set_func(b, a, bit)

    return matrix, is_func


def _mask_bit(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _apply_format_bits(matrix: list[list[int | None]], mask_id: int) -> None:
    size = len(matrix)
    fmt = _bch_format_bits(0b00, mask_id)
    for i in range(15):
        bit = (fmt >> i) & 1
        if i < 6:
            matrix[8][i] = bit
        elif i < 8:
            matrix[8][i + 1] = bit
        elif i == 8:
            matrix[7][8] = bit
        else:
            matrix[14 - i][8] = bit
        if i < 7:
            matrix[size - 1 - i][8] = bit
        else:
            matrix[8][size - 15 + i] = bit


def _penalty_score(matrix: list[list[int]]) -> int:
    size = len(matrix)
    score = 0
    for line_iter in (
        (matrix[r] for r in range(size)),
        ([matrix[r][c] for r in range(size)] for c in range(size)),
    ):
        for line in line_iter:
            run_len = 1
            for i in range(1, size):
                if line[i] == line[i - 1]:
                    run_len += 1
                else:
                    if run_len >= 5:
                        score += 3 + (run_len - 5)
                    run_len = 1
            if run_len >= 5:
                score += 3 + (run_len - 5)

    for r in range(size - 1):
        for c in range(size - 1):
            val = matrix[r][c]
            if val == matrix[r][c + 1] == matrix[r + 1][c] == matrix[r + 1][c + 1]:
                score += 3

    dark = sum(sum(r) for r in matrix)
    pct = (dark * 100) // (size * size)
    prev_mult = abs((pct // 5) * 5 - 50) // 5
    next_mult = abs(((pct + 4) // 5) * 5 - 50) // 5
    score += min(prev_mult, next_mult) * 10
    return score


def generate_qr_matrix(text: str) -> list[list[int]]:
    payload = text.encode("utf-8")
    version, ec_count, blocks, align = _choose_version(len(payload))
    codewords = _encode_codewords(payload, version, ec_count, blocks)

    bit_stream: list[int] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bit_stream.append((cw >> shift) & 1)

    base, is_func = _build_base_matrix(version, align)
    size = len(base)
    best_matrix: list[list[int]] | None = None
    best_score = 10**9

    for mask_id in range(8):
        grid = [row[:] for row in base]
        bit_idx = 0
        upward = True
        col = size - 1
        while col > 0:
            if col == 6:
                col -= 1
            rows = range(size - 1, -1, -1) if upward else range(size)
            for r in rows:
                for dc in (0, -1):
                    c = col + dc
                    if is_func[r][c]:
                        continue
                    data_bit = bit_stream[bit_idx] if bit_idx < len(bit_stream) else 0
                    bit_idx += 1
                    grid[r][c] = data_bit ^ (1 if _mask_bit(mask_id, r, c) else 0)
            upward = not upward
            col -= 2

        _apply_format_bits(grid, mask_id)
        final_grid = [[int(cell or 0) for cell in row] for row in grid]
        score = _penalty_score(final_grid)
        if score < best_score:
            best_score = score
            best_matrix = final_grid

    assert best_matrix is not None
    return best_matrix


def generate_qr_svg(text: str, module_px: int = 5, quiet_zone: int = 3) -> str:
    matrix = generate_qr_matrix(text[:210])
    n = len(matrix)
    total = (n + quiet_zone * 2) * module_px
    rects = [
        f'<rect x="{(c + quiet_zone) * module_px}" y="{(r + quiet_zone) * module_px}" '
        f'width="{module_px}" height="{module_px}" fill="#0f172a"/>'
        for r in range(n)
        for c in range(n)
        if matrix[r][c] == 1
    ]
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{total}" height="{total}" role="img" aria-label="RakshaCareLink QR Code">'
        f'<rect width="{total}" height="{total}" fill="#ffffff" rx="12"/>'
        + "".join(rects)
        + "</svg>"
    )
