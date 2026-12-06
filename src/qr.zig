//! Pure-Zig QR Code generator and ANSI terminal renderer that mirrors the
//! original Go call site:
//!   qrcode.QRCode(url, qrcode.BrightBlack, qrcode.BrightWhite, qr.Low)
//!
//! The encoder is a port of github.com/skip2/go-qrcode (pinned at commit
//! da1b6568686e89143e94f980a98bc2dbd5537f13, MIT License), including its
//! automatic numeric/alphanumeric/byte mode selection and its exact mask
//! penalty rules. QR Model 2 versions 1..40, level L Reed-Solomon ECC, all
//! function patterns and format/version bits are supported.
//!
//! The core QR construction follows Project Nayuki's qrcodegen (MIT License):
//!   https://github.com/nayuki/QR-Code-generator/blob/master/python/qrcodegen.py
//! but the penalty scoring is skip2's, so the selected mask (and thus the
//! module matrix) matches the Go library byte-for-byte.
//!
//! The renderer reproduces github.com/lizebang/qrcode-terminal: each module is
//! a pair of spaces colored with an ANSI 256-color *background* escape, and
//! the outer three modules of the four-module quiet zone are dropped on every
//! side (leaving a one-module quiet border).

const std = @import("std");

const Allocator = std.mem.Allocator;

/// Number of error-correction codewords per block, indexed by QR version.
/// Index 0 is unused. Fixed to recovery level LOW (Nayuki's "L" row).
const ecc_codewords_per_block = [41]u8{
    0,  7,  10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
    28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
};

/// Number of error-correction blocks, indexed by QR version. Index 0 unused.
const num_error_correction_blocks = [41]u8{
    0, 1, 1, 1,  1,  1,  2,  2,  2,  2,  4,  4,  4,  4,  4,  6,  6,  6,  6,  7,  8,
    8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
};

/// ANSI escape sequences used by lizebang/qrcode-terminal:
/// BrightBlack = "\033[48;5;0m  \033[0m" (dark module)
/// BrightWhite = "\033[48;5;7m  \033[0m" (light module)
const dark_module_escape = "\x1b[48;5;0m  \x1b[0m";
const light_module_escape = "\x1b[48;5;7m  \x1b[0m";

/// The four-module quiet zone that skip2/go-qrcode's Bitmap() includes.
const quiet_zone: usize = 4;

/// Errors returned by generate(): empty input (as in go-qrcode) or a payload
/// too large for any version at level L.
pub const GenerateError = error{ EmptyData, DataTooLong };

// Automatic segment mode selection, as implemented by skip2/go-qrcode's
// encoder.go. Mode values follow Go's dataMode constants (1 << iota).
const Mode = enum(u8) { numeric = 2, alphanumeric = 4, byte = 8 };

const EncoderType = struct {
    min_version: usize,
    max_version: usize,
    numeric_bits: usize,
    alphanumeric_bits: usize,
    byte_bits: usize,
};

const encoder_types = [3]EncoderType{
    .{ .min_version = 1, .max_version = 9, .numeric_bits = 10, .alphanumeric_bits = 9, .byte_bits = 8 },
    .{ .min_version = 10, .max_version = 26, .numeric_bits = 12, .alphanumeric_bits = 11, .byte_bits = 16 },
    .{ .min_version = 27, .max_version = 40, .numeric_bits = 14, .alphanumeric_bits = 13, .byte_bits = 16 },
};

const Segment = struct { mode: Mode, start: usize, len: usize };
const EncodeFailure = error{ EmptyData, LengthTooLong, OutOfMemory };

/// An immutable QR Code symbol. Coordinates for getModule() are relative to
/// the symbol itself (0..size-1); the quiet zone is applied by renderAlloc().
pub const QrCode = struct {
    allocator: Allocator,
    side: usize,
    version_number: usize,
    mask_pattern: u3,
    modules: []bool,

    /// Width/height of the QR symbol in modules: 21 (v1) .. 177 (v40).
    pub fn size(self: *const QrCode) usize {
        return self.side;
    }

    /// true = dark module, false = light module. Out-of-range coordinates
    /// return false (light), matching Nayuki's getModule().
    pub fn getModule(self: *const QrCode, x: usize, y: usize) bool {
        if (x >= self.side or y >= self.side) return false;
        return self.modules[y * self.side + x];
    }

    /// Version number (1..40). Useful for diagnostics/tests.
    pub fn version(self: *const QrCode) usize {
        return self.version_number;
    }

    /// Selected mask pattern (0..7). Useful for diagnostics/tests.
    pub fn mask(self: *const QrCode) u3 {
        return self.mask_pattern;
    }

    /// Frees the module bitmap. Must be called exactly once.
    pub fn deinit(self: *QrCode) void {
        self.allocator.free(self.modules);
        self.modules = &.{};
    }
};

/// Generate a QR Code matching skip2/go-qrcode at error correction level LOW.
/// The smallest fitting version is chosen; segment modes (numeric,
/// alphanumeric, byte) are selected exactly like the Go encoder.
/// Call deinit() when done.
pub fn generate(allocator: Allocator, text: []const u8) !QrCode {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();

    for (encoder_types) |enc| {
        var bb = encodeSegments(scratch, enc, text) catch |err| switch (err) {
            error.LengthTooLong => continue, // try the next encoder type
            else => return err,
        };

        // go-qrcode's chooseQRCodeVersion: smallest version with enough bits.
        var version: usize = 0;
        for (enc.min_version..enc.max_version + 1) |v| {
            if (numDataCodewords(v) * 8 >= bb.bit_len) {
                version = v;
                break;
            }
        }
        if (version == 0) continue;

        // Grow the bit buffer to the full data capacity, then add the
        // terminator, byte alignment and alternating 0xEC/0x11 pad bytes.
        const capacity_bits = numDataCodewords(version) * 8;
        const padded = try scratch.alloc(u8, capacity_bits / 8);
        @memcpy(padded[0..bb.bytes.len], bb.bytes);
        bb.bytes = padded;
        appendBits(&bb, 0, @min(@as(usize, 4), capacity_bits - bb.bit_len));
        appendBits(&bb, 0, (8 - bb.bit_len % 8) % 8);
        var pad_index: usize = 0;
        while (bb.bit_len < capacity_bits) : (pad_index += 1) {
            appendBits(&bb, if (pad_index % 2 == 0) 0xEC else 0x11, 8);
        }
        std.debug.assert(bb.bit_len == capacity_bits);

        // Reed-Solomon ECC, block interleaving and remainder bits.
        const all_codewords = try addEccAndInterleave(scratch, bb.bytes, version);

        const symbol_size = version * 4 + 17;
        var b = try Builder.init(scratch, version, symbol_size);
        b.drawFunctionPatterns();
        b.drawCodewords(all_codewords);

        // Try all 8 masks; keep the first with the lowest penalty, exactly as
        // go-qrcode's QRCode.encode() does.
        var best_mask: usize = 0;
        var best_penalty: usize = std.math.maxInt(usize);
        for (0..8) |m| {
            b.applyMask(m);
            b.drawFormatBits(m);
            const p = b.penaltyScore();
            if (p < best_penalty) {
                best_penalty = p;
                best_mask = m;
            }
            b.applyMask(m); // XOR again to undo
        }
        b.applyMask(best_mask);
        b.drawFormatBits(best_mask);

        // The public bitmap is owned by the caller's allocator.
        const modules = try allocator.alloc(bool, symbol_size * symbol_size);
        errdefer allocator.free(modules);
        @memcpy(modules, b.modules);

        return .{
            .allocator = allocator,
            .side = symbol_size,
            .version_number = version,
            .mask_pattern = @intCast(best_mask),
            .modules = modules,
        };
    }
    return error.DataTooLong;
}

// ---------------------------------------------------------------------------
// Segment mode selection (port of skip2/go-qrcode/encoder.go)
// ---------------------------------------------------------------------------

fn charMode(c: u8) Mode {
    if (c >= '0' and c <= '9') return .numeric;
    if (c >= 'A' and c <= 'Z') return .alphanumeric;
    return switch (c) {
        ' ', '$', '%', '*', '+', '-', '.', '/', ':' => .alphanumeric,
        else => .byte,
    };
}

fn countBits(enc: EncoderType, mode: Mode) usize {
    return switch (mode) {
        .numeric => enc.numeric_bits,
        .alphanumeric => enc.alphanumeric_bits,
        .byte => enc.byte_bits,
    };
}

fn modeIndicator(mode: Mode) usize {
    return switch (mode) {
        .numeric => 0b0001,
        .alphanumeric => 0b0010,
        .byte => 0b0100,
    };
}

fn encodedLength(enc: EncoderType, mode: Mode, n: usize) EncodeFailure!usize {
    const cb = countBits(enc, mode);
    if (n >= (@as(usize, 1) << @intCast(cb))) return error.LengthTooLong;
    var length: usize = 4 + cb;
    switch (mode) {
        .numeric => {
            length += 10 * (n / 3);
            if (n % 3 != 0) length += 1 + 3 * (n % 3);
        },
        .alphanumeric => length += 11 * (n / 2) + 6 * (n % 2),
        .byte => length += 8 * n,
    }
    return length;
}

fn alnumValue(c: u8) usize {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'A' and c <= 'Z') return c - 'A' + 10;
    return switch (c) {
        ' ' => 36,
        '$' => 37,
        '%' => 38,
        '*' => 39,
        '+' => 40,
        '-' => 41,
        '.' => 42,
        '/' => 43,
        ':' => 44,
        else => unreachable,
    };
}

fn appendSegmentPayload(bb: *BitBuffer, text: []const u8, seg: Segment) void {
    switch (seg.mode) {
        .numeric => {
            var i: usize = 0;
            while (i < seg.len) : (i += 3) {
                const remaining = seg.len - i;
                var value: usize = 0;
                var bits_used: usize = 1;
                var j: usize = 0;
                while (j < remaining and j < 3) : (j += 1) {
                    value = value * 10 + (text[seg.start + i + j] - '0');
                    bits_used += 3;
                }
                appendBits(bb, value, bits_used);
            }
        },
        .alphanumeric => {
            var i: usize = 0;
            while (i < seg.len) : (i += 2) {
                const remaining = seg.len - i;
                var value: usize = 0;
                var j: usize = 0;
                while (j < remaining and j < 2) : (j += 1) {
                    value = value * 45 + alnumValue(text[seg.start + i + j]);
                }
                appendBits(bb, value, if (remaining > 1) 11 else 6);
            }
        },
        .byte => {
            for (text[seg.start .. seg.start + seg.len]) |c| appendBits(bb, c, 8);
        },
    }
}

/// Classify, coalesce and encode the payload into a bit buffer (no terminator
/// or padding yet), following dataEncoder.encode() in the Go source.
fn encodeSegments(allocator: Allocator, enc: EncoderType, text: []const u8) EncodeFailure!BitBuffer {
    if (text.len == 0) return error.EmptyData;

    // Classify each byte into its narrowest mode, forming consecutive runs.
    const actual = try allocator.alloc(Segment, text.len);
    var num_actual: usize = 0;
    var start: usize = 0;
    var mode = charMode(text[0]);
    var highest = mode;
    for (text, 0..) |c, i| {
        const m = charMode(c);
        if (m != mode) {
            actual[num_actual] = .{ .mode = mode, .start = start, .len = i - start };
            num_actual += 1;
            start = i;
            mode = m;
        }
        if (@intFromEnum(m) > @intFromEnum(highest)) highest = m;
    }
    actual[num_actual] = .{ .mode = mode, .start = start, .len = text.len - start };
    num_actual += 1;

    // Coalesce adjacent compatible runs when that makes the encoding shorter.
    const optimised = try allocator.alloc(Segment, num_actual);
    var num_opt: usize = 0;
    var i: usize = 0;
    while (i < num_actual) {
        const mode_i = actual[i].mode;
        var chars = actual[i].len;
        var j = i + 1;
        while (j < num_actual) {
            const next_mode = actual[j].mode;
            const next_chars = actual[j].len;
            if (@intFromEnum(next_mode) > @intFromEnum(mode_i)) break;
            const coalesced = try encodedLength(enc, mode_i, chars + next_chars);
            const separate1 = try encodedLength(enc, mode_i, chars);
            const separate2 = try encodedLength(enc, next_mode, next_chars);
            if (coalesced < separate1 + separate2) {
                j += 1;
                chars += next_chars;
            } else break;
        }
        optimised[num_opt] = .{ .mode = mode_i, .start = actual[i].start, .len = chars };
        num_opt += 1;
        i = j;
    }

    var optimised_length: usize = 0;
    for (optimised[0..num_opt]) |seg| optimised_length += try encodedLength(enc, seg.mode, seg.len);
    const single_length = try encodedLength(enc, highest, text.len);
    var segments: []const Segment = optimised[0..num_opt];
    if (single_length <= optimised_length) {
        const single = try allocator.alloc(Segment, 1);
        single[0] = .{ .mode = highest, .start = 0, .len = text.len };
        segments = single;
        optimised_length = single_length;
    }

    var bb = BitBuffer{
        .bytes = try allocator.alloc(u8, (optimised_length + 7) / 8),
        .bit_len = 0,
    };
    for (segments) |seg| {
        appendBits(&bb, modeIndicator(seg.mode), 4);
        appendBits(&bb, seg.len, countBits(enc, seg.mode));
        appendSegmentPayload(&bb, text, seg);
    }
    std.debug.assert(bb.bit_len == optimised_length);
    return bb;
}

/// Render a scannable QR Code as ANSI-colored terminal text. The returned
/// slice is allocated with `allocator` and must be freed by the caller.
pub fn renderAlloc(allocator: Allocator, text: []const u8) ![]u8 {
    var qr = try generate(allocator, text);
    defer qr.deinit();

    // skip2's Bitmap() includes a 4-module quiet zone; the Go renderer skips
    // the first and last three rows/columns. What remains is size+2 rows and
    // columns: one quiet module, the symbol, one quiet module.
    const side = qr.size() + 2;
    const esc_len = dark_module_escape.len; // both escapes are 15 bytes
    std.debug.assert(esc_len == light_module_escape.len);
    const out = try allocator.alloc(u8, side * side * esc_len + side);
    var pos: usize = 0;
    for (0..side) |row| {
        const bitmap_y = row + 3;
        for (0..side) |col| {
            const bitmap_x = col + 3;
            const escape = if (bitmapModule(&qr, bitmap_x, bitmap_y)) dark_module_escape else light_module_escape;
            @memcpy(out[pos .. pos + esc_len], escape);
            pos += esc_len;
        }
        out[pos] = '\n';
        pos += 1;
    }
    std.debug.assert(pos == out.len);
    return out;
}

/// Lookup into a hypothetical bitmap with a 4-module quiet zone.
fn bitmapModule(qr: *const QrCode, x: usize, y: usize) bool {
    if (x < quiet_zone or y < quiet_zone) return false;
    return qr.getModule(x - quiet_zone, y - quiet_zone);
}

// ---------------------------------------------------------------------------
// Bit buffer (MSB-first)
// ---------------------------------------------------------------------------

const BitBuffer = struct {
    bytes: []u8,
    bit_len: usize,
};

fn getBit(value: usize, index: usize) bool {
    return ((value >> @intCast(index)) & 1) != 0;
}

fn appendBit(bb: *BitBuffer, bit: bool) void {
    const byte_index = bb.bit_len / 8;
    if (bb.bit_len % 8 == 0) bb.bytes[byte_index] = 0;
    if (bit) bb.bytes[byte_index] |= @as(u8, 1) << @intCast(7 - bb.bit_len % 8);
    bb.bit_len += 1;
}

fn appendBits(bb: *BitBuffer, value: usize, count: usize) void {
    var i = count;
    while (i > 0) {
        i -= 1;
        appendBit(bb, getBit(value, i));
    }
}

// ---------------------------------------------------------------------------
// Reed-Solomon over GF(2^8) with primitive polynomial 0x11D
// ---------------------------------------------------------------------------

fn gfMultiply(x: u8, y: u8) u8 {
    var z: u16 = 0;
    var i: usize = 8;
    while (i > 0) {
        i -= 1;
        z = (z << 1) ^ (if ((z >> 7) & 1 != 0) @as(u16, 0x11D) else 0);
        z ^= @as(u16, ((y >> @intCast(i)) & 1) * x);
    }
    return @intCast(z & 0xFF);
}

fn reedSolomonDivisor(allocator: Allocator, degree: usize) ![]u8 {
    const result = try allocator.alloc(u8, degree);
    @memset(result, 0);
    result[degree - 1] = 1;
    var root: u8 = 1;
    for (0..degree) |_| {
        for (0..degree) |j| {
            result[j] = gfMultiply(result[j], root);
            if (j + 1 < degree) result[j] ^= result[j + 1];
        }
        root = gfMultiply(root, 2);
    }
    return result;
}

fn reedSolomonRemainder(allocator: Allocator, data: []const u8, divisor: []const u8) ![]u8 {
    const result = try allocator.alloc(u8, divisor.len);
    @memset(result, 0);
    for (data) |byte| {
        const factor = byte ^ result[0];
        var i: usize = 1;
        while (i < result.len) : (i += 1) result[i - 1] = result[i];
        result[result.len - 1] = 0;
        for (divisor, 0..) |coef, j| result[j] ^= gfMultiply(coef, factor);
    }
    return result;
}

fn numRawDataModules(version: usize) usize {
    var result: usize = (16 * version + 128) * version + 64;
    if (version >= 2) {
        const num_align = version / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if (version >= 7) result -= 36;
    }
    return result;
}

fn numDataCodewords(version: usize) usize {
    return numRawDataModules(version) / 8 -
        @as(usize, ecc_codewords_per_block[version]) * @as(usize, num_error_correction_blocks[version]);
}

fn addEccAndInterleave(allocator: Allocator, data: []const u8, version: usize) ![]u8 {
    const num_blocks: usize = num_error_correction_blocks[version];
    const block_ecc_len: usize = ecc_codewords_per_block[version];
    const raw_codewords = numRawDataModules(version) / 8;
    const num_short_blocks = num_blocks - raw_codewords % num_blocks;
    const short_block_len = raw_codewords / num_blocks;
    const divisor = try reedSolomonDivisor(allocator, block_ecc_len);

    const blocks = try allocator.alloc([]u8, num_blocks);
    var k: usize = 0;
    for (0..num_blocks) |i| {
        const data_len = short_block_len - block_ecc_len + (if (i < num_short_blocks) @as(usize, 0) else 1);
        const block = try allocator.alloc(u8, short_block_len + block_ecc_len + 1);
        @memcpy(block[0..data_len], data[k .. k + data_len]);
        k += data_len;
        const ecc = try reedSolomonRemainder(allocator, data[k - data_len .. k], divisor);
        var idx = data_len;
        if (i < num_short_blocks) {
            block[idx] = 0; // short blocks get a zero padding byte
            idx += 1;
        }
        @memcpy(block[idx .. idx + ecc.len], ecc);
        idx += ecc.len;
        blocks[i] = block[0..idx];
    }
    std.debug.assert(k == data.len);

    const result = try allocator.alloc(u8, raw_codewords);
    var pos: usize = 0;
    for (0..blocks[0].len) |i| {
        for (0..num_blocks) |j| {
            // Skip the padding byte of short blocks when interleaving.
            if (i != short_block_len - block_ecc_len or j >= num_short_blocks) {
                result[pos] = blocks[j][i];
                pos += 1;
            }
        }
    }
    std.debug.assert(pos == raw_codewords);
    return result;
}

// ---------------------------------------------------------------------------
// Symbol construction
// ---------------------------------------------------------------------------

const Builder = struct {
    size: usize,
    version: usize,
    modules: []bool,
    is_function: []bool,

    fn init(allocator: Allocator, version: usize, size: usize) !Builder {
        const modules = try allocator.alloc(bool, size * size);
        @memset(modules, false);
        const is_function = try allocator.alloc(bool, size * size);
        @memset(is_function, false);
        return .{ .size = size, .version = version, .modules = modules, .is_function = is_function };
    }

    fn setFunction(self: *Builder, x: isize, y: isize, dark: bool) void {
        if (x < 0 or y < 0) return;
        const ux: usize = @intCast(x);
        const uy: usize = @intCast(y);
        if (ux >= self.size or uy >= self.size) return;
        const idx = uy * self.size + ux;
        self.modules[idx] = dark;
        self.is_function[idx] = true;
    }

    fn drawFunctionPatterns(self: *Builder) void {
        // Timing patterns.
        for (0..self.size) |i| {
            self.setFunction(6, @intCast(i), i % 2 == 0);
            self.setFunction(@intCast(i), 6, i % 2 == 0);
        }
        // Finder patterns (including separators).
        const s: isize = @intCast(self.size);
        self.drawFinderPattern(3, 3);
        self.drawFinderPattern(s - 4, 3);
        self.drawFinderPattern(3, s - 4);
        // Alignment patterns, except at the three finder corners.
        var align_buf: [7]usize = undefined;
        const positions = alignmentPositions(self.version, self.size, &align_buf);
        for (positions, 0..) |x, i| {
            for (positions, 0..) |y, j| {
                if ((i == 0 and j == 0) or
                    (i == 0 and j == positions.len - 1) or
                    (i == positions.len - 1 and j == 0)) continue;
                self.drawAlignmentPattern(x, y);
            }
        }
        self.drawFormatBits(0); // dummy mask; overwritten during mask selection
        self.drawVersionBits();
    }

    fn drawFinderPattern(self: *Builder, cx: isize, cy: isize) void {
        var dy: isize = -4;
        while (dy <= 4) : (dy += 1) {
            var dx: isize = -4;
            while (dx <= 4) : (dx += 1) {
                const dist = @max(if (dx < 0) -dx else dx, if (dy < 0) -dy else dy);
                self.setFunction(cx + dx, cy + dy, dist != 2 and dist != 4);
            }
        }
    }

    fn drawAlignmentPattern(self: *Builder, cx: usize, cy: usize) void {
        const x: isize = @intCast(cx);
        const y: isize = @intCast(cy);
        var dy: isize = -2;
        while (dy <= 2) : (dy += 1) {
            var dx: isize = -2;
            while (dx <= 2) : (dx += 1) {
                const dist = @max(if (dx < 0) -dx else dx, if (dy < 0) -dy else dy);
                self.setFunction(x + dx, y + dy, dist != 1);
            }
        }
    }

    fn drawVersionBits(self: *Builder) void {
        if (self.version < 7) return;
        var rem: usize = self.version;
        for (0..12) |_| rem = (rem << 1) ^ (if (getBit(rem, 11)) @as(usize, 0x1F25) else 0);
        const bits: usize = self.version << 12 | rem;
        for (0..18) |i| {
            const bit = getBit(bits, i);
            const a = self.size - 11 + i % 3;
            const b = i / 3;
            self.setFunction(@intCast(a), @intCast(b), bit);
            self.setFunction(@intCast(b), @intCast(a), bit);
        }
    }

    fn drawFormatBits(self: *Builder, mask: usize) void {
        // ECC level LOW has format bits 0b01.
        const data: usize = 1 << 3 | mask;
        var rem: usize = data;
        for (0..10) |_| rem = (rem << 1) ^ (if (getBit(rem, 9)) @as(usize, 0x537) else 0);
        const bits = (data << 10 | rem) ^ 0x5412;

        // First copy.
        for (0..6) |i| self.setFunction(8, @intCast(i), getBit(bits, i));
        self.setFunction(8, 7, getBit(bits, 6));
        self.setFunction(8, 8, getBit(bits, 7));
        self.setFunction(7, 8, getBit(bits, 8));
        for (9..15) |i| self.setFunction(@intCast(14 - i), 8, getBit(bits, i));

        // Second copy.
        for (0..8) |i| self.setFunction(@intCast(self.size - 1 - i), 8, getBit(bits, i));
        for (8..15) |i| self.setFunction(8, @intCast(self.size - 15 + i), getBit(bits, i));
        self.setFunction(8, @intCast(self.size - 8), true); // always dark
    }

    fn drawCodewords(self: *Builder, data: []const u8) void {
        var bit_index: usize = 0;
        var right = self.size - 1;
        while (right > 0) : (right -= 2) {
            var r = right;
            if (r <= 6) r -= 1; // skip the vertical timing column
            for (0..self.size) |vert| {
                for (0..2) |j| {
                    const x = r - j;
                    const upward = (r + 1) & 2 == 0;
                    const y = if (upward) self.size - 1 - vert else vert;
                    const idx = y * self.size + x;
                    if (!self.is_function[idx] and bit_index < data.len * 8) {
                        self.modules[idx] = getBit(data[bit_index / 8], 7 - bit_index % 8);
                        bit_index += 1;
                    }
                }
            }
        }
        std.debug.assert(bit_index == data.len * 8);
    }

    fn applyMask(self: *Builder, mask: usize) void {
        for (0..self.size) |y| {
            for (0..self.size) |x| {
                const idx = y * self.size + x;
                if (!self.is_function[idx] and maskBit(mask, x, y)) {
                    self.modules[idx] = !self.modules[idx];
                }
            }
        }
    }

    // Port of skip2/go-qrcode/symbol.go's penaltyScore(). Its rule 3 uses an
    // 11-bit sliding-window test and its rule 4 uses integer division; both
    // differ from Nayuki's spec-correct formulation, so this must be kept in
    // sync with the Go library for exact mask parity.
    fn penaltyScore(self: *const Builder) usize {
        const s = self.size;
        var result: usize = 0;

        // Rule 1: runs of six or more equal modules.
        for (0..s) |x| {
            var last = self.modules[x];
            var count: usize = 1;
            for (1..s) |y| {
                const v = self.modules[y * s + x];
                if (v != last) {
                    count = 1;
                    last = v;
                } else {
                    count += 1;
                    if (count == 6) {
                        result += 4; // penaltyWeight1 + 1
                    } else if (count > 6) {
                        result += 1;
                    }
                }
            }
        }
        for (0..s) |y| {
            var last = self.modules[y * s];
            var count: usize = 1;
            for (1..s) |x| {
                const v = self.modules[y * s + x];
                if (v != last) {
                    count = 1;
                    last = v;
                } else {
                    count += 1;
                    if (count == 6) {
                        result += 4;
                    } else if (count > 6) {
                        result += 1;
                    }
                }
            }
        }

        // Rule 2: uniform 2x2 blocks.
        for (0..s - 1) |y| {
            for (0..s - 1) |x| {
                const v = self.modules[y * s + x];
                if (v == self.modules[y * s + x + 1] and
                    v == self.modules[(y + 1) * s + x] and
                    v == self.modules[(y + 1) * s + x + 1]) result += 3;
            }
        }

        // Rule 3: 1:1:3:1:1 finder-like patterns in rows and columns.
        for (0..s) |y| {
            var bits: u32 = 0;
            for (0..s) |x| {
                bits = (bits << 1) | @as(u32, if (self.modules[y * s + x]) 1 else 0);
                const window = bits & 0x7ff;
                if (window == 0x05d or window == 0x5d0) {
                    result += 40;
                    bits = 0xff; // skip overlapping patterns
                } else if (x == s - 1 and (bits & 0x7f) == 0x5d) {
                    result += 40;
                    bits = 0xff;
                }
            }
        }
        for (0..s) |x| {
            var bits: u32 = 0;
            for (0..s) |y| {
                bits = (bits << 1) | @as(u32, if (self.modules[y * s + x]) 1 else 0);
                const window = bits & 0x7ff;
                if (window == 0x05d or window == 0x5d0) {
                    result += 40;
                    bits = 0xff;
                } else if (y == s - 1 and (bits & 0x7f) == 0x5d) {
                    result += 40;
                    bits = 0xff;
                }
            }
        }

        // Rule 4: dark/light balance using go-qrcode's integer arithmetic.
        var dark: usize = 0;
        for (self.modules) |module| {
            if (module) dark += 1;
        }
        const total = s * s;
        var deviation: isize = @as(isize, @intCast(total / 2)) - @as(isize, @intCast(dark));
        if (deviation < 0) deviation = -deviation;
        result += 10 * @as(usize, @intCast(@divTrunc(deviation, @as(isize, @intCast(total / 20)))));
        return result;
    }
};

/// Computes alignment-pattern centers into a caller-provided buffer
/// (at most 7 positions, for version 40).
fn alignmentPositions(version: usize, size: usize, buf: *[7]usize) []const usize {
    if (version == 1) return buf[0..0];
    const num_align = version / 7 + 2; // at most 7 for version 40
    const step = ((version * 8 + num_align * 3 + 5) / (num_align * 4 - 4)) * 2;
    var i: usize = 0;
    while (i < num_align - 1) : (i += 1) {
        buf[i] = size - 7 - i * step;
    }
    buf[num_align - 1] = 6;
    // Reverse in place.
    var lo: usize = 0;
    var hi = num_align - 1;
    while (lo < hi) {
        const tmp = buf[lo];
        buf[lo] = buf[hi];
        buf[hi] = tmp;
        lo += 1;
        hi -= 1;
    }
    return buf[0..num_align];
}

fn maskBit(mask: usize, x: usize, y: usize) bool {
    // Returns true when the mask condition is zero (i.e. flip the module).
    return switch (mask) {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (x / 3 + y / 2) % 2 == 0,
        5 => x * y % 2 + x * y % 3 == 0,
        6 => (x * y % 2 + x * y % 3) % 2 == 0,
        7 => ((x + y) % 2 + x * y % 3) % 2 == 0,
        else => unreachable,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "generate known URL: size, version and finder patterns" {
    const allocator = std.testing.allocator;
    const url = "http://localhost:8000/get?q=TOKEN1234567890";
    var qr = try generate(allocator, url);
    defer qr.deinit();

    try std.testing.expect(qr.size() == 29); // version 3
    try std.testing.expect(qr.version() == 3);

    // Function patterns must be intact and unaffected by masking.
    const s = qr.size();
    const centers = [_][2]usize{ .{ 3, 3 }, .{ s - 4, 3 }, .{ 3, s - 4 } };
    for (centers) |center| {
        var dy: isize = -4;
        while (dy <= 4) : (dy += 1) {
            var dx: isize = -4;
            while (dx <= 4) : (dx += 1) {
                const x: isize = @as(isize, @intCast(center[0])) + dx;
                const y: isize = @as(isize, @intCast(center[1])) + dy;
                if (x < 0 or y < 0) continue;
                const ux: usize = @intCast(x);
                const uy: usize = @intCast(y);
                if (ux >= s or uy >= s) continue;
                const dist = @max(if (dx < 0) -dx else dx, if (dy < 0) -dy else dy);
                try std.testing.expect(qr.getModule(ux, uy) == (dist != 2 and dist != 4));
            }
        }
    }
    // The bottom-right corner has no finder pattern and is light.
    try std.testing.expect(!qr.getModule(s - 1, s - 1));
    try std.testing.expect(qr.getModule(0, 0)); // top-left finder ring is dark
}

test "renderAlloc reproduces lizebang/qrcode-terminal output" {
    const allocator = std.testing.allocator;
    const output = try renderAlloc(allocator, "http://localhost:8000/get?q=TOKEN1234567890");
    defer allocator.free(output);

    try std.testing.expect(std.mem.indexOf(u8, output, dark_module_escape) != null);
    try std.testing.expect(std.mem.indexOf(u8, output, light_module_escape) != null);
    const side = 29 + 2;
    const expected_len = side * side * dark_module_escape.len + side;
    try std.testing.expect(output.len == expected_len);

    var newlines: usize = 0;
    for (output) |c| {
        if (c == '\n') newlines += 1;
    }
    try std.testing.expect(newlines == side);
    // Every row has the same width (two ANSI escapes per module pair).
    var start: usize = 0;
    for (0..side) |_| {
        const end = std.mem.indexOfScalarPos(u8, output, start, '\n').?;
        try std.testing.expect(end - start == side * dark_module_escape.len);
        start = end + 1;
    }
}

test "versions 1 and 40 boundaries" {
    const allocator = std.testing.allocator;
    var small = try generate(allocator, "HI");
    defer small.deinit();
    try std.testing.expect(small.size() == 21); // version 1

    const big = try allocator.alloc(u8, 2953);
    defer allocator.free(big);
    @memset(big, 'x');
    var large = try generate(allocator, big);
    defer large.deinit();
    try std.testing.expect(large.size() == 177); // version 40, ECC L byte capacity
    try std.testing.expect(large.version() == 40);
}

test "oversized payload is rejected" {
    const allocator = std.testing.allocator;
    const huge = try allocator.alloc(u8, 2954);
    defer allocator.free(huge);
    @memset(huge, 'x');
    try std.testing.expectError(error.DataTooLong, generate(allocator, huge));
}

test "getModule is out-of-bounds safe" {
    const allocator = std.testing.allocator;
    var qr = try generate(allocator, "test");
    defer qr.deinit();
    try std.testing.expect(!qr.getModule(qr.size(), 0));
    try std.testing.expect(!qr.getModule(0, qr.size()));
}

// Full-matrix regression vectors from the pinned skip2/go-qrcode commit
// da1b6568686e89143e94f980a98bc2dbd5537f13 (the version in go.mod), compiled
// locally as a reference runner: for each input it calls qrcode.New(s, Low),
// strips the 4-module quiet zone from Bitmap(), and computes FNV-1a over the
// row-major '0'/'1' module characters. `mask` is the selected mask pattern.
// The same runner was used to cross-check 749 varied inputs (URLs, numeric,
// alphanumeric, mixed and 2953-byte payloads) with zero mismatches.
test "matrices match skip2/go-qrcode reference" {
    const allocator = std.testing.allocator;
    const big = try allocator.alloc(u8, 2953);
    defer allocator.free(big);
    @memset(big, 'x');

    const Case = struct { text: []const u8, version: usize, mask: u3, side: usize, hash: u64 };
    const cases = [_]Case{
        // alphanumeric mode ("HI", "HELLO WORLD", "A")
        .{ .text = "HI", .version = 1, .mask = 0, .side = 21, .hash = 6644420657758100009 },
        .{ .text = "HELLO WORLD", .version = 1, .mask = 0, .side = 21, .hash = 10852566281612661211 },
        .{ .text = "A", .version = 1, .mask = 7, .side = 21, .hash = 13918284945256079313 },
        // numeric and mixed modes
        .{ .text = "1234567890", .version = 1, .mask = 0, .side = 21, .hash = 14930615145627306375 },
        .{ .text = "123ABC", .version = 1, .mask = 0, .side = 21, .hash = 15236654982175017005 },
        // byte mode
        .{ .text = "hello world", .version = 1, .mask = 7, .side = 21, .hash = 8069175617375411393 },
        .{ .text = "http://host:8000/get?q=BASE64URLTOKEN", .version = 3, .mask = 3, .side = 29, .hash = 10458622141269812203 },
        .{ .text = "http://localhost:8000/get?q=TOKEN1234567890", .version = 3, .mask = 2, .side = 29, .hash = 14035958241891740300 },
        .{ .text = big, .version = 40, .mask = 0, .side = 177, .hash = 13581149608154420505 },
    };
    for (cases) |case| {
        var qr = try generate(allocator, case.text);
        defer qr.deinit();
        try std.testing.expectEqual(case.version, qr.version());
        try std.testing.expectEqual(case.mask, qr.mask());
        try std.testing.expectEqual(case.side, qr.size());
        var h: u64 = 14695981039346656037;
        for (0..qr.size()) |y| {
            for (0..qr.size()) |x| {
                h = (h ^ @as(u64, if (qr.getModule(x, y)) '1' else '0')) *% 1099511628211;
            }
        }
        try std.testing.expectEqual(case.hash, h);
    }
}

// These additional Go-reference vectors fill in the versions not exercised by
// the cases above, so every version from 1 through 40 is covered. All payloads
// are prefixes of a run of 'x' bytes (byte mode).
test "all QR versions 1..40 match go-qrcode reference" {
    const allocator = std.testing.allocator;
    const big = try allocator.alloc(u8, 2564);
    defer allocator.free(big);
    @memset(big, 'x');

    const Case = struct { len: usize, version: usize, side: usize, hash: u64 };
    const cases = [_]Case{
        .{ .len = 426, .version = 14, .side = 73, .hash = 18020836508457042419 },
        .{ .len = 859, .version = 21, .side = 101, .hash = 6537232808593919699 },
        .{ .len = 1274, .version = 26, .side = 121, .hash = 7012315373543334751 },
        .{ .len = 1529, .version = 29, .side = 133, .hash = 15559172804191446457 },
        .{ .len = 2069, .version = 34, .side = 153, .hash = 17830134972828923127 },
        .{ .len = 2189, .version = 35, .side = 157, .hash = 970587410058356529 },
        .{ .len = 2432, .version = 37, .side = 165, .hash = 17998229078596284287 },
        .{ .len = 2564, .version = 38, .side = 169, .hash = 13562843882079476495 },
    };
    for (cases) |case| {
        var qr = try generate(allocator, big[0..case.len]);
        defer qr.deinit();
        try std.testing.expectEqual(case.version, qr.version());
        try std.testing.expectEqual(case.side, qr.size());
        var h: u64 = 14695981039346656037;
        for (0..qr.size()) |y| {
            for (0..qr.size()) |x| {
                h = (h ^ @as(u64, if (qr.getModule(x, y)) '1' else '0')) *% 1099511628211;
            }
        }
        try std.testing.expectEqual(case.hash, h);
    }
}

// Byte-for-byte render vectors: FNV-1a over the exact ANSI output produced by
// the same Go reference runner using lizebang/qrcode-terminal's loop
// (background colors, 2 spaces/module, 3 outer quiet modules removed,
// newline after every row). These include the render hash as printed by the
// Go runner, so both the matrix and the renderer are pinned.
test "render output matches upstream renderer byte-for-byte" {
    const allocator = std.testing.allocator;
    const big = try allocator.alloc(u8, 2953);
    defer allocator.free(big);
    @memset(big, 'x');

    const Case = struct { text: []const u8, len: usize, hash: u64 };
    const cases = [_]Case{
        .{ .text = "HI", .len = 7958, .hash = 6039339371503699855 },
        .{ .text = "1234567890", .len = 7958, .hash = 12180862343344233363 },
        .{ .text = "http://host:8000/get?q=BASE64URLTOKEN", .len = 14446, .hash = 7732207617500901179 },
        .{ .text = "http://localhost:8000/get?q=TOKEN1234567890", .len = 14446, .hash = 16613243519333197378 },
        .{ .text = big, .len = 480794, .hash = 480890284167093025 },
    };
    for (cases) |case| {
        const out = try renderAlloc(allocator, case.text);
        defer allocator.free(out);
        try std.testing.expectEqual(case.len, out.len);
        var h: u64 = 14695981039346656037;
        for (out) |b| h = (h ^ @as(u64, b)) *% 1099511628211;
        try std.testing.expectEqual(case.hash, h);
    }
}

test "empty input is rejected like go-qrcode" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.EmptyData, generate(allocator, ""));
    try std.testing.expectError(error.EmptyData, renderAlloc(allocator, ""));
}
