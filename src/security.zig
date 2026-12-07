//! Optional HMAC authentication for the kvass v2 HTTP sync protocol.
//!
//! This module is deliberately independent of the v1 Go-compatible endpoints:
//! it is only meant to be used by the new `/push2` and `/pull2` handlers.
//! It provides envelope (de)serialization, an HMAC-SHA256 signature over a
//! canonical message, and the nonce/counter fields a caller needs for replay
//! protection. Replay *state* is owned by the caller, not by this module.
//!
//! Canonical HMAC message (exact byte layout):
//!
//!     "kvass-v2\n" ++ decimal(pid) ++ "\n" ++ decimal(counter) ++ "\n"
//!         ++ nonce ++ "\n" ++ payload_plain
//!
//! The key is the raw 32-byte AES key (the caller hex-decodes it). `sig` is the
//! lowercase hex encoding of the 32-byte HMAC. `payload_plain` is the JSON that
//! `Envelope.payload` carries in standard (padded) base64.

const std = @import("std");

const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
const sig_hex_len = 2 * Hmac.mac_length;

pub const Envelope = struct {
    pid: u32 = 0,
    counter: u64 = 0,
    /// base64url-no-pad of 16 random bytes, supplied by caller.
    nonce: []const u8 = "",
    /// hex-encoded HMAC-SHA256 (64 chars).
    sig: []const u8 = "",
    /// base64 STANDARD encoded inner JSON payload.
    payload: []const u8 = "",
};

/// Computes the raw canonical HMAC. No allocation: the message is fed to the
/// hash incrementally, so arbitrarily large payloads are supported.
fn computeMac(
    key: []const u8,
    pid: u32,
    counter: u64,
    nonce: []const u8,
    payload_plain: []const u8,
) ![Hmac.mac_length]u8 {
    var ctx = Hmac.init(key);
    ctx.update("kvass-v2\n");

    // 20 bytes hold the longest possible u64 decimal (20 digits).
    var num: [20]u8 = undefined;
    ctx.update(try std.fmt.bufPrint(&num, "{d}", .{pid}));
    ctx.update("\n");
    ctx.update(try std.fmt.bufPrint(&num, "{d}", .{counter}));
    ctx.update("\n");
    ctx.update(nonce);
    ctx.update("\n");
    ctx.update(payload_plain);

    var out: [Hmac.mac_length]u8 = undefined;
    ctx.final(&out);
    return out;
}

/// Returns the lowercase hex HMAC-SHA256 of the canonical message.
/// The returned slice is owned by the caller.
pub fn sign(
    allocator: std.mem.Allocator,
    key: []const u8,
    pid: u32,
    counter: u64,
    nonce: []const u8,
    payload_plain: []const u8,
) ![]u8 {
    const mac = try computeMac(key, pid, counter, nonce, payload_plain);
    const hex = std.fmt.bytesToHex(mac, .lower);
    return allocator.dupe(u8, &hex);
}

/// Verifies a signature in constant time (for the fixed 64-character length).
/// `payload_plain` must be the base64-decoded `env.payload`. Malformed input
/// (wrong length, non-hex, wrong key, tampered fields) simply returns false.
pub fn verify(key: []const u8, env: Envelope, payload_plain: []const u8) bool {
    // Length is public information; check it before the fixed-size copy.
    if (env.sig.len != sig_hex_len) return false;
    var supplied: [sig_hex_len]u8 = undefined;
    @memcpy(&supplied, env.sig);

    const mac = computeMac(key, env.pid, env.counter, env.nonce, payload_plain) catch return false;
    const expected = std.fmt.bytesToHex(mac, .lower);
    return std.crypto.timing_safe.eql([sig_hex_len]u8, expected, supplied);
}

fn writeJsonString(w: *std.Io.Writer, s: []const u8) !void {
    try std.json.Stringify.value(s, .{}, w);
}

/// Serializes to compact JSON with the exact field names
/// `Pid`, `Counter`, `Nonce`, `Sig`, `Payload`. The returned slice is owned by
/// the caller.
pub fn encodeEnvelope(allocator: std.mem.Allocator, env: Envelope) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"Pid\":");
    try w.print("{d}", .{env.pid});
    try w.writeAll(",\"Counter\":");
    try w.print("{d}", .{env.counter});
    try w.writeAll(",\"Nonce\":");
    try writeJsonString(w, env.nonce);
    try w.writeAll(",\"Sig\":");
    try writeJsonString(w, env.sig);
    try w.writeAll(",\"Payload\":");
    try writeJsonString(w, env.payload);
    try w.writeByte('}');
    return out.toOwnedSlice();
}

fn jsonString(obj: std.json.ObjectMap, name: []const u8) []const u8 {
    if (obj.get(name)) |v| switch (v) {
        .string => |s| return s,
        else => {},
    };
    return "";
}

fn jsonU32(obj: std.json.ObjectMap, name: []const u8) u32 {
    if (obj.get(name)) |v| switch (v) {
        .integer => |n| if (n >= 0) return @intCast(@min(n, @as(i64, std.math.maxInt(u32)))),
        .float => |n| if (n >= 0 and n < 4294967296.0) return @intFromFloat(n),
        .string => |s| return std.fmt.parseInt(u32, s, 10) catch 0,
        else => {},
    };
    return 0;
}

fn jsonU64(obj: std.json.ObjectMap, name: []const u8) u64 {
    if (obj.get(name)) |v| switch (v) {
        .integer => |n| if (n >= 0) return @intCast(n),
        .float => |n| if (n >= 0 and n < 18446744073709551616.0) return @intFromFloat(n),
        .string => |s| return std.fmt.parseInt(u64, s, 10) catch 0,
        else => {},
    };
    return 0;
}

/// Parses an envelope. Missing or wrongly-typed fields default to zero/empty.
/// The string fields are copied into `allocator`, so the returned envelope is
/// independent of `bytes` and of the temporary parse arena. The caller owns
/// `nonce`, `sig` and `payload` and should free the non-empty ones.
pub fn decodeEnvelope(allocator: std.mem.Allocator, bytes: []const u8) !Envelope {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidEnvelope;
    const obj = parsed.value.object;

    var env = Envelope{
        .pid = jsonU32(obj, "Pid"),
        .counter = jsonU64(obj, "Counter"),
    };

    var owned_nonce: ?[]u8 = null;
    var owned_sig: ?[]u8 = null;
    var owned_payload: ?[]u8 = null;
    errdefer {
        if (owned_nonce) |s| allocator.free(s);
        if (owned_sig) |s| allocator.free(s);
        if (owned_payload) |s| allocator.free(s);
    }

    const nonce = jsonString(obj, "Nonce");
    if (nonce.len != 0) {
        owned_nonce = try allocator.dupe(u8, nonce);
        env.nonce = owned_nonce.?;
    }
    const sig = jsonString(obj, "Sig");
    if (sig.len != 0) {
        owned_sig = try allocator.dupe(u8, sig);
        env.sig = owned_sig.?;
    }
    const payload = jsonString(obj, "Payload");
    if (payload.len != 0) {
        owned_payload = try allocator.dupe(u8, payload);
        env.payload = owned_payload.?;
    }
    return env;
}

/// base64url-no-pad encoding of caller-provided random bytes (16 expected).
/// The returned slice is owned by the caller.
pub fn makeNonce(allocator: std.mem.Allocator, random_bytes: []const u8) ![]u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    const out = try allocator.alloc(u8, enc.calcSize(random_bytes.len));
    _ = enc.encode(out, random_bytes);
    return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const test_key_hex = "cd9994e3a0c5ca40c2652ff21ab401d6d3a1a5c5fd5482ae62c03ce32d340b49";
const test_nonce = "AAECAwQFBgcICQoLDA0ODw";
const test_payload = "{\"Key\":\"k\",\"Value\":\"v\"}";
// Independent KAT computed with Python's hmac/hashlib over the canonical layout.
const test_sig = "678c7d6df0a27364f8c4d1e2e52c477990cf59e6a3f0566d4ed8c8996144d798";

fn testKey() [32]u8 {
    var key: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&key, test_key_hex) catch unreachable;
    return key;
}

test "known-answer HMAC vector" {
    const alloc = std.testing.allocator;
    const key = testKey();
    const got = try sign(alloc, &key, 1234, 42, test_nonce, test_payload);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(test_sig, got);
    try std.testing.expect(verify(&key, .{
        .pid = 1234,
        .counter = 42,
        .nonce = test_nonce,
        .sig = test_sig,
    }, test_payload));

    // A different key must not validate.
    var bad_key = key;
    bad_key[0] ^= 1;
    try std.testing.expect(!verify(&bad_key, .{
        .pid = 1234,
        .counter = 42,
        .nonce = test_nonce,
        .sig = test_sig,
    }, test_payload));
}

test "encode/decode roundtrip and verification after decoding" {
    const alloc = std.testing.allocator;
    const key = testKey();
    var encoded_payload: [std.base64.standard.Encoder.calcSize(test_payload.len)]u8 = undefined;
    const payload_b64 = std.base64.standard.Encoder.encode(&encoded_payload, test_payload);

    const original = Envelope{
        .pid = 1234,
        .counter = 42,
        .nonce = test_nonce,
        .sig = test_sig,
        .payload = payload_b64,
    };
    const json = try encodeEnvelope(alloc, original);
    defer alloc.free(json);
    try std.testing.expectEqualStrings(
        "{\"Pid\":1234,\"Counter\":42,\"Nonce\":\"AAECAwQFBgcICQoLDA0ODw\",\"Sig\":\"678c7d6df0a27364f8c4d1e2e52c477990cf59e6a3f0566d4ed8c8996144d798\",\"Payload\":\"eyJLZXkiOiJrIiwiVmFsdWUiOiJ2In0=\"}",
        json,
    );

    const decoded = try decodeEnvelope(alloc, json);
    defer {
        if (decoded.nonce.len != 0) alloc.free(decoded.nonce);
        if (decoded.sig.len != 0) alloc.free(decoded.sig);
        if (decoded.payload.len != 0) alloc.free(decoded.payload);
    }
    try std.testing.expectEqual(original.pid, decoded.pid);
    try std.testing.expectEqual(original.counter, decoded.counter);
    try std.testing.expectEqualStrings(original.nonce, decoded.nonce);
    try std.testing.expectEqualStrings(original.sig, decoded.sig);
    try std.testing.expectEqualStrings(original.payload, decoded.payload);

    // Caller decodes the standard-base64 payload, then verifies it.
    const plain = try alloc.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(decoded.payload));
    defer alloc.free(plain);
    try std.base64.standard.Decoder.decode(plain, decoded.payload);
    try std.testing.expectEqualStrings(test_payload, plain);
    try std.testing.expect(verify(&key, decoded, plain));
}

test "tampered fields and payload are rejected" {
    const key = testKey();
    const base = Envelope{
        .pid = 1234,
        .counter = 42,
        .nonce = test_nonce,
        .sig = test_sig,
    };
    try std.testing.expect(verify(&key, base, test_payload));
    try std.testing.expect(!verify(&key, .{ .pid = 1235, .counter = 42, .nonce = test_nonce, .sig = test_sig }, test_payload));
    try std.testing.expect(!verify(&key, .{ .pid = 1234, .counter = 43, .nonce = test_nonce, .sig = test_sig }, test_payload));
    try std.testing.expect(!verify(&key, .{ .pid = 1234, .counter = 42, .nonce = "tamperednonce", .sig = test_sig }, test_payload));
    try std.testing.expect(!verify(&key, base, "{\"Key\":\"k\",\"Value\":\"x\"}"));
    try std.testing.expect(!verify(&key, base, test_payload ++ " "));
}

test "malformed signatures are rejected without panicking" {
    const key = testKey();
    const base = Envelope{ .pid = 1234, .counter = 42, .nonce = test_nonce };
    try std.testing.expect(!verify(&key, base, test_payload)); // empty
    try std.testing.expect(!verify(&key, .{ .pid = 1234, .counter = 42, .nonce = test_nonce, .sig = "abcd" }, test_payload)); // short
    try std.testing.expect(!verify(&key, .{ .pid = 1234, .counter = 42, .nonce = test_nonce, .sig = test_sig ++ "00" }, test_payload)); // long
    try std.testing.expect(!verify(&key, .{ .pid = 1234, .counter = 42, .nonce = test_nonce, .sig = "z" ** 64 }, test_payload)); // non-hex
    var upper: [64]u8 = undefined;
    @memcpy(&upper, test_sig);
    for (&upper) |*ch| ch.* = std.ascii.toUpper(ch.*);
    try std.testing.expect(!verify(&key, .{ .pid = 1234, .counter = 42, .nonce = test_nonce, .sig = &upper }, test_payload)); // uppercase
}

test "decodeEnvelope defaults missing fields" {
    const alloc = std.testing.allocator;
    const env = try decodeEnvelope(alloc, "{}");
    try std.testing.expectEqual(0, env.pid);
    try std.testing.expectEqual(0, env.counter);
    try std.testing.expectEqualStrings("", env.nonce);
    try std.testing.expectEqualStrings("", env.sig);
    try std.testing.expectEqualStrings("", env.payload);
    const partial = try decodeEnvelope(alloc, "{\"Pid\":7,\"Sig\":\"aabb\"}");
    defer {
        if (partial.sig.len != 0) alloc.free(partial.sig);
    }
    try std.testing.expectEqual(7, partial.pid);
    try std.testing.expectEqual(0, partial.counter);
    try std.testing.expectEqualStrings("aabb", partial.sig);
    try std.testing.expectError(error.SyntaxError, decodeEnvelope(alloc, "not json"));
}

test "makeNonce encoding" {
    const alloc = std.testing.allocator;
    var bytes: [16]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = @intCast(i);
    const nonce = try makeNonce(alloc, &bytes);
    defer alloc.free(nonce);
    try std.testing.expectEqualStrings(test_nonce, nonce);
    try std.testing.expectEqual(@as(usize, 22), nonce.len);
    try std.testing.expect(std.mem.indexOfAny(u8, nonce, "+/=") == null);
}
