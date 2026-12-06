//! AES-256-GCM wire encryption. Go's cipher.NewGCM writes nonce || ciphertext
//! || tag, which is reproduced here with Zig's std.crypto AEAD primitive.
const std = @import("std");

const Aes = std.crypto.aead.aes_gcm.Aes256Gcm;

pub fn decodeHexKey(hex: []const u8) ![32]u8 {
    if (hex.len != 64) return error.InvalidKeyLength;
    var key: [32]u8 = undefined;
    var i: usize = 0;
    while (i < 32) : (i += 1) {
        const hi = std.fmt.charToDigit(hex[i * 2], 16) catch return error.InvalidHex;
        const lo = std.fmt.charToDigit(hex[i * 2 + 1], 16) catch return error.InvalidHex;
        key[i] = (hi << 4) | lo;
    }
    return key;
}

pub fn randomBytes(io: std.Io, buf: []u8) void {
    io.random(buf);
}

pub fn encrypt(alloc: std.mem.Allocator, io: std.Io, key_hex: []const u8, data: []const u8) ![]u8 {
    const key = try decodeHexKey(key_hex);
    var nonce: [Aes.nonce_length]u8 = undefined;
    randomBytes(io, &nonce);

    const result = try alloc.alloc(u8, nonce.len + data.len + Aes.tag_length);
    @memcpy(result[0..nonce.len], &nonce);
    var tag: [Aes.tag_length]u8 = undefined;
    Aes.encrypt(result[nonce.len .. nonce.len + data.len], &tag, data, "", nonce, key);
    @memcpy(result[nonce.len + data.len ..], &tag);
    return result;
}

/// Unbiased CSPRNG for values such as ProcessID (Go uses crypto/rand).
pub fn csprng(io: std.Io) std.Random.ChaCha {
    var seed: [std.Random.ChaCha.secret_seed_length]u8 = undefined;
    io.random(&seed);
    return std.Random.ChaCha.init(seed);
}

pub fn decrypt(alloc: std.mem.Allocator, key_hex: []const u8, data: []const u8) ![]u8 {
    const key = try decodeHexKey(key_hex);
    if (data.len < Aes.nonce_length + Aes.tag_length) return error.DataTooShort;
    var nonce: [Aes.nonce_length]u8 = undefined;
    @memcpy(&nonce, data[0..Aes.nonce_length]);
    const ciphertext = data[Aes.nonce_length .. data.len - Aes.tag_length];
    var tag: [Aes.tag_length]u8 = undefined;
    @memcpy(&tag, data[data.len - Aes.tag_length ..]);

    const plain = try alloc.alloc(u8, ciphertext.len);
    try Aes.decrypt(plain, ciphertext, tag, "", nonce, key);
    return plain;
}

test "encrypt/decrypt roundtrip" {
    const alloc = std.testing.allocator;
    const key = "cd9994e3a0c5ca40c2652ff21ab401d6d3a1a5c5fd5482ae62c03ce32d340b49";
    const text = "Hello Crypto!";
    const enc = try encrypt(alloc, std.testing.io, key, text);
    defer alloc.free(enc);
    const dec = try decrypt(alloc, key, enc);
    defer alloc.free(dec);
    try std.testing.expectEqualStrings(text, dec);
}
