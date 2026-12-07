//! v2 sync protocol data types for kvass, layered alongside the Go-compatible
//! v1 wire format in `model.zig`.
//!
//! Pure Zig: no libc, no @cImport, no build.zig changes required.
//!
//! Note on randomness: this Zig build (0.16.0-dev.2368+380ea6fb5) no longer
//! provides `std.crypto.random`; secure randomness now requires an `std.Io`
//! (`std.Io.randomSecure`) which a pure data module does not receive. To keep
//! the requested public signature exactly, `newVersion` seeds a ChaCha8 CSPRNG
//! from best-effort local entropy (monotonic timer + atomic sequence + stack /
//! parent addresses + HLC fields). This is suitable for uniqueness, but is not
//! a substitute for OS entropy. `newVersionWithEntropy` is provided for callers
//! that have an external entropy source and need deterministic IDs.
//!
//! Memory: slices returned by `newVersion` and `decodeEntries` are allocated
//! with the caller's allocator. Free them with the (test-local) helpers below
//! or with an arena allocator at the call site.

const std = @import("std");

/// Hybrid logical clock: milliseconds since Unix epoch plus a logical counter.
/// Ties are broken by pid: the *lower* pid is greater (Go's `-pid` rule).
pub const Hlc = struct {
    wall: u64 = 0,
    logical: u16 = 0,
    pid: u32 = 0,

    /// Starts at the epoch. No time source is consulted; call `tick` first.
    pub fn init(pid: u32) Hlc {
        return .{ .pid = pid };
    }

    /// Local event: advance to `now_ms`, or bump the logical counter.
    pub fn tick(self: *Hlc, now_ms: u64) void {
        if (now_ms > self.wall) {
            self.wall = now_ms;
            self.logical = 0;
        } else {
            self.logical = nextLogical(self.logical);
        }
    }

    /// Remote event: standard HLC receive rule. `pid` is never changed.
    pub fn observe(self: *Hlc, remote: Hlc, now_ms: u64) void {
        const l = @max(self.wall, @max(remote.wall, now_ms));
        if (l == self.wall and l == remote.wall) {
            self.logical = nextLogical(@max(self.logical, remote.logical));
        } else if (l == self.wall) {
            self.logical = nextLogical(self.logical);
        } else if (l == remote.wall) {
            self.logical = nextLogical(remote.logical);
        } else {
            self.logical = 0;
        }
        self.wall = l;
    }

    /// wall, then logical, then lower pid wins.
    pub fn compare(a: Hlc, b: Hlc) std.math.Order {
        var order = std.math.order(a.wall, b.wall);
        if (order != .eq) return order;
        order = std.math.order(a.logical, b.logical);
        if (order != .eq) return order;
        return std.math.order(b.pid, a.pid); // invert: lower pid is greater
    }

    pub fn isGreater(a: Hlc, b: Hlc) bool {
        return compare(a, b) == .gt;
    }
};

fn nextLogical(x: u16) u16 {
    return if (x == std.math.maxInt(u16)) x else x + 1;
}

/// A version id is base64url-no-pad of 16 random bytes; "" means genesis.
pub const Version = struct {
    id: []const u8 = "",
    parent: []const u8 = "",
    hlc: Hlc = .{},
};

/// v2 entry. The scalar fields duplicate the v1 wire fields for compatibility.
pub const V2Entry = struct {
    key: []const u8 = "",
    value: []const u8 = "",
    url_token: []const u8 = "",
    timestamp_unix_micro: i64 = 0,
    counter: u64 = 0,
    process_id: u32 = 0,
    version: Version = .{},
};

// ---------------------------------------------------------------------------
// Version ids
// ---------------------------------------------------------------------------

var id_sequence = std.atomic.Value(u64).init(0);

fn localSeed(hlc: Hlc, parent: []const u8) [std.Random.ChaCha.secret_seed_length]u8 {
    var seed: [std.Random.ChaCha.secret_seed_length]u8 = undefined;
    var timer = std.time.Timer.start() catch null;
    const monotonic_ns: u64 = if (timer) |*t| t.read() else 0;
    const seq = id_sequence.fetchAdd(1, .monotonic);
    const parent_addr: u64 = @intCast(@intFromPtr(parent.ptr));
    const local_addr: u64 = @intCast(@intFromPtr(&seed));

    std.mem.writeInt(u64, seed[0..8], monotonic_ns, .little);
    std.mem.writeInt(u64, seed[8..16], seq, .little);
    std.mem.writeInt(u64, seed[16..24], parent_addr ^ (local_addr << 3), .little);
    std.mem.writeInt(u64, seed[24..32], hlc.wall ^ (@as(u64, hlc.logical) << 16) ^ hlc.pid ^ seq, .little);
    return seed;
}

fn versionFromBytes(
    allocator: std.mem.Allocator,
    parent: []const u8,
    hlc: Hlc,
    bytes: []const u8,
) !Version {
    const id_len = std.base64.url_safe_no_pad.Encoder.calcSize(bytes.len);
    const id = try allocator.alloc(u8, id_len);
    errdefer allocator.free(id);
    _ = std.base64.url_safe_no_pad.Encoder.encode(id, bytes);

    const copied_parent = try allocator.dupe(u8, parent);
    errdefer allocator.free(copied_parent);

    return .{ .id = id, .parent = copied_parent, .hlc = hlc };
}

/// Creates a new version with a fresh 16-byte id encoded as base64url-no-pad.
pub fn newVersion(allocator: std.mem.Allocator, parent: []const u8, hlc: Hlc) !Version {
    var bytes: [16]u8 = undefined;
    var rng = std.Random.ChaCha.init(localSeed(hlc, parent));
    rng.fill(&bytes);
    return versionFromBytes(allocator, parent, hlc, &bytes);
}

/// Deterministic variant: at least 32 bytes of caller-supplied entropy seed the
/// same ChaCha8 generator. Handy for tests and for callers with an `std.Io`.
pub fn newVersionWithEntropy(
    allocator: std.mem.Allocator,
    parent: []const u8,
    hlc: Hlc,
    entropy: []const u8,
) !Version {
    if (entropy.len < std.Random.ChaCha.secret_seed_length) return error.InsufficientEntropy;
    var seed: [std.Random.ChaCha.secret_seed_length]u8 = undefined;
    @memcpy(&seed, entropy[0..seed.len]);
    var rng = std.Random.ChaCha.init(seed);
    var bytes: [16]u8 = undefined;
    rng.fill(&bytes);
    return versionFromBytes(allocator, parent, hlc, &bytes);
}

fn freeVersion(allocator: std.mem.Allocator, version: Version) void {
    allocator.free(version.id);
    allocator.free(version.parent);
}

// ---------------------------------------------------------------------------
// JSON: compact encoders, tolerant decoders
// ---------------------------------------------------------------------------

fn writeJsonString(writer: *std.Io.Writer, s: []const u8) !void {
    try std.json.Stringify.value(s, .{}, writer);
}

/// Matches Go's json.Marshal of []V2Entry: `Value` is standard base64.
pub fn encodeEntries(allocator: std.mem.Allocator, entries: []const V2Entry) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeByte('[');
    for (entries, 0..) |e, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"Key\":");
        try writeJsonString(w, e.key);
        try w.writeAll(",\"Value\":\"");
        const encoded_len = std.base64.standard.Encoder.calcSize(e.value.len);
        const encoded = try allocator.alloc(u8, encoded_len);
        defer allocator.free(encoded);
        _ = std.base64.standard.Encoder.encode(encoded, e.value);
        try w.writeAll(encoded);
        try w.writeAll("\",\"UrlToken\":");
        try writeJsonString(w, e.url_token);
        try w.print(",\"TimestampUnixMicro\":{d},\"Counter\":{d},\"ProcessID\":{d}", .{
            e.timestamp_unix_micro, e.counter, e.process_id,
        });
        try w.writeAll(",\"Version\":{\"Id\":");
        try writeJsonString(w, e.version.id);
        try w.writeAll(",\"Parent\":");
        try writeJsonString(w, e.version.parent);
        try w.writeAll(",\"Hlc\":{");
        try w.print("\"Wall\":{d},\"Logical\":{d},\"Pid\":{d}", .{
            e.version.hlc.wall, e.version.hlc.logical, e.version.hlc.pid,
        });
        try w.writeAll("}}}");
    }
    try w.writeByte(']');
    return out.toOwnedSlice();
}

fn jsonString(obj: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    if (obj.get(name)) |v| switch (v) {
        .string => |s| return s,
        else => {},
    };
    return null;
}

fn jsonInteger(v: std.json.Value) ?i64 {
    return switch (v) {
        .integer => |n| n,
        .number_string => |s| std.fmt.parseInt(i64, s, 10) catch null,
        .float => |n| blk: {
            const limit: f64 = @floatFromInt(std.math.maxInt(i64));
            if (!std.math.isFinite(n) or n < -limit or n >= limit) break :blk null;
            break :blk @intFromFloat(n);
        },
        else => null,
    };
}

fn jsonInt(obj: std.json.ObjectMap, name: []const u8) i64 {
    const v = obj.get(name) orelse return 0;
    return jsonInteger(v) orelse 0;
}

fn jsonUInt(obj: std.json.ObjectMap, name: []const u8, comptime T: type) T {
    return std.math.cast(T, jsonInt(obj, name)) orelse 0;
}

/// Every string field is allocated, so error cleanup can be unconditional.
fn emptyEntry(allocator: std.mem.Allocator) !V2Entry {
    return .{
        .key = try allocator.dupe(u8, ""),
        .value = try allocator.dupe(u8, ""),
        .url_token = try allocator.dupe(u8, ""),
        .version = .{
            .id = try allocator.dupe(u8, ""),
            .parent = try allocator.dupe(u8, ""),
        },
    };
}

fn freeEntry(allocator: std.mem.Allocator, e: V2Entry) void {
    allocator.free(e.key);
    allocator.free(e.value);
    allocator.free(e.url_token);
    allocator.free(e.version.id);
    allocator.free(e.version.parent);
}

fn replaceString(allocator: std.mem.Allocator, dst: *[]const u8, s: []const u8) !void {
    const copy = try allocator.dupe(u8, s);
    allocator.free(dst.*);
    dst.* = copy;
}

fn decodeVersion(allocator: std.mem.Allocator, e: *V2Entry, value: ?std.json.Value) !void {
    const v = value orelse return;
    if (v != .object) return;
    const obj = v.object;
    if (jsonString(obj, "Id")) |s| try replaceString(allocator, &e.version.id, s);
    if (jsonString(obj, "Parent")) |s| try replaceString(allocator, &e.version.parent, s);
    if (obj.get("Hlc")) |hv| {
        if (hv == .object) {
            e.version.hlc.wall = jsonUInt(hv.object, "Wall", u64);
            e.version.hlc.logical = jsonUInt(hv.object, "Logical", u16);
            e.version.hlc.pid = jsonUInt(hv.object, "Pid", u32);
        }
    }
}

fn decodeEntry(allocator: std.mem.Allocator, value: std.json.Value) !V2Entry {
    if (value != .object) return error.InvalidEntry;
    const obj = value.object;

    var e = try emptyEntry(allocator);
    errdefer freeEntry(allocator, e);

    if (jsonString(obj, "Key")) |s| try replaceString(allocator, &e.key, s);
    if (jsonString(obj, "UrlToken")) |s| try replaceString(allocator, &e.url_token, s);
    e.timestamp_unix_micro = jsonInt(obj, "TimestampUnixMicro");
    e.counter = jsonUInt(obj, "Counter", u64);
    e.process_id = jsonUInt(obj, "ProcessID", u32);

    if (jsonString(obj, "Value")) |s| {
        if (s.len != 0) {
            const size = try std.base64.standard.Decoder.calcSizeForSlice(s);
            const buf = try allocator.alloc(u8, size);
            errdefer allocator.free(buf);
            try std.base64.standard.Decoder.decode(buf, s);
            allocator.free(e.value);
            e.value = buf;
        }
    }
    try decodeVersion(allocator, &e, obj.get("Version"));
    return e;
}

/// Missing fields default to zero. Caller owns every returned slice.
pub fn decodeEntries(allocator: std.mem.Allocator, bytes: []const u8) ![]V2Entry {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, scratch.allocator(), bytes, .{});
    defer parsed.deinit();

    if (parsed.value != .array) return error.InvalidEntries;
    var list = std.array_list.Managed(V2Entry).init(allocator);
    errdefer {
        for (list.items) |e| freeEntry(allocator, e);
        list.deinit();
    }
    for (parsed.value.array.items) |item| {
        const entry = try decodeEntry(allocator, item);
        errdefer freeEntry(allocator, entry);
        try list.append(entry);
    }
    return list.toOwnedSlice();
}

/// Compact `{"Pid":..,"Counter":..}`, matching the v1 update request shape.
pub fn encodeRequest(allocator: std.mem.Allocator, pid: u32, counter: u64) ![]u8 {
    return std.fmt.allocPrint(allocator, "{{\"Pid\":{d},\"Counter\":{d}}}", .{ pid, counter });
}

pub fn decodeRequest(allocator: std.mem.Allocator, bytes: []const u8) !struct { pid: u32, counter: u64 } {
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    var parsed = try std.json.parseFromSlice(std.json.Value, scratch.allocator(), bytes, .{});
    defer parsed.deinit();

    if (parsed.value != .object) return error.InvalidRequest;
    const obj = parsed.value.object;
    return .{
        .pid = jsonUInt(obj, "Pid", u32),
        .counter = jsonUInt(obj, "Counter", u64),
    };
}

// ---------------------------------------------------------------------------
// Conflict classification and winner selection
// ---------------------------------------------------------------------------

/// Same version id: the incoming entry is a duplicate.
pub fn isDuplicate(incoming: Version, current: Version) bool {
    return std.mem.eql(u8, incoming.id, current.id);
}

/// The incoming version directly extends the stored one.
pub fn isSequential(incoming: Version, current: Version) bool {
    return std.mem.eql(u8, incoming.parent, current.id);
}

/// Neither duplicate nor sequential. Note that with an empty `current.id` a
/// genesis incoming version (parent == "") is classified as sequential.
pub fn isConcurrent(incoming: Version, current: Version) bool {
    return !isDuplicate(incoming, current) and !isSequential(incoming, current);
}

/// Deterministic merge: greater HLC wins (including its lower-pid tiebreak),
/// then the lower entry `process_id`, then the greater version id bytes.
pub fn winner(a: V2Entry, b: V2Entry) V2Entry {
    const order = Hlc.compare(a.version.hlc, b.version.hlc);
    if (order == .gt) return a;
    if (order == .lt) return b;
    if (a.process_id != b.process_id) return if (a.process_id < b.process_id) a else b;
    return if (std.mem.order(u8, a.version.id, b.version.id) != .lt) a else b;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

fn freeEntries(allocator: std.mem.Allocator, entries: []V2Entry) void {
    for (entries) |e| freeEntry(allocator, e);
    allocator.free(entries);
}

test "HLC init and tick" {
    var h = Hlc.init(42);
    try std.testing.expectEqual(@as(u64, 0), h.wall);
    try std.testing.expectEqual(@as(u16, 0), h.logical);
    try std.testing.expectEqual(@as(u32, 42), h.pid);

    h.tick(1000);
    try std.testing.expectEqual(@as(u64, 1000), h.wall);
    try std.testing.expectEqual(@as(u16, 0), h.logical);

    h.tick(1000);
    h.tick(999); // backwards clock still advances logical
    try std.testing.expectEqual(@as(u64, 1000), h.wall);
    try std.testing.expectEqual(@as(u16, 2), h.logical);

    h.tick(1001);
    try std.testing.expectEqual(@as(u64, 1001), h.wall);
    try std.testing.expectEqual(@as(u16, 0), h.logical);
}

test "HLC observe covers all four branches" {
    // l == wall == remote.wall -> max(logical, remote.logical) + 1
    var h = Hlc{ .wall = 100, .logical = 2, .pid = 7 };
    h.observe(.{ .wall = 100, .logical = 5, .pid = 9 }, 90);
    try std.testing.expectEqual(@as(u64, 100), h.wall);
    try std.testing.expectEqual(@as(u16, 6), h.logical);
    try std.testing.expectEqual(@as(u32, 7), h.pid);

    // l == wall only -> logical + 1
    h = Hlc{ .wall = 100, .logical = 2, .pid = 7 };
    h.observe(.{ .wall = 90, .logical = 9, .pid = 9 }, 100);
    try std.testing.expectEqual(@as(u64, 100), h.wall);
    try std.testing.expectEqual(@as(u16, 3), h.logical);

    // l == remote.wall only -> remote.logical + 1
    h = Hlc{ .wall = 100, .logical = 2, .pid = 7 };
    h.observe(.{ .wall = 200, .logical = 4, .pid = 9 }, 150);
    try std.testing.expectEqual(@as(u64, 200), h.wall);
    try std.testing.expectEqual(@as(u16, 5), h.logical);

    // l is `now` -> logical resets
    h = Hlc{ .wall = 100, .logical = 2, .pid = 7 };
    h.observe(.{ .wall = 50, .logical = 1, .pid = 9 }, 300);
    try std.testing.expectEqual(@as(u64, 300), h.wall);
    try std.testing.expectEqual(@as(u16, 0), h.logical);
    try std.testing.expectEqual(@as(u32, 7), h.pid);
}

test "HLC ordering and lower-pid tiebreak" {
    const a = Hlc{ .wall = 10, .logical = 2, .pid = 5 };
    const b = Hlc{ .wall = 10, .logical = 2, .pid = 9 };
    try std.testing.expectEqual(std.math.Order.gt, Hlc.compare(a, b));
    try std.testing.expect(Hlc.isGreater(a, b));
    try std.testing.expect(!Hlc.isGreater(b, a));
    try std.testing.expect(Hlc.isGreater(.{ .wall = 11, .logical = 0, .pid = 999 }, a));
    try std.testing.expect(Hlc.isGreater(.{ .wall = 10, .logical = 3, .pid = 999 }, a));
    try std.testing.expectEqual(std.math.Order.eq, Hlc.compare(a, a));
}

test "compact JSON encoding matches expected wire format" {
    const entries = [_]V2Entry{.{ .key = "k", .value = "v" }};
    const bytes = try encodeEntries(std.testing.allocator, &entries);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings(
        "[{\"Key\":\"k\",\"Value\":\"dg==\",\"UrlToken\":\"\",\"TimestampUnixMicro\":0,\"Counter\":0,\"ProcessID\":0,\"Version\":{\"Id\":\"\",\"Parent\":\"\",\"Hlc\":{\"Wall\":0,\"Logical\":0,\"Pid\":0}}}]",
        bytes,
    );
}

test "JSON roundtrip with unicode keys and binary values" {
    const binary = [_]u8{ 0x00, 0x01, 0x7f, 0x80, 0xff, 'h', 'i' };
    const entries = [_]V2Entry{.{
        .key = "caf\u{e9}/\u{65e5}\u{672c}\"quoted\"\n",
        .value = &binary,
        .url_token = "t\u{f6}k=en",
        .timestamp_unix_micro = -1234567,
        .counter = 9007199254740993,
        .process_id = 4242,
        .version = .{
            .id = "id-\u{e9}",
            .parent = "parent-1",
            .hlc = .{ .wall = 1700000000000, .logical = 7, .pid = 4242 },
        },
    }};
    const bytes = try encodeEntries(std.testing.allocator, &entries);
    defer std.testing.allocator.free(bytes);

    const decoded = try decodeEntries(std.testing.allocator, bytes);
    defer freeEntries(std.testing.allocator, decoded);

    try std.testing.expectEqual(@as(usize, 1), decoded.len);
    try std.testing.expectEqualStrings(entries[0].key, decoded[0].key);
    try std.testing.expectEqualSlices(u8, entries[0].value, decoded[0].value);
    try std.testing.expectEqualStrings(entries[0].url_token, decoded[0].url_token);
    try std.testing.expectEqual(@as(i64, -1234567), decoded[0].timestamp_unix_micro);
    try std.testing.expectEqual(@as(u64, 9007199254740993), decoded[0].counter);
    try std.testing.expectEqual(@as(u32, 4242), decoded[0].process_id);
    try std.testing.expectEqualStrings(entries[0].version.id, decoded[0].version.id);
    try std.testing.expectEqualStrings(entries[0].version.parent, decoded[0].version.parent);
    try std.testing.expectEqual(Hlc.compare(entries[0].version.hlc, decoded[0].version.hlc), .eq);

    // Re-encoding the decoded entries is byte-for-byte stable.
    const again = try encodeEntries(std.testing.allocator, decoded);
    defer std.testing.allocator.free(again);
    try std.testing.expectEqualSlices(u8, bytes, again);
}

test "decoder tolerates missing fields and partial nesting" {
    const decoded = try decodeEntries(std.testing.allocator, "[{}]");
    defer freeEntries(std.testing.allocator, decoded);
    try std.testing.expectEqual(@as(usize, 1), decoded.len);
    try std.testing.expectEqual(@as(u64, 0), decoded[0].counter);
    try std.testing.expectEqual(@as(i64, 0), decoded[0].timestamp_unix_micro);
    try std.testing.expectEqual(@as(u32, 0), decoded[0].version.hlc.pid);

    const partial = try decodeEntries(std.testing.allocator, "[{\"Key\":\"a\",\"Value\":\"\",\"Version\":{\"Id\":\"x\",\"Hlc\":{\"Wall\":5}}}]");
    defer freeEntries(std.testing.allocator, partial);
    try std.testing.expectEqualStrings("x", partial[0].version.id);
    try std.testing.expectEqual(@as(u64, 5), partial[0].version.hlc.wall);
    try std.testing.expectEqual(@as(u16, 0), partial[0].version.hlc.logical);
    try std.testing.expectEqualStrings("", partial[0].version.parent);
}

test "decoder rejects malformed base64 and non-array roots" {
    try std.testing.expectError(error.InvalidEntries, decodeEntries(std.testing.allocator, "{}"));
    // "!!!" is both invalid base64 and invalid padding length.
    const result = decodeEntries(std.testing.allocator, "[{\"Value\":\"!!!\"}]");
    try std.testing.expectError(error.InvalidPadding, result);
}

test "request encode/decode" {
    const bytes = try encodeRequest(std.testing.allocator, 7, 12345);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualStrings("{\"Pid\":7,\"Counter\":12345}", bytes);

    const req = try decodeRequest(std.testing.allocator, bytes);
    try std.testing.expectEqual(@as(u32, 7), req.pid);
    try std.testing.expectEqual(@as(u64, 12345), req.counter);

    const empty = try decodeRequest(std.testing.allocator, "{}");
    try std.testing.expectEqual(@as(u32, 0), empty.pid);
    try std.testing.expectEqual(@as(u64, 0), empty.counter);

    const extra = try decodeRequest(std.testing.allocator, "{\"Pid\":3,\"Counter\":4,\"Unknown\":true}");
    try std.testing.expectEqual(@as(u32, 3), extra.pid);
    try std.testing.expectEqual(@as(u64, 4), extra.counter);
    try std.testing.expectError(error.InvalidRequest, decodeRequest(std.testing.allocator, "[]"));
}

test "version ids are unique base64url-no-pad encodings of 16 bytes" {
    const a = try newVersion(std.testing.allocator, "", Hlc{ .wall = 1, .pid = 1 });
    defer freeVersion(std.testing.allocator, a);
    const b = try newVersion(std.testing.allocator, a.id, Hlc{ .wall = 1, .pid = 1 });
    defer freeVersion(std.testing.allocator, b);

    try std.testing.expectEqual(@as(usize, 22), a.id.len);
    try std.testing.expect(!std.mem.eql(u8, a.id, b.id));
    var raw: [16]u8 = undefined;
    try std.base64.url_safe_no_pad.Decoder.decode(&raw, a.id);
    try std.testing.expectEqualStrings("", a.parent);
    try std.testing.expectEqualStrings(a.id, b.parent);

    // Deterministic helper: identical entropy yields identical ids.
    const entropy = [_]u8{0xAB} ** 32;
    const c = try newVersionWithEntropy(std.testing.allocator, "", .{}, &entropy);
    defer freeVersion(std.testing.allocator, c);
    const d = try newVersionWithEntropy(std.testing.allocator, "", .{}, &entropy);
    defer freeVersion(std.testing.allocator, d);
    try std.testing.expectEqualStrings(c.id, d.id);
    try std.testing.expectError(error.InsufficientEntropy, newVersionWithEntropy(
        std.testing.allocator,
        "",
        .{},
        "short",
    ));
}

test "conflict classification" {
    const incoming = Version{ .id = "c", .parent = "b" };
    try std.testing.expect(isDuplicate(incoming, .{ .id = "c", .parent = "b" }));
    try std.testing.expect(!isDuplicate(incoming, .{}));
    try std.testing.expect(isSequential(incoming, .{ .id = "b" }));
    try std.testing.expect(!isSequential(incoming, .{ .id = "x" }));
    try std.testing.expect(isConcurrent(incoming, .{ .id = "x" }));
    try std.testing.expect(isConcurrent(incoming, .{})); // current.id may be ""

    // A genesis incoming version against an empty current is sequential.
    const genesis = Version{ .id = "g", .parent = "" };
    try std.testing.expect(isSequential(genesis, .{}));
    try std.testing.expect(!isConcurrent(genesis, .{}));
    try std.testing.expect(isConcurrent(genesis, .{ .id = "other" }));
}

test "winner is deterministic and symmetric" {
    const base = V2Entry{ .version = .{ .id = "a", .hlc = .{ .wall = 10, .logical = 1, .pid = 5 } }, .process_id = 5 };
    const older = V2Entry{ .version = .{ .id = "z", .hlc = .{ .wall = 9, .logical = 99, .pid = 1 } }, .process_id = 1 };
    try std.testing.expectEqualStrings("a", winner(base, older).version.id);
    try std.testing.expectEqualStrings("a", winner(older, base).version.id);

    // Same wall/logical: lower HLC pid wins.
    const high_pid = V2Entry{ .version = .{ .id = "z", .hlc = .{ .wall = 10, .logical = 1, .pid = 9 } } };
    try std.testing.expectEqualStrings("a", winner(base, high_pid).version.id);
    try std.testing.expectEqualStrings("a", winner(high_pid, base).version.id);

    // HLC fully tied: lower entry process_id wins.
    const high_v1_pid = V2Entry{ .version = .{ .id = "z", .hlc = .{ .wall = 10, .logical = 1, .pid = 5 } }, .process_id = 9 };
    try std.testing.expectEqualStrings("a", winner(base, high_v1_pid).version.id);
    try std.testing.expectEqualStrings("a", winner(high_v1_pid, base).version.id);

    // All clocks and pids tied: greater version id bytes win.
    const a = V2Entry{ .version = .{ .id = "aaa", .hlc = .{ .wall = 10, .logical = 1, .pid = 5 } }, .process_id = 5 };
    const b = V2Entry{ .version = .{ .id = "bbb", .hlc = .{ .wall = 10, .logical = 1, .pid = 5 } }, .process_id = 5 };
    try std.testing.expectEqualStrings("bbb", winner(a, b).version.id);
    try std.testing.expectEqualStrings("bbb", winner(b, a).version.id);
}
