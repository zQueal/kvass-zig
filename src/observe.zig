//! Optional observability output for the Zig kvass port.
//!
//! These helpers are intentionally isolated from the CLI: hidden flags may
//! call them, while default CLI output is untouched. Every function returns a
//! freshly allocated, caller-owned slice built with the supplied allocator.
//!
//! Output choice: compact JSON (no spaces outside string values) followed by a
//! single trailing newline. That keeps each document one line, which is
//! convenient for line-oriented logs and for hidden CLI flags that print it
//! verbatim. All strings are escaped through `std.json.Stringify.value`, so
//! quotes, backslashes, control characters and UTF-8 are handled correctly.
//! Field names are lowercase snake_case.

const std = @import("std");

/// Human-readable build identifier. Needs no allocator and never fails.
pub fn versionString() []const u8 {
    return "kvass-zig 0.2.0";
}

/// A single key conflict: the local winner, the incoming value, and the
/// wall-clock time (milliseconds since the Unix epoch) of the observation.
pub const Conflict = struct {
    key: []const u8,
    current_id: []const u8,
    incoming_id: []const u8,
    wall_ms: u64,
};

fn writeJsonString(w: *std.Io.Writer, s: []const u8) !void {
    try std.json.Stringify.value(s, .{}, w);
}

/// `{"keys":["...","..."]}\n`
pub fn keysJson(allocator: std.mem.Allocator, keys: []const []const u8) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\"keys\":[");
    for (keys, 0..) |key, i| {
        if (i != 0) try w.writeByte(',');
        try writeJsonString(w, key);
    }
    try w.writeAll("]}\n");
    return out.toOwnedSlice();
}

/// `{"key":"...","pid":...,"remote":"...","remote_counter":...,"counter":...}\n`
pub fn configJson(
    allocator: std.mem.Allocator,
    key_hex: []const u8,
    pid: u32,
    remote: []const u8,
    remote_counter: u64,
    counter: u64,
) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\"key\":");
    try writeJsonString(w, key_hex);
    try w.print(",\"pid\":{d},\"remote\":", .{pid});
    try writeJsonString(w, remote);
    try w.print(",\"remote_counter\":{d},\"counter\":{d}}}\n", .{ remote_counter, counter });
    return out.toOwnedSlice();
}

/// `{"pid":...,"remote":"...","counter":...,"remote_counter":...,"pending":...,"conflicts":...,"reachable":...,"protocol":"..."}\n`
pub fn statusJson(
    allocator: std.mem.Allocator,
    pid: u32,
    remote: []const u8,
    counter: u64,
    remote_counter: u64,
    pending: usize,
    conflicts: usize,
    reachable: bool,
    protocol: []const u8,
) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\"pid\":");
    try w.print("{d},\"remote\":", .{pid});
    try writeJsonString(w, remote);
    try w.print(",\"counter\":{d},\"remote_counter\":{d},\"pending\":{d},\"conflicts\":{d},\"reachable\":{s},\"protocol\":", .{
        counter,
        remote_counter,
        pending,
        conflicts,
        if (reachable) "true" else "false",
    });
    try writeJsonString(w, protocol);
    try w.writeAll("}\n");
    return out.toOwnedSlice();
}

/// `{"conflicts":[{"key":"...","current_id":"...","incoming_id":"...","wall_ms":...},...]}\n`
pub fn conflictsJson(allocator: std.mem.Allocator, conflicts: []const Conflict) ![]u8 {
    var out = std.Io.Writer.Allocating.init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.writeAll("{\"conflicts\":[");
    for (conflicts, 0..) |c, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"key\":");
        try writeJsonString(w, c.key);
        try w.writeAll(",\"current_id\":");
        try writeJsonString(w, c.current_id);
        try w.writeAll(",\"incoming_id\":");
        try writeJsonString(w, c.incoming_id);
        try w.print(",\"wall_ms\":{d}}}", .{c.wall_ms});
    }
    try w.writeAll("]}\n");
    return out.toOwnedSlice();
}

test "versionString is constant and allocator-free" {
    try std.testing.expectEqualStrings("kvass-zig 0.2.0", versionString());
}

fn parseValue(alloc: std.mem.Allocator, bytes: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, alloc, bytes, .{});
}

fn field(obj: std.json.ObjectMap, name: []const u8) !std.json.Value {
    return obj.get(name) orelse error.MissingField;
}

test "keysJson escapes quotes, backslashes, control chars and unicode" {
    const alloc = std.testing.allocator;
    const keys = [_][]const u8{
        "plain",
        "a\"quoted\"key",
        "back\\slash",
        "caf\u{e9} \u{2603}\t\n",
        "",
    };
    const out = try keysJson(alloc, &keys);
    defer alloc.free(out);
    try std.testing.expect(out[out.len - 1] == '\n');

    var parsed = try parseValue(alloc, out);
    defer parsed.deinit();
    const arr = parsed.value.object.get("keys").?.array.items;
    try std.testing.expectEqual(keys.len, arr.len);
    for (keys, arr) |want, got| {
        try std.testing.expectEqualStrings(want, got.string);
    }
}

test "keysJson empty list" {
    const alloc = std.testing.allocator;
    const out = try keysJson(alloc, &.{});
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"keys\":[]}\n", out);

    var parsed = try parseValue(alloc, out);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 0), parsed.value.object.get("keys").?.array.items.len);
}

test "configJson escapes strings and emits all numeric fields" {
    const alloc = std.testing.allocator;
    const out = try configJson(alloc, "ab\"cd\\ef\u{2603}", 4_294_967_295, "host\"one\\two", 9_223_372_036_854_775_807, 7);
    defer alloc.free(out);
    try std.testing.expect(out[out.len - 1] == '\n');

    var parsed = try parseValue(alloc, out);
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("ab\"cd\\ef\u{2603}", (try field(obj, "key")).string);
    try std.testing.expectEqual(@as(i64, 4_294_967_295), (try field(obj, "pid")).integer);
    try std.testing.expectEqualStrings("host\"one\\two", (try field(obj, "remote")).string);
    try std.testing.expectEqual(@as(i64, 9_223_372_036_854_775_807), (try field(obj, "remote_counter")).integer);
    try std.testing.expectEqual(@as(i64, 7), (try field(obj, "counter")).integer);
}

test "statusJson covers booleans, zero values and large numbers" {
    const alloc = std.testing.allocator;

    const reachable_out = try statusJson(alloc, 42, "peer", 100, 99, 3, 2, true, "http/1.1");
    defer alloc.free(reachable_out);
    var reachable = try parseValue(alloc, reachable_out);
    defer reachable.deinit();
    const r = reachable.value.object;
    try std.testing.expectEqual(@as(i64, 42), (try field(r, "pid")).integer);
    try std.testing.expectEqualStrings("peer", (try field(r, "remote")).string);
    try std.testing.expectEqual(@as(i64, 100), (try field(r, "counter")).integer);
    try std.testing.expectEqual(@as(i64, 99), (try field(r, "remote_counter")).integer);
    try std.testing.expectEqual(@as(i64, 3), (try field(r, "pending")).integer);
    try std.testing.expectEqual(@as(i64, 2), (try field(r, "conflicts")).integer);
    try std.testing.expectEqual(true, (try field(r, "reachable")).bool);
    try std.testing.expectEqualStrings("http/1.1", (try field(r, "protocol")).string);

    const unreachable_out = try statusJson(alloc, 0, "", 0, 0, 0, 0, false, "");
    defer alloc.free(unreachable_out);
    var unreachable_parsed = try parseValue(alloc, unreachable_out);
    defer unreachable_parsed.deinit();
    const u = unreachable_parsed.value.object;
    try std.testing.expectEqual(false, (try field(u, "reachable")).bool);
    try std.testing.expectEqual(@as(i64, 0), (try field(u, "pid")).integer);
    try std.testing.expectEqual(@as(i64, 0), (try field(u, "counter")).integer);
    try std.testing.expectEqual(@as(i64, 0), (try field(u, "remote_counter")).integer);
    try std.testing.expectEqual(@as(i64, 0), (try field(u, "pending")).integer);
    try std.testing.expectEqual(@as(i64, 0), (try field(u, "conflicts")).integer);
    try std.testing.expectEqualStrings("", (try field(u, "remote")).string);
    try std.testing.expectEqualStrings("", (try field(u, "protocol")).string);
}

test "conflictsJson empty list" {
    const alloc = std.testing.allocator;
    const out = try conflictsJson(alloc, &.{});
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"conflicts\":[]}\n", out);

    var parsed = try parseValue(alloc, out);
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 0), parsed.value.object.get("conflicts").?.array.items.len);
}

test "conflictsJson escapes ids and emits wall_ms" {
    const alloc = std.testing.allocator;
    const items = [_]Conflict{
        .{ .key = "k\"1", .current_id = "cur\\id", .incoming_id = "in\u{2603}", .wall_ms = 1_700_000_000_123 },
        .{ .key = "", .current_id = "", .incoming_id = "line\nbreak", .wall_ms = 0 },
    };
    const out = try conflictsJson(alloc, &items);
    defer alloc.free(out);
    try std.testing.expect(out[out.len - 1] == '\n');

    var parsed = try parseValue(alloc, out);
    defer parsed.deinit();
    const arr = parsed.value.object.get("conflicts").?.array.items;
    try std.testing.expectEqual(items.len, arr.len);
    for (items, arr) |want, got| {
        const obj = got.object;
        try std.testing.expectEqualStrings(want.key, (try field(obj, "key")).string);
        try std.testing.expectEqualStrings(want.current_id, (try field(obj, "current_id")).string);
        try std.testing.expectEqualStrings(want.incoming_id, (try field(obj, "incoming_id")).string);
        try std.testing.expectEqual(@as(i64, @intCast(want.wall_ms)), (try field(obj, "wall_ms")).integer);
    }
}
