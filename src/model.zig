//! Data model and JSON wire format. Mirrors Go's model.go exactly, including
//! the (time, counter, -pid) comparison tuple used for CRDT merges.
const std = @import("std");

pub const ReservedProcessID: u32 = 0;

pub const KvEntry = struct {
    key: []const u8 = "",
    /// An empty slice means the key was deleted.
    value: []const u8 = "",
    url_token: []const u8 = "",
    timestamp_unix_micro: i64 = 0,
    process_id: u32 = 0,
    /// Lamport clock.
    counter: u64 = 0,
    needs_to_be_pushed: bool = false,

    /// Compares two entries based on their (time, counter, -pid) tuple.
    pub fn isGreaterOrEqualThan(e: KvEntry, other: KvEntry) bool {
        if (e.timestamp_unix_micro > other.timestamp_unix_micro) return true;
        if (e.timestamp_unix_micro < other.timestamp_unix_micro) return false;
        if (e.counter > other.counter) return true;
        if (e.counter < other.counter) return false;
        // lower process id wins ties
        if (e.process_id < other.process_id) return true;
        if (e.process_id > other.process_id) return false;
        return true;
    }

    pub fn max(e: KvEntry, other: KvEntry) KvEntry {
        return if (e.isGreaterOrEqualThan(other)) e else other;
    }
};

pub const State = struct {
    counter: u64 = 0,
    pid: u32 = 0,
    /// Hex-encoded 32-byte AES key.
    key: []const u8 = "",
    remote_hostname: []const u8 = "",
    remote_counter: u64 = 0,
    schema_version: u32 = 0,
};

pub const UpdateRequest = struct {
    counter: u64 = 0,
    /// Updates from this pid are ignored.
    process_id: u32 = 0,
};

fn jsonString(obj: std.json.ObjectMap, name: []const u8) []const u8 {
    if (obj.get(name)) |v| switch (v) {
        .string => |s| return s,
        else => {},
    };
    return "";
}

fn jsonInt(obj: std.json.ObjectMap, name: []const u8) i64 {
    if (obj.get(name)) |v| switch (v) {
        .integer => |n| return n,
        .float => |n| return @intFromFloat(n),
        else => {},
    };
    return 0;
}

fn jsonBool(obj: std.json.ObjectMap, name: []const u8) bool {
    if (obj.get(name)) |v| switch (v) {
        .bool => |b| return b,
        else => {},
    };
    return false;
}

fn parseJson(alloc: std.mem.Allocator, bytes: []const u8) !std.json.Value {
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, bytes, .{});
    // The parsed value owns an internal arena. Memory is intentionally kept
    // alive: callers hand us a process/command-lifetime allocator.
    return parsed.value;
}

pub fn decodeEntry(alloc: std.mem.Allocator, value: std.json.Value) !KvEntry {
    if (value != .object) return error.InvalidEntry;
    const obj = value.object;
    var entry = KvEntry{
        .key = jsonString(obj, "Key"),
        .url_token = jsonString(obj, "UrlToken"),
        .timestamp_unix_micro = jsonInt(obj, "TimestampUnixMicro"),
        .process_id = @intCast(jsonInt(obj, "ProcessID")),
        .counter = @intCast(jsonInt(obj, "Counter")),
        .needs_to_be_pushed = jsonBool(obj, "NeedsToBePushed"),
    };
    const encoded = jsonString(obj, "Value");
    if (encoded.len != 0) {
        const size = try std.base64.standard.Decoder.calcSizeForSlice(encoded);
        const buf = try alloc.alloc(u8, size);
        try std.base64.standard.Decoder.decode(buf, encoded);
        entry.value = buf;
    }
    return entry;
}

pub fn decodeEntries(alloc: std.mem.Allocator, bytes: []const u8) ![]KvEntry {
    const root = try parseJson(alloc, bytes);
    if (root != .array) return error.InvalidEntries;
    var result = std.array_list.Managed(KvEntry).init(alloc);
    for (root.array.items) |item| try result.append(try decodeEntry(alloc, item));
    return result.toOwnedSlice();
}

pub fn decodeUpdateRequest(alloc: std.mem.Allocator, bytes: []const u8) !UpdateRequest {
    const root = try parseJson(alloc, bytes);
    if (root != .object) return error.InvalidUpdateRequest;
    return .{
        .counter = @intCast(jsonInt(root.object, "Counter")),
        .process_id = @intCast(jsonInt(root.object, "ProcessID")),
    };
}

pub fn decodeState(alloc: std.mem.Allocator, bytes: []const u8) !State {
    const root = try parseJson(alloc, bytes);
    if (root != .object) return error.InvalidState;
    return .{
        .counter = @intCast(jsonInt(root.object, "Counter")),
        .pid = @intCast(jsonInt(root.object, "Pid")),
        .key = jsonString(root.object, "Key"),
        .remote_hostname = jsonString(root.object, "RemoteHostname"),
        .remote_counter = @intCast(jsonInt(root.object, "RemoteCounter")),
        .schema_version = @intCast(jsonInt(root.object, "SchemaVersion")),
    };
}

fn writeJsonString(w: *std.Io.Writer, s: []const u8) !void {
    try std.json.Stringify.value(s, .{}, w);
}

pub fn stringifyEntries(alloc: std.mem.Allocator, entries: []const KvEntry) ![]u8 {
    var out = std.Io.Writer.Allocating.init(alloc);
    const w = &out.writer;
    try w.writeByte('[');
    for (entries, 0..) |e, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"Key\":");
        try writeJsonString(w, e.key);
        try w.writeAll(",\"Value\":\"");
        const encoded_len = std.base64.standard.Encoder.calcSize(e.value.len);
        const encoded = try alloc.alloc(u8, encoded_len);
        _ = std.base64.standard.Encoder.encode(encoded, e.value);
        try w.writeAll(encoded);
        try w.writeAll("\",\"UrlToken\":");
        try writeJsonString(w, e.url_token);
        try w.print(",\"TimestampUnixMicro\":{d},\"ProcessID\":{d},\"Counter\":{d},\"NeedsToBePushed\":{s}}}", .{
            e.timestamp_unix_micro, e.process_id, e.counter, if (e.needs_to_be_pushed) "true" else "false",
        });
    }
    try w.writeByte(']');
    return out.toOwnedSlice();
}

pub fn stringifyUpdateRequest(alloc: std.mem.Allocator, req: UpdateRequest) ![]u8 {
    return std.fmt.allocPrint(alloc, "{{\"Counter\":{d},\"ProcessID\":{d}}}", .{ req.counter, req.process_id });
}

/// Mirrors Go's json.MarshalIndent(&state, "", " ") output.
pub fn stringifyState(alloc: std.mem.Allocator, s: State) ![]u8 {
    var out = std.Io.Writer.Allocating.init(alloc);
    const w = &out.writer;
    try w.print("{{\n \"Counter\": {d},\n \"Pid\": {d},\n \"Key\": ", .{ s.counter, s.pid });
    try writeJsonString(w, s.key);
    try w.writeAll(",\n \"RemoteHostname\": ");
    try writeJsonString(w, s.remote_hostname);
    try w.print(",\n \"RemoteCounter\": {d},\n \"SchemaVersion\": {d}\n}}", .{ s.remote_counter, s.schema_version });
    return out.toOwnedSlice();
}
