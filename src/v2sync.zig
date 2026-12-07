//! Opt-in v2 sync protocol: HLC versions, HMAC-authenticated envelopes,
//! replay protection, conflict detection and version history. v1 endpoints and
//! the Go-compatible database schema are left untouched.
const std = @import("std");
const model = @import("model.zig");
const persist = @import("persist.zig");
const crypto = @import("crypto.zig");
const security = @import("security.zig");
const v2 = @import("v2.zig");
const store = @import("v2store.zig");

const Persistence = persist.Persistence;
const V2Entry = v2.V2Entry;

fn keyBytes(p: *Persistence) ![32]u8 {
    return crypto.decodeHexKey(p.state.key);
}

fn base64Decode(alloc: std.mem.Allocator, text: []const u8) ![]u8 {
    const size = try std.base64.standard.Decoder.calcSizeForSlice(text);
    const out = try alloc.alloc(u8, size);
    try std.base64.standard.Decoder.decode(out, text);
    return out;
}

fn base64Encode(alloc: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try alloc.alloc(u8, std.base64.standard.Encoder.calcSize(bytes.len));
    _ = std.base64.standard.Encoder.encode(out, bytes);
    return out;
}

fn randomToken(p: *Persistence) ![]const u8 {
    var bytes: [16]u8 = undefined;
    store.randomBytes(p, &bytes);
    const out = try p.alloc.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(bytes.len));
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, &bytes);
    return out;
}

fn currentEntry(p: *Persistence, key: []const u8, version: v2.Version) !V2Entry {
    const v1 = (try p.getEntry(key)) orelse return .{ .key = key, .version = version };
    return .{
        .key = v1.key,
        .value = v1.value,
        .url_token = v1.url_token,
        .timestamp_unix_micro = v1.timestamp_unix_micro,
        .counter = v1.counter,
        .process_id = v1.process_id,
        .version = version,
    };
}

fn entryFromV1(p: *Persistence, v1: model.KvEntry) !V2Entry {
    const meta = (try store.getVersion(p, v1.key)) orelse v2.Version{ .hlc = .{
        .wall = @intCast(@divTrunc(v1.timestamp_unix_micro, 1000)),
        .pid = v1.process_id,
    } };
    return .{
        .key = v1.key,
        .value = v1.value,
        .url_token = v1.url_token,
        .timestamp_unix_micro = v1.timestamp_unix_micro,
        .counter = v1.counter,
        .process_id = v1.process_id,
        .version = meta,
    };
}

/// Local v2 write: creates a new HLC version, keeps the v1 entries row in sync,
/// and records the version in the history table.
pub fn set(p: *Persistence, key: []const u8, value: []const u8) !void {
    try store.ensureTables(p);
    const previous = try store.getVersion(p, key);
    var hlc: v2.Hlc = if (previous) |v| v.hlc else v2.Hlc.init(p.state.pid);
    hlc.tick(try store.wallMsNow(p));
    const parent = if (previous) |v| v.id else "";

    var entropy: [32]u8 = undefined;
    store.randomBytes(p, &entropy);
    const version = try v2.newVersionWithEntropy(p.alloc, parent, hlc, &entropy);
    const token = try randomToken(p);

    const old_fix = p.fix_push_flag;
    defer p.fix_push_flag = old_fix;
    p.fix_push_flag = true;
    try p.updateOn(.{
        .key = key,
        .value = value,
        .url_token = token,
        .timestamp_unix_micro = @as(i64, @intCast(try store.wallMsNow(p))) * 1000,
        .process_id = p.state.pid,
        .counter = p.state.counter,
        .needs_to_be_pushed = true,
    });
    const stored = (try p.getEntry(key)).?;
    const entry: V2Entry = .{
        .key = key,
        .value = value,
        .url_token = stored.url_token,
        .timestamp_unix_micro = stored.timestamp_unix_micro,
        .counter = stored.counter,
        .process_id = stored.process_id,
        .version = version,
    };
    try store.appendHistory(p, entry);
    try store.saveVersion(p, key, version);
}

pub fn delete(p: *Persistence, key: []const u8) !void {
    return set(p, key, "");
}

/// Applies a remote v2 entry. Concurrent updates are recorded as conflicts;
/// the HLC winner is used for the v1-compatible value.
pub fn apply(p: *Persistence, incoming: V2Entry) !void {
    try store.ensureTables(p);
    const current_meta = try store.getVersion(p, incoming.key);
    if (current_meta) |meta| {
        if (v2.isDuplicate(incoming.version, meta)) return;
        if (!v2.isSequential(incoming.version, meta)) {
            const current = try currentEntry(p, incoming.key, meta);
            try store.recordConflict(p, incoming, meta.id);
            if (!std.mem.eql(u8, v2.winner(incoming, current).version.id, incoming.version.id)) {
                // The current value wins, but keep the losing version for audit.
                try store.appendHistory(p, incoming);
                return;
            }
        }
    }

    // Observe the remote clock so future local events dominate causally.
    var local_hlc: v2.Hlc = if (current_meta) |m| m.hlc else v2.Hlc.init(p.state.pid);
    local_hlc.observe(incoming.version.hlc, try store.wallMsNow(p));

    // v2 entries arrive with a push flag set, so the server keeps them
    // available for other nodes. Bypass the Go v1 stale-flag quirk here.
    const old_fix = p.fix_push_flag;
    defer p.fix_push_flag = old_fix;
    p.fix_push_flag = true;
    try p.updateOn(.{
        .key = incoming.key,
        .value = incoming.value,
        .url_token = incoming.url_token,
        .timestamp_unix_micro = incoming.timestamp_unix_micro,
        .process_id = incoming.process_id,
        .counter = incoming.counter,
        .needs_to_be_pushed = true,
    });
    const stored = (try p.getEntry(incoming.key)).?;
    const resolved: V2Entry = .{
        .key = incoming.key,
        .value = incoming.value,
        .url_token = stored.url_token,
        .timestamp_unix_micro = stored.timestamp_unix_micro,
        .counter = stored.counter,
        .process_id = stored.process_id,
        .version = .{ .id = incoming.version.id, .parent = incoming.version.parent, .hlc = local_hlc },
    };
    try store.appendHistory(p, resolved);
    try store.saveVersion(p, incoming.key, resolved.version);
}

fn readBody(alloc: std.mem.Allocator, req: *std.http.Server.Request) ![]u8 {
    var buf: [1 << 20]u8 = undefined;
    const reader = req.readerExpectNone(&buf);
    return reader.allocRemaining(alloc, .limited(1 << 20));
}

fn envelopeFor(p: *Persistence, inner: []const u8) ![]u8 {
    var nonce_bytes: [16]u8 = undefined;
    store.randomBytes(p, &nonce_bytes);
    const nonce = try security.makeNonce(p.alloc, &nonce_bytes);
    const counter = try store.nextRequestCounter(p);
    const key = try keyBytes(p);
    const sig = try security.sign(p.alloc, &key, p.state.pid, counter, nonce, inner);
    const env = security.Envelope{
        .pid = p.state.pid,
        .counter = counter,
        .nonce = nonce,
        .sig = sig,
        .payload = try base64Encode(p.alloc, inner),
    };
    return security.encodeEnvelope(p.alloc, env);
}

fn unwrap(p: *Persistence, plain: []const u8) ![]u8 {
    const env = try security.decodeEnvelope(p.alloc, plain);
    const inner = try base64Decode(p.alloc, env.payload);
    const key = try keyBytes(p);
    if (!security.verify(&key, env, inner)) return error.BadSignature;
    if (!try store.acceptCounter(p, env.pid, env.counter)) return error.Replay;
    return inner;
}

fn post(alloc: std.mem.Allocator, io: std.Io, url: []const u8, payload: []const u8) ![]u8 {
    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();
    var out = std.Io.Writer.Allocating.init(alloc);
    _ = try client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = payload,
        .response_writer = &out.writer,
        .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
    });
    return out.toOwnedSlice();
}

pub fn pull(p: *Persistence) !void {
    if (p.state.remote_hostname.len == 0) return;
    try store.ensureTables(p);
    const inner = try v2.encodeRequest(p.alloc, p.state.pid, p.state.counter);
    const envelope = try envelopeFor(p, inner);
    const encrypted = try crypto.encrypt(p.alloc, p.io, p.state.key, envelope);
    const url = try std.fmt.allocPrint(p.alloc, "{s}/pull2", .{p.state.remote_hostname});
    const response = try post(p.alloc, p.io, url, encrypted);
    const plain = try crypto.decrypt(p.alloc, p.state.key, response);
    const inner_response = try unwrap(p, plain);
    const updates = try v2.decodeEntries(p.alloc, inner_response);
    for (updates) |entry| {
        if (entry.process_id == p.state.pid) continue;
        try apply(p, entry);
        // A client that pulled this update must not echo it back.
        try p.markPushed(entry.key);
    }
}

pub fn push(p: *Persistence, error_message: *?[]const u8) !void {
    if (p.state.remote_hostname.len == 0) return;
    try store.ensureTables(p);
    const updates_v1 = try p.getUpdates(.{ .counter = p.state.remote_counter, .process_id = 0 });
    if (updates_v1.len == 0) return;
    var entries = std.array_list.Managed(V2Entry).init(p.alloc);
    for (updates_v1) |v1| try entries.append(try entryFromV1(p, v1));
    const inner = try v2.encodeEntries(p.alloc, entries.items);
    const envelope = try envelopeFor(p, inner);
    const encrypted = try crypto.encrypt(p.alloc, p.io, p.state.key, envelope);
    const url = try std.fmt.allocPrint(p.alloc, "{s}/push2", .{p.state.remote_hostname});
    _ = post(p.alloc, p.io, url, encrypted) catch |err| {
        error_message.* = try std.fmt.allocPrint(p.alloc, "Error posting v2 update: {s}", .{@errorName(err)});
        return error.PushFailed;
    };
    for (updates_v1) |v1| try p.markPushed(v1.key);
}

pub fn handlePull(p: *Persistence, io: std.Io, req: *std.http.Server.Request, alloc: std.mem.Allocator) !void {
    try store.ensureTables(p);
    const body = readBody(alloc, req) catch return req.respond("bad request", .{ .status = .bad_request });
    const plain = crypto.decrypt(alloc, p.state.key, body) catch return req.respond("bad request", .{ .status = .bad_request });
    const inner = unwrap(p, plain) catch return req.respond("unauthorized", .{ .status = .unauthorized });
    const request = v2.decodeRequest(alloc, inner) catch return req.respond("bad request", .{ .status = .bad_request });
    const updates_v1 = p.getUpdates(.{ .counter = request.counter, .process_id = request.pid }) catch
        return req.respond("internal error", .{ .status = .internal_server_error });
    var entries = std.array_list.Managed(V2Entry).init(alloc);
    for (updates_v1) |v1| try entries.append(try entryFromV1(p, v1));
    const response_inner = try v2.encodeEntries(alloc, entries.items);
    const envelope = try envelopeFor(p, response_inner);
    const encrypted = try crypto.encrypt(alloc, io, p.state.key, envelope);
    try req.respond(encrypted, .{});
}

pub fn handlePush(p: *Persistence, io: std.Io, req: *std.http.Server.Request, alloc: std.mem.Allocator) !void {
    _ = io;
    try store.ensureTables(p);
    const body = readBody(alloc, req) catch return req.respond("bad request", .{ .status = .bad_request });
    const plain = crypto.decrypt(alloc, p.state.key, body) catch return req.respond("bad request", .{ .status = .bad_request });
    const inner = unwrap(p, plain) catch return req.respond("unauthorized", .{ .status = .unauthorized });
    const entries = v2.decodeEntries(alloc, inner) catch return req.respond("bad request", .{ .status = .bad_request });
    for (entries) |entry| {
        if (entry.process_id == p.state.pid) continue;
        apply(p, entry) catch {};
    }
    try req.respond("", .{});
}
