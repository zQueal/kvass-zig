//! HTTP sync between kvass nodes: encrypted push/pull plus the /get share endpoint.
const std = @import("std");
const builtin = @import("builtin");
const c = @import("c");
const model = @import("model.zig");
const crypto = @import("crypto.zig");
const persist = @import("persist.zig");
const v2sync = @import("v2sync.zig");

const Persistence = persist.Persistence;

/// Serializes access to the shared SQLite handle and in-memory Lamport state.
/// Go's net/http serves requests concurrently but SQLite serializes writes.
var db_mutex: std.Thread.Mutex = .{};

/// Opt-in verbose logging (hidden --verbose flag).
pub var verbose: bool = false;

fn vlog(io: std.Io, alloc: std.mem.Allocator, comptime fmt: []const u8, args: anytype) void {
    if (!verbose) return;
    const body = std.fmt.allocPrint(alloc, fmt, args) catch return;
    const line = std.fmt.allocPrint(alloc, "[kvass] {s}\n", .{body}) catch return;
    std.Io.File.stderr().writeStreamingAll(io, line) catch {};
}

/// Mirrors url.Query().Get("q"): '+' becomes a space and %XX is decoded.
fn queryUnescape(alloc: std.mem.Allocator, text: []const u8) ![]const u8 {
    var out = std.Io.Writer.Allocating.init(alloc);
    var i: usize = 0;
    while (i < text.len) {
        const ch = text[i];
        if (ch == '%' and i + 2 < text.len) {
            const hi = std.fmt.charToDigit(text[i + 1], 16) catch {
                try out.writer.writeByte(ch);
                i += 1;
                continue;
            };
            const lo = std.fmt.charToDigit(text[i + 2], 16) catch {
                try out.writer.writeByte(ch);
                i += 1;
                continue;
            };
            try out.writer.writeByte((hi << 4) | lo);
            i += 3;
            continue;
        }
        try out.writer.writeByte(if (ch == '+') ' ' else ch);
        i += 1;
    }
    return out.toOwnedSlice();
}

test "query unescaping matches url.Query().Get" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    try std.testing.expectEqualStrings("A_B-c", try queryUnescape(alloc, "A%5FB-c"));
    try std.testing.expectEqualStrings("a b", try queryUnescape(alloc, "a+b"));
    try std.testing.expectEqualStrings("plain", try queryUnescape(alloc, "plain"));
}

fn post(alloc: std.mem.Allocator, io: std.Io, url: []const u8, payload: []const u8) !struct { status: std.http.Status, body: []u8 } {
    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();
    var out = std.Io.Writer.Allocating.init(alloc);
    const result = try client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = payload,
        .response_writer = &out.writer,
        .extra_headers = &.{.{ .name = "content-type", .value = "application/json" }},
    });
    return .{ .status = result.status, .body = try out.toOwnedSlice() };
}

/// Lightweight reachability check used by the hidden `status` command.
/// Any HTTP response from the remote counts as reachable.
pub fn probe(alloc: std.mem.Allocator, io: std.Io, remote: []const u8) bool {
    if (remote.len == 0) return false;
    const url = std.fmt.allocPrint(alloc, "{s}/probe", .{remote}) catch return false;
    var client: std.http.Client = .{ .allocator = alloc, .io = io };
    defer client.deinit();
    _ = client.fetch(.{ .location = .{ .url = url }, .method = .GET }) catch return false;
    return true;
}

pub fn getRemoteUpdates(p: *Persistence) !void {
    if (p.state.remote_hostname.len == 0) return;
    const request = try model.stringifyUpdateRequest(p.alloc, .{
        .process_id = p.state.pid,
        .counter = p.state.remote_counter,
    });
    const encrypted = try crypto.encrypt(p.alloc, p.io, p.state.key, request);
    const url = try std.fmt.allocPrint(p.alloc, "{s}/pull", .{p.state.remote_hostname});
    vlog(p.io, p.alloc, "pull from {s} (pid={d}, remote_counter={d})", .{ url, p.state.pid, p.state.remote_counter });
    const response = try post(p.alloc, p.io, url, encrypted);
    // Go does not check the HTTP status code on /pull.
    const body = try crypto.decrypt(p.alloc, p.state.key, response.body);
    const updates = try model.decodeEntries(p.alloc, body);
    for (updates) |u| {
        var entry = u;
        entry.needs_to_be_pushed = false;
        try p.updateOn(entry);
    }
}

pub fn push(p: *Persistence, error_message: *?[]const u8) !void {
    const host = p.state.remote_hostname;
    if (host.len == 0) return;
    const updates = try p.getUpdates(.{
        .counter = p.state.remote_counter,
        .process_id = model.ReservedProcessID,
    });
    const payload = try model.stringifyEntries(p.alloc, updates);
    const encrypted = try crypto.encrypt(p.alloc, p.io, p.state.key, payload);
    const url = try std.fmt.allocPrint(p.alloc, "{s}/push", .{host});
    vlog(p.io, p.alloc, "push {d} update(s) to {s}", .{ updates.len, url });
    const response = post(p.alloc, p.io, url, encrypted) catch |err| {
        error_message.* = try std.fmt.allocPrint(p.alloc, "Error posting update to server: Post \"{s}\": {s}", .{ url, @errorName(err) });
        return error.PushFailed;
    };
    if (response.status != .ok) {
        error_message.* = "Error posting update to server: <nil>";
        return error.PushFailed;
    }
    for (updates) |u| try p.markPushed(u.key);
}

fn httpError(req: *std.http.Server.Request, status: std.http.Status, message: []const u8) !void {
    try req.respond(message, .{ .status = status });
}

fn handleRequest(p: *Persistence, io: std.Io, req: *std.http.Server.Request, alloc: std.mem.Allocator) !void {
    const target = req.head.target;
    vlog(io, alloc, "{s} {s}", .{ @tagName(req.head.method), target });
    if (std.mem.startsWith(u8, target, "/push2")) {
        try v2sync.handlePush(p, io, req, alloc);
        return;
    }
    if (std.mem.startsWith(u8, target, "/pull2")) {
        try v2sync.handlePull(p, io, req, alloc);
        return;
    }
    if (std.mem.startsWith(u8, target, "/push")) {
        var buf: [1 << 20]u8 = undefined;
        const reader = req.readerExpectNone(&buf);
        const body = reader.allocRemaining(alloc, .limited(1 << 20)) catch return httpError(req, .bad_request, "bad request");
        const plain = crypto.decrypt(alloc, p.state.key, body) catch |err| {
            const msg = try std.fmt.allocPrint(alloc, "{s}", .{@errorName(err)});
            return httpError(req, .bad_request, msg);
        };
        const entries = model.decodeEntries(alloc, plain) catch {
            return httpError(req, .bad_request, "invalid payload");
        };
        for (entries) |e| p.updateOn(e) catch {}; // Go ignores update errors here
        try req.respond("", .{});
        return;
    }
    if (std.mem.startsWith(u8, target, "/pull")) {
        var buf: [1 << 20]u8 = undefined;
        const reader = req.readerExpectNone(&buf);
        const body = reader.allocRemaining(alloc, .limited(1 << 20)) catch return httpError(req, .bad_request, "bad request");
        const plain = crypto.decrypt(alloc, p.state.key, body) catch |err| {
            const msg = try std.fmt.allocPrint(alloc, "{s}", .{@errorName(err)});
            return httpError(req, .bad_request, msg);
        };
        const update_req = model.decodeUpdateRequest(alloc, plain) catch {
            return httpError(req, .bad_request, "invalid payload");
        };
        const updates = p.getUpdates(update_req) catch {
            return httpError(req, .internal_server_error, "internal error");
        };
        const payload = try model.stringifyEntries(alloc, updates);
        const encrypted = crypto.encrypt(alloc, io, p.state.key, payload) catch {
            return httpError(req, .internal_server_error, "internal error");
        };
        try req.respond(encrypted, .{});
        return;
    }
    if (std.mem.startsWith(u8, target, "/get")) {
        const q_pos = std.mem.indexOfScalar(u8, target, '?') orelse 0;
        var token: []const u8 = "";
        if (q_pos != 0) {
            const query = target[q_pos + 1 ..];
            var it = std.mem.splitScalar(u8, query, '&');
            while (it.next()) |part| {
                if (std.mem.startsWith(u8, part, "q=")) {
                    token = try queryUnescape(alloc, part[2..]);
                    break;
                }
            }
        }
        if (token.len == 0) return httpError(req, .bad_request, "Please specify file");
        const key = (p.getKeyForToken(token) catch return httpError(req, .internal_server_error, "internal error")) orelse
            return httpError(req, .not_found, "Unknown File");
        const entry = (p.getEntry(key) catch return httpError(req, .internal_server_error, "internal error")) orelse
            return httpError(req, @enumFromInt(419), "Aaaaand it's gone");
        if (std.mem.endsWith(u8, key, ".html")) {
            try req.respond(entry.value, .{ .extra_headers = &.{.{ .name = "Content-Type", .value = "application/html" }} });
        } else {
            try req.respond(entry.value, .{});
        }
        return;
    }
    try req.respond("404 page not found\n", .{ .status = .not_found });
}

fn serveConnection(p: *Persistence, io: std.Io, stream: std.Io.net.Stream, alloc: std.mem.Allocator) void {
    var recv_buf: [16 * 1024]u8 = undefined;
    var send_buf: [16 * 1024]u8 = undefined;
    var conn_reader = stream.reader(io, &recv_buf);
    var conn_writer = stream.writer(io, &send_buf);
    var server: std.http.Server = .init(&conn_reader.interface, &conn_writer.interface);
    while (true) {
        var req = server.receiveHead() catch return;
        {
            db_mutex.lock();
            defer db_mutex.unlock();
            const shared_alloc = p.alloc;
            defer p.alloc = shared_alloc;
            // DB methods allocate through p.alloc; give this request a private
            // arena while holding the lock so the shared arena is never touched.
            p.alloc = alloc;
            handleRequest(p, io, &req, alloc) catch {};
        }
        conn_writer.interface.flush() catch return;
    }
}

const ConnectionContext = struct {
    p: *Persistence,
    io: std.Io,
    stream: std.Io.net.Stream,
};

fn serveConnectionThread(ctx: *ConnectionContext) void {
    defer std.heap.c_allocator.destroy(ctx);
    defer {
        var copy = ctx.stream;
        copy.close(ctx.io);
    }
    var scratch = std.heap.ArenaAllocator.init(std.heap.c_allocator);
    defer scratch.deinit();
    serveConnection(ctx.p, ctx.io, ctx.stream, scratch.allocator());
}

pub fn runServer(p: *Persistence, bind: []const u8) !void {
    const io = p.io;
    const colon = std.mem.lastIndexOfScalar(u8, bind, ':') orelse return error.InvalidBindAddress;
    const host = bind[0..colon];
    const port = try std.fmt.parseInt(u16, bind[colon + 1 ..], 10);
    const address = if (host.len == 0)
        try std.Io.net.IpAddress.parse("0.0.0.0", port)
    else
        try std.Io.net.IpAddress.resolve(io, host, port);

    var listener = try address.listen(io, .{});
    defer listener.deinit(io);

    // Go's log package prints local time. Use libc's localtime so the startup
    // line matches the original on the host's configured timezone.
    const raw_time = c.time(null);
    var broken_down: c.struct_tm = undefined;
    if (builtin.os.tag == .windows) {
        _ = c._localtime64_s(&broken_down, &raw_time);
    } else {
        _ = c.localtime_r(&raw_time, &broken_down);
    }
    var log_line: [256]u8 = undefined;
    const msg = std.fmt.bufPrint(&log_line, "{d:0>4}/{d:0>2}/{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} Server started and listening on {s}\n", .{
        @as(u32, @intCast(broken_down.tm_year + 1900)),
        @as(u32, @intCast(broken_down.tm_mon + 1)),
        @as(u32, @intCast(broken_down.tm_mday)),
        @as(u32, @intCast(broken_down.tm_hour)),
        @as(u32, @intCast(broken_down.tm_min)),
        @as(u32, @intCast(broken_down.tm_sec)),
        bind,
    }) catch "Server started and listening\n";
    try std.Io.File.stdout().writeStreamingAll(io, msg);

    // Like Go's net/http, each accepted connection is handled independently.
    // Mutations remain serialized by db_mutex, so CRDT merge semantics are
    // identical to the single-connection version.
    while (true) {
        const stream = try listener.accept(io);
        const ctx = std.heap.c_allocator.create(ConnectionContext) catch {
            var copy = stream;
            copy.close(io);
            continue;
        };
        ctx.* = .{ .p = p, .io = io, .stream = stream };
        const thread = std.Thread.spawn(.{}, serveConnectionThread, .{ctx}) catch {
            std.heap.c_allocator.destroy(ctx);
            var copy = stream;
            copy.close(io);
            continue;
        };
        thread.detach();
    }
}
