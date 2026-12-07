//! SQLite storage for opt-in v2 protocol metadata. The v1 `entries` table keeps
//! its original 7 columns so Go clients remain compatible; all v2-only data
//! lives in separate tables that are created on demand.
const std = @import("std");
const v2 = @import("v2.zig");
const persist = @import("persist.zig");

const Persistence = persist.Persistence;

pub const HistoryRow = struct {
    key: []const u8,
    version_id: []const u8,
    parent_id: []const u8,
    value: []const u8,
    url_token: []const u8,
    hlc: v2.Hlc,
    timestamp_unix_micro: i64,
    counter: u64,
    process_id: u32,
};

pub const ConflictRow = struct {
    key: []const u8,
    current_id: []const u8,
    incoming: v2.V2Entry,
};

pub fn ensureTables(p: *Persistence) !void {
    try p.exec(
        "CREATE TABLE IF NOT EXISTS v2_meta (key TEXT PRIMARY KEY, version_id TEXT, parent_id TEXT, wall INTEGER, logical INTEGER, hlc_pid INTEGER); " ++
            "CREATE TABLE IF NOT EXISTS v2_history (key TEXT, version_id TEXT, parent_id TEXT, value BLOB, urltoken TEXT, wall INTEGER, logical INTEGER, hlc_pid INTEGER, timestamp INTEGER, counter INTEGER, pid INTEGER, PRIMARY KEY(key, version_id)); " ++
            "CREATE TABLE IF NOT EXISTS v2_conflicts (key TEXT PRIMARY KEY, current_id TEXT, incoming_id TEXT, incoming_parent TEXT, value BLOB, urltoken TEXT, wall INTEGER, logical INTEGER, hlc_pid INTEGER, timestamp INTEGER, counter INTEGER, pid INTEGER); " ++
            "CREATE TABLE IF NOT EXISTS v2_peers (pid INTEGER PRIMARY KEY, counter INTEGER); " ++
            "CREATE TABLE IF NOT EXISTS v2_local (id INTEGER PRIMARY KEY CHECK(id = 1), counter INTEGER);",
    );
}

pub fn getVersion(p: *Persistence, key: []const u8) !?v2.Version {
    var stmt = try p.rawPrepare("select version_id, parent_id, wall, logical, hlc_pid from v2_meta where key = ?;");
    defer stmt.finalize();
    try stmt.bindText(1, key);
    if (try stmt.step() != .row) return null;
    return .{
        .id = try stmt.columnText(p.alloc, 0),
        .parent = try stmt.columnText(p.alloc, 1),
        .hlc = .{
            .wall = @intCast(stmt.columnInt(2)),
            .logical = @intCast(stmt.columnInt(3)),
            .pid = @intCast(stmt.columnInt(4)),
        },
    };
}

pub fn saveVersion(p: *Persistence, key: []const u8, version: v2.Version) !void {
    var stmt = try p.rawPrepare("insert or replace into v2_meta values (?, ?, ?, ?, ?, ?);");
    defer stmt.finalize();
    try stmt.bindText(1, key);
    try stmt.bindText(2, version.id);
    try stmt.bindText(3, version.parent);
    try stmt.bindInt(4, @intCast(version.hlc.wall));
    try stmt.bindInt(5, @intCast(version.hlc.logical));
    try stmt.bindInt(6, @intCast(version.hlc.pid));
    if (try stmt.step() != .done) return error.SqliteStep;
}

pub fn appendHistory(p: *Persistence, entry: v2.V2Entry) !void {
    var stmt = try p.rawPrepare("insert or replace into v2_history values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);");
    defer stmt.finalize();
    try stmt.bindText(1, entry.key);
    try stmt.bindText(2, entry.version.id);
    try stmt.bindText(3, entry.version.parent);
    try stmt.bindBlob(4, entry.value);
    try stmt.bindText(5, entry.url_token);
    try stmt.bindInt(6, @intCast(entry.version.hlc.wall));
    try stmt.bindInt(7, @intCast(entry.version.hlc.logical));
    try stmt.bindInt(8, @intCast(entry.version.hlc.pid));
    try stmt.bindInt(9, entry.timestamp_unix_micro);
    try stmt.bindInt(10, @intCast(entry.counter));
    try stmt.bindInt(11, @intCast(entry.process_id));
    if (try stmt.step() != .done) return error.SqliteStep;
}

pub fn getHistory(p: *Persistence, key: []const u8) ![]HistoryRow {
    var result = std.array_list.Managed(HistoryRow).init(p.alloc);
    var stmt = try p.rawPrepare("select key, version_id, parent_id, value, urltoken, wall, logical, hlc_pid, timestamp, counter, pid from v2_history where key = ? order by wall desc, logical desc;");
    defer stmt.finalize();
    try stmt.bindText(1, key);
    while (try stmt.step() == .row) {
        try result.append(.{
            .key = try stmt.columnText(p.alloc, 0),
            .version_id = try stmt.columnText(p.alloc, 1),
            .parent_id = try stmt.columnText(p.alloc, 2),
            .value = try stmt.columnBlob(p.alloc, 3),
            .url_token = try stmt.columnText(p.alloc, 4),
            .hlc = .{
                .wall = @intCast(stmt.columnInt(5)),
                .logical = @intCast(stmt.columnInt(6)),
                .pid = @intCast(stmt.columnInt(7)),
            },
            .timestamp_unix_micro = stmt.columnInt(8),
            .counter = @intCast(stmt.columnInt(9)),
            .process_id = @intCast(stmt.columnInt(10)),
        });
    }
    return result.toOwnedSlice();
}

pub fn recordConflict(p: *Persistence, incoming: v2.V2Entry, current_id: []const u8) !void {
    var stmt = try p.rawPrepare("insert or replace into v2_conflicts values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);");
    defer stmt.finalize();
    try stmt.bindText(1, incoming.key);
    try stmt.bindText(2, current_id);
    try stmt.bindText(3, incoming.version.id);
    try stmt.bindText(4, incoming.version.parent);
    try stmt.bindBlob(5, incoming.value);
    try stmt.bindText(6, incoming.url_token);
    try stmt.bindInt(7, @intCast(incoming.version.hlc.wall));
    try stmt.bindInt(8, @intCast(incoming.version.hlc.logical));
    try stmt.bindInt(9, @intCast(incoming.version.hlc.pid));
    try stmt.bindInt(10, incoming.timestamp_unix_micro);
    try stmt.bindInt(11, @intCast(incoming.counter));
    try stmt.bindInt(12, @intCast(incoming.process_id));
    if (try stmt.step() != .done) return error.SqliteStep;
}

pub fn listConflicts(p: *Persistence) ![]ConflictRow {
    var result = std.array_list.Managed(ConflictRow).init(p.alloc);
    var stmt = try p.rawPrepare("select key, current_id, incoming_id, incoming_parent, value, urltoken, wall, logical, hlc_pid, timestamp, counter, pid from v2_conflicts order by key;");
    defer stmt.finalize();
    while (try stmt.step() == .row) {
        try result.append(.{
            .key = try stmt.columnText(p.alloc, 0),
            .current_id = try stmt.columnText(p.alloc, 1),
            .incoming = .{
                .key = try stmt.columnText(p.alloc, 0),
                .value = try stmt.columnBlob(p.alloc, 4),
                .url_token = try stmt.columnText(p.alloc, 5),
                .timestamp_unix_micro = stmt.columnInt(9),
                .counter = @intCast(stmt.columnInt(10)),
                .process_id = @intCast(stmt.columnInt(11)),
                .version = .{
                    .id = try stmt.columnText(p.alloc, 2),
                    .parent = try stmt.columnText(p.alloc, 3),
                    .hlc = .{
                        .wall = @intCast(stmt.columnInt(6)),
                        .logical = @intCast(stmt.columnInt(7)),
                        .pid = @intCast(stmt.columnInt(8)),
                    },
                },
            },
        });
    }
    return result.toOwnedSlice();
}

pub fn resolveConflict(p: *Persistence, key: []const u8, version_id: []const u8) !bool {
    var stmt = try p.rawPrepare("select value, urltoken, wall, logical, hlc_pid, timestamp, counter, pid from v2_history where key = ? and version_id = ?;");
    var chosen: ?v2.V2Entry = null;
    {
        defer stmt.finalize();
        try stmt.bindText(1, key);
        try stmt.bindText(2, version_id);
        if (try stmt.step() == .row) {
            chosen = .{
                .key = key,
                .value = try stmt.columnBlob(p.alloc, 0),
                .url_token = try stmt.columnText(p.alloc, 1),
                .timestamp_unix_micro = stmt.columnInt(5),
                .counter = @intCast(stmt.columnInt(6)),
                .process_id = @intCast(stmt.columnInt(7)),
                .version = .{
                    .id = version_id,
                    .hlc = .{
                        .wall = @intCast(stmt.columnInt(2)),
                        .logical = @intCast(stmt.columnInt(3)),
                        .pid = @intCast(stmt.columnInt(4)),
                    },
                },
            };
        }
    }
    if (chosen == null) return false;

    const entry = chosen.?;
    try p.exec("BEGIN");
    errdefer p.exec("ROLLBACK") catch {};
    {
        var del = try p.rawPrepare("delete from entries where key = ?;");
        defer del.finalize();
        try del.bindText(1, key);
        if (try del.step() != .done) return error.SqliteStep;
    }
    {
        var ins = try p.rawPrepare("insert into entries values (?, ?, ?, ?, ?, ?, ?);");
        defer ins.finalize();
        try ins.bindText(1, entry.key);
        try ins.bindBlob(2, entry.value);
        try ins.bindInt(3, entry.timestamp_unix_micro);
        try ins.bindInt(4, @intCast(entry.process_id));
        try ins.bindInt(5, @intCast(entry.counter));
        try ins.bindText(6, entry.url_token);
        try ins.bindInt(7, 1);
        if (try ins.step() != .done) return error.SqliteStep;
    }
    try saveVersion(p, key, entry.version);
    {
        var clear = try p.rawPrepare("delete from v2_conflicts where key = ?;");
        defer clear.finalize();
        try clear.bindText(1, key);
        if (try clear.step() != .done) return error.SqliteStep;
    }
    try p.exec("COMMIT");
    return true;
}

/// Replay protection: returns true only for strictly increasing counters.
pub fn acceptCounter(p: *Persistence, pid: u32, counter: u64) !bool {
    var current: u64 = 0;
    {
        var stmt = try p.rawPrepare("select counter from v2_peers where pid = ?;");
        defer stmt.finalize();
        try stmt.bindInt(1, @intCast(pid));
        if (try stmt.step() == .row) current = @intCast(stmt.columnInt(0));
    }
    if (counter <= current) return false;
    var stmt = try p.rawPrepare("insert or replace into v2_peers values (?, ?);");
    defer stmt.finalize();
    try stmt.bindInt(1, @intCast(pid));
    try stmt.bindInt(2, @intCast(counter));
    if (try stmt.step() != .done) return error.SqliteStep;
    return true;
}

/// Strictly increasing counter for outgoing v2 requests, independent of the
/// Lamport counter (which only changes on writes).
pub fn nextRequestCounter(p: *Persistence) !u64 {
    var current: u64 = 0;
    {
        var stmt = try p.rawPrepare("select counter from v2_local where id = 1;");
        defer stmt.finalize();
        if (try stmt.step() == .row) current = @intCast(stmt.columnInt(0));
    }
    current += 1;
    var stmt = try p.rawPrepare("insert or replace into v2_local values (1, ?);");
    defer stmt.finalize();
    try stmt.bindInt(1, @intCast(current));
    if (try stmt.step() != .done) return error.SqliteStep;
    return current;
}

pub fn wallMsNow(p: *Persistence) !u64 {
    const ts = try std.Io.Clock.real.now(p.io);
    return @intCast(@divTrunc(ts.toNanoseconds(), std.time.ns_per_ms));
}

pub fn randomBytes(p: *Persistence, buf: []u8) void {
    p.io.random(buf);
}
