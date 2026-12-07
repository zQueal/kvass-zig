//! SQLite persistence. The on-disk schema, column order, JSON state format and
//! all SQL statements are kept identical to the Go implementation so databases
//! can be shared between both programs.
const std = @import("std");
const c = @import("c");
const model = @import("model.zig");
const crypto = @import("crypto.zig");

const KvEntry = model.KvEntry;
const State = model.State;
const UpdateRequest = model.UpdateRequest;

/// Static placeholder for zero-length BLOB binds (must outlive the statement).
const empty_blob = [_]u8{0};

pub const Persistence = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    db: *c.sqlite3,
    state: State,
    /// Opt-in fix: keep a freshly created entry's push flag instead of
    /// inheriting the stale flag of the row it replaces (Go quirk).
    fix_push_flag: bool = false,
    /// Opt-in SQLite performance tuning (WAL + indexes).
    tuned: bool = false,
    /// Opt-in v2 protocol metadata tables enabled for this handle.
    v2_enabled: bool = false,

    pub fn open(alloc: std.mem.Allocator, io: std.Io, path: []const u8) !*Persistence {
        // Go's sql.Open is lazy: os.Stat(path) runs before any file is created.
        // sqlite3_open_v2 creates the file eagerly, so check existence first.
        const exists = if (std.mem.eql(u8, path, ":memory:")) false else blk: {
            const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch break :blk false;
            file.close(io);
            break :blk true;
        };

        const zpath = try alloc.dupeZ(u8, path);
        var db_opt: ?*c.sqlite3 = null;
        const open_rc = c.sqlite3_open_v2(zpath.ptr, &db_opt, c.SQLITE_OPEN_READWRITE | c.SQLITE_OPEN_CREATE, null);
        if (open_rc != c.SQLITE_OK) return error.SqliteOpen;
        const db = db_opt orelse return error.SqliteOpen;

        const p = try alloc.create(Persistence);
        p.* = .{
            .alloc = alloc,
            .io = io,
            .path = path,
            .db = db,
            .state = .{},
        };

        if (exists) {
            var stmt = try p.prepare("select * from state;");
            defer stmt.finalize();
            if (try stmt.step() != .row) return error.NoState;
            const state_json = try stmt.columnText(alloc, 0);
            p.state = try model.decodeState(alloc, state_json);
        } else {
            try p.exec(
                "create table if not exists entries (key, value, timestamp, pid, counter, urltoken); " ++
                    "create table if not exists state   (state);",
            );
            var rng = crypto.csprng(io);
            p.state.pid = rng.random().intRangeLessThan(u32, 1, std.math.maxInt(u32));
            var key: [32]u8 = undefined;
            io.random(&key);
            const hex = try alloc.alloc(u8, 64);
            _ = std.fmt.bufPrint(hex, "{x}", .{key}) catch unreachable;
            p.state.key = hex;
            try p.commitState();
        }

        if (p.state.schema_version == 0) {
            try p.exec("alter table entries add column 'NeedsToBePushed' boolean default true;");
            p.state.schema_version = 1;
            try p.commitState();
        }
        return p;
    }

    pub fn close(self: *Persistence) void {
        _ = c.sqlite3_close(self.db);
    }

    pub fn exec(self: *Persistence, sql: []const u8) !void {
        const zsql = try self.alloc.dupeZ(u8, sql);
        var errmsg: [*c]u8 = null;
        const rc = c.sqlite3_exec(self.db, zsql.ptr, null, null, &errmsg);
        if (rc != c.SQLITE_OK) {
            if (errmsg != null) {
                const msg: [*:0]const u8 = @ptrCast(errmsg);
                std.debug.print("sqlite: {s}\n", .{std.mem.span(msg)});
            }
            return error.SqliteExec;
        }
    }

    fn prepare(self: *Persistence, sql: []const u8) !Statement {
        const zsql = try self.alloc.dupeZ(u8, sql);
        var stmt: ?*c.sqlite3_stmt = null;
        const rc = c.sqlite3_prepare_v2(self.db, zsql.ptr, -1, &stmt, null);
        if (rc != c.SQLITE_OK) {
            std.debug.print("sqlite prepare failed: {s} | {s}\n", .{ std.mem.span(c.sqlite3_errmsg(self.db)), sql });
            return error.SqlitePrepare;
        }
        return .{ .ptr = stmt.? };
    }

    pub const Statement = struct {
        ptr: *c.sqlite3_stmt,

        pub fn finalize(s: *Statement) void {
            _ = c.sqlite3_finalize(s.ptr);
        }

        pub const StepResult = enum { row, done };

        pub fn step(s: *Statement) !StepResult {
            return switch (c.sqlite3_step(s.ptr)) {
                c.SQLITE_ROW => .row,
                c.SQLITE_DONE => .done,
                else => error.SqliteStep,
            };
        }

        pub fn bindInt(s: *Statement, idx: c_int, value: i64) !void {
            if (c.sqlite3_bind_int64(s.ptr, idx, value) != c.SQLITE_OK) return error.SqliteBind;
        }

        // SQLITE_STATIC (a null destructor) is safe here: every bound slice is
        // owned by the caller's arena or persistent argv memory and outlives
        // the statement. Avoiding the SQLITE_TRANSIENT macro also keeps the
        // translated header portable to targets such as aarch64, where Zig's
        // C translator cannot cast -1 to a function pointer.
        pub fn bindText(s: *Statement, idx: c_int, text: []const u8) !void {
            const ptr: [*c]const u8 = if (text.len == 0) @ptrCast(@as([*:0]const u8, "")) else @ptrCast(text.ptr);
            if (c.sqlite3_bind_text(s.ptr, idx, ptr, @intCast(text.len), null) != c.SQLITE_OK) return error.SqliteBind;
        }

        pub fn bindBlob(s: *Statement, idx: c_int, bytes: []const u8) !void {
            const ptr: *const anyopaque = if (bytes.len == 0) @ptrCast(&empty_blob) else @ptrCast(@alignCast(bytes.ptr));
            if (c.sqlite3_bind_blob(s.ptr, idx, ptr, @intCast(bytes.len), null) != c.SQLITE_OK) return error.SqliteBind;
        }

        pub fn columnText(s: *Statement, alloc: std.mem.Allocator, idx: c_int) ![]const u8 {
            const ptr = c.sqlite3_column_text(s.ptr, idx);
            if (ptr == null) return "";
            const len: usize = @intCast(c.sqlite3_column_bytes(s.ptr, idx));
            const bytes: [*]const u8 = @ptrCast(ptr);
            return alloc.dupe(u8, bytes[0..len]);
        }

        pub fn columnBlob(s: *Statement, alloc: std.mem.Allocator, idx: c_int) ![]const u8 {
            const ptr = c.sqlite3_column_blob(s.ptr, idx);
            const len: usize = @intCast(c.sqlite3_column_bytes(s.ptr, idx));
            if (ptr == null or len == 0) return "";
            const bytes: [*]const u8 = @ptrCast(@alignCast(ptr.?));
            return alloc.dupe(u8, bytes[0..len]);
        }

        pub fn columnInt(s: *Statement, idx: c_int) i64 {
            return c.sqlite3_column_int64(s.ptr, idx);
        }

        pub fn columnBool(s: *Statement, idx: c_int) bool {
            return c.sqlite3_column_int64(s.ptr, idx) != 0;
        }
    };

    fn writeStateInTransaction(self: *Persistence) !void {
        const state_json = try model.stringifyState(self.alloc, self.state);
        {
            var del = try self.prepare("DELETE from state;");
            defer del.finalize();
            if (try del.step() != .done) return error.SqliteStep;
        }
        var ins = try self.prepare("INSERT into state values (?);");
        defer ins.finalize();
        try ins.bindText(1, state_json);
        if (try ins.step() != .done) return error.SqliteStep;
    }

    /// Exposed for tests that inspect the SQLite file directly.
    pub fn rawPrepare(self: *Persistence, sql: []const u8) !Statement {
        return self.prepare(sql);
    }

    pub fn commitState(self: *Persistence) !void {
        try self.exec("BEGIN");
        errdefer self.exec("ROLLBACK") catch {};
        try self.writeStateInTransaction();
        try self.exec("COMMIT");
    }

    /// Opt-in performance tuning. Indexes and WAL mode do not change query
    /// results or the logical schema; the Go-compatible file format remains
    /// readable by the original implementation.
    pub fn tune(self: *Persistence) !void {
        try self.exec("PRAGMA journal_mode=WAL;");
        try self.exec("PRAGMA synchronous=NORMAL;");
        try self.exec("CREATE INDEX IF NOT EXISTS idx_entries_key ON entries(key);");
        try self.exec("CREATE INDEX IF NOT EXISTS idx_entries_counter ON entries(counter);");
        try self.exec("CREATE INDEX IF NOT EXISTS idx_entries_token ON entries(urltoken);");
        try self.exec("CREATE INDEX IF NOT EXISTS idx_entries_push ON entries(NeedsToBePushed);");
        self.tuned = true;
    }

    pub fn getProcessID(self: *Persistence) u32 {
        return self.state.pid;
    }

    pub fn getCounter(self: *Persistence) u64 {
        return self.state.counter;
    }

    pub fn getKeys(self: *Persistence) ![][]const u8 {
        var result = std.array_list.Managed([]const u8).init(self.alloc);
        var stmt = try self.prepare("select distinct key from entries where length(value) != 0 order by key asc;");
        defer stmt.finalize();
        while (try stmt.step() == .row) {
            try result.append(try stmt.columnText(self.alloc, 0));
        }
        return result.toOwnedSlice();
    }

    pub fn getEntry(self: *Persistence, key: []const u8) !?KvEntry {
        var stmt = try self.prepare("select * from entries where key = ? order by timestamp desc, pid desc, counter desc limit 1;");
        defer stmt.finalize();
        try stmt.bindText(1, key);
        if (try stmt.step() != .row) return null;
        return .{
            .key = try stmt.columnText(self.alloc, 0),
            .value = try stmt.columnBlob(self.alloc, 1),
            .timestamp_unix_micro = stmt.columnInt(2),
            .process_id = @intCast(stmt.columnInt(3)),
            .counter = @intCast(stmt.columnInt(4)),
            .url_token = try stmt.columnText(self.alloc, 5),
            .needs_to_be_pushed = stmt.columnBool(6),
        };
    }

    pub fn getKeyForToken(self: *Persistence, token: []const u8) !?[]const u8 {
        var stmt = try self.prepare("select key from entries where urltoken = ?;");
        defer stmt.finalize();
        try stmt.bindText(1, token);
        if (try stmt.step() != .row) return null;
        return try stmt.columnText(self.alloc, 0);
    }

    pub fn getUpdates(self: *Persistence, req: UpdateRequest) ![]KvEntry {
        var result = std.array_list.Managed(KvEntry).init(self.alloc);
        var stmt = try self.prepare("select * from entries where counter >= ? and pid != ? and NeedsToBePushed = 1;");
        defer stmt.finalize();
        try stmt.bindInt(1, @intCast(req.counter));
        try stmt.bindInt(2, @intCast(req.process_id));
        while (try stmt.step() == .row) {
            try result.append(.{
                .key = try stmt.columnText(self.alloc, 0),
                .value = try stmt.columnBlob(self.alloc, 1),
                .timestamp_unix_micro = stmt.columnInt(2),
                .process_id = @intCast(stmt.columnInt(3)),
                .counter = @intCast(stmt.columnInt(4)),
                .url_token = try stmt.columnText(self.alloc, 5),
                .needs_to_be_pushed = stmt.columnBool(6),
            });
        }
        return result.toOwnedSlice();
    }

    pub fn markPushed(self: *Persistence, key: []const u8) !void {
        var stmt = try self.prepare("update entries set NeedsToBePushed = 0 where key = ?");
        defer stmt.finalize();
        try stmt.bindText(1, key);
        if (try stmt.step() != .done) return error.SqliteStep;
    }

    pub fn updateOn(self: *Persistence, incoming: KvEntry) !void {
        var entry = incoming;
        try self.exec("BEGIN");
        errdefer self.exec("ROLLBACK") catch {};

        var old_entry = entry;
        {
            // The Go original writes "order by ... where key = ?"; that is
            // invalid standard SQL but was accepted by modernc.org/sqlite.
            // Clause order is corrected here with identical semantics.
            var stmt = try self.prepare("select * from entries where key = ? order by timestamp desc, counter desc, pid asc limit 1;");
            defer stmt.finalize();
            try stmt.bindText(1, entry.key);
            if (try stmt.step() == .row) {
                old_entry = .{
                    .key = try stmt.columnText(self.alloc, 0),
                    .value = try stmt.columnBlob(self.alloc, 1),
                    .timestamp_unix_micro = stmt.columnInt(2),
                    .process_id = @intCast(stmt.columnInt(3)),
                    .counter = @intCast(stmt.columnInt(4)),
                    .url_token = try stmt.columnText(self.alloc, 5),
                };
                // The Go implementation scans the pushed flag of the old row
                // into the incoming entry (rather than into oldEntry).
                // Keep that quirk by default; --fix-push-flag opts out.
                if (!self.fix_push_flag) entry.needs_to_be_pushed = stmt.columnBool(6);
            }
        }

        if (entry.process_id != self.getProcessID()) {
            self.state.remote_counter = @max(self.state.remote_counter, entry.counter);
        }

        entry = entry.max(old_entry);
        const new_counter = @max(entry.counter, self.state.counter) + 1;
        self.state.counter = new_counter;
        entry.counter = new_counter;

        {
            var del = try self.prepare("delete from entries where key = ?;");
            defer del.finalize();
            try del.bindText(1, entry.key);
            if (try del.step() != .done) return error.SqliteStep;
        }

        {
            var ins = try self.prepare("insert into entries values (?, ?, ?, ?, ?, ?, ?);");
            defer ins.finalize();
            try ins.bindText(1, entry.key);
            try ins.bindBlob(2, entry.value);
            try ins.bindInt(3, entry.timestamp_unix_micro);
            try ins.bindInt(4, @intCast(entry.process_id));
            try ins.bindInt(5, @intCast(entry.counter));
            try ins.bindText(6, entry.url_token);
            try ins.bindInt(7, if (entry.needs_to_be_pushed) 1 else 0);
            if (try ins.step() != .done) return error.SqliteStep;
        }

        // Entry mutation and Lamport state are now one atomic transaction.
        try self.writeStateInTransaction();
        try self.exec("COMMIT");
    }
};

pub fn set(p: *Persistence, key: []const u8, value: []const u8) !void {
    const pid = p.getProcessID();
    const now = try std.Io.Clock.real.now(p.io);
    const t: i64 = @intCast(@divTrunc(now.toNanoseconds(), std.time.ns_per_us));
    const count = p.getCounter();

    var url_bytes: [16]u8 = undefined;
    p.io.random(&url_bytes);
    const token = try p.alloc.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(url_bytes.len));
    _ = std.base64.url_safe_no_pad.Encoder.encode(token, &url_bytes);

    try p.updateOn(.{
        .process_id = pid,
        .timestamp_unix_micro = t,
        .key = key,
        .value = value,
        .counter = count,
        .url_token = token,
        .needs_to_be_pushed = true,
    });
}

pub fn delete(p: *Persistence, key: []const u8) !void {
    return set(p, key, "");
}
