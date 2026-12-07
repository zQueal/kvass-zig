const std = @import("std");
const model = @import("model.zig");
const persist = @import("persist.zig");
const crypto = @import("crypto.zig");
const qr = @import("qr.zig");

test {
    _ = crypto;
    _ = qr;
    _ = @import("cli.zig");
    _ = @import("sync.zig");
    _ = @import("observe.zig");
    _ = @import("security.zig");
    _ = @import("v2.zig");
}

test "sqlite is linked" {
    const c = @import("c");
    try std.testing.expect(c.sqlite3_libversion()[0] == '3');
}

test "state JSON roundtrip matches Go field names" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const state = model.State{
        .counter = 7,
        .pid = 42,
        .key = "abcd",
        .remote_hostname = "http://host:8000",
        .remote_counter = 3,
        .schema_version = 1,
    };
    const text = try model.stringifyState(alloc, state);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"RemoteCounter\": 3") != null);
    const decoded = try model.decodeState(alloc, text);
    try std.testing.expectEqual(state.counter, decoded.counter);
    try std.testing.expectEqual(state.pid, decoded.pid);
    try std.testing.expectEqualStrings(state.key, decoded.key);
    try std.testing.expectEqualStrings(state.remote_hostname, decoded.remote_hostname);
    try std.testing.expectEqual(state.remote_counter, decoded.remote_counter);
    try std.testing.expectEqual(state.schema_version, decoded.schema_version);
}

test "entry JSON roundtrip with base64 value" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const entries = [_]model.KvEntry{.{
        .key = "hello",
        .value = "world\n",
        .url_token = "token123",
        .timestamp_unix_micro = 1234567,
        .process_id = 99,
        .counter = 12,
        .needs_to_be_pushed = true,
    }};
    const text = try model.stringifyEntries(alloc, &entries);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"Value\":\"d29ybGQK\"") != null);
    const decoded = try model.decodeEntries(alloc, text);
    try std.testing.expectEqual(@as(usize, 1), decoded.len);
    try std.testing.expectEqualStrings("hello", decoded[0].key);
    try std.testing.expectEqualStrings("world\n", decoded[0].value);
    try std.testing.expectEqual(@as(u64, 12), decoded[0].counter);
    try std.testing.expect(decoded[0].needs_to_be_pushed);
}

test "CRDT comparison follows (time, counter, -pid)" {
    const base = model.KvEntry{ .timestamp_unix_micro = 100, .counter = 5, .process_id = 10 };
    try std.testing.expect(base.isGreaterOrEqualThan(.{ .timestamp_unix_micro = 99, .counter = 100, .process_id = 1 }));
    try std.testing.expect(base.isGreaterOrEqualThan(.{ .timestamp_unix_micro = 100, .counter = 4, .process_id = 1 }));
    try std.testing.expect(base.isGreaterOrEqualThan(.{ .timestamp_unix_micro = 100, .counter = 5, .process_id = 11 }));
    try std.testing.expect(!base.isGreaterOrEqualThan(.{ .timestamp_unix_micro = 100, .counter = 5, .process_id = 9 }));
}

test "updates overwrite like Go TestUpdates" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const p = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer p.close();
    var i: usize = 0;
    while (i < 100) : (i += 1) {
        try persist.set(p, "test", try std.fmt.allocPrint(alloc, "{d}", .{i}));
        try persist.set(p, "foo", "bar");
    }
    const test_entry = (try p.getEntry("test")).?;
    try std.testing.expectEqualStrings("99", test_entry.value);
    const foo = (try p.getEntry("foo")).?;
    try std.testing.expectEqualStrings("bar", foo.value);
    try std.testing.expectEqual(@as(?model.KvEntry, null), try p.getEntry("nonexistent"));
}

test "push applies updates on remote like Go TestPush" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const client = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer client.close();
    const remote = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer remote.close();

    try persist.set(client, "foo", "bar");
    const updates = try client.getUpdates(.{ .counter = client.state.remote_counter, .process_id = model.ReservedProcessID });
    try std.testing.expect(updates.len > 0);
    for (updates) |u| try remote.updateOn(u);
    const entry = (try remote.getEntry("foo")).?;
    try std.testing.expectEqualStrings("bar", entry.value);
}

test "v2 replay protection and request counters" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const p = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer p.close();
    const store = @import("v2store.zig");
    try store.ensureTables(p);
    try std.testing.expect(try store.acceptCounter(p, 7, 5));
    try std.testing.expect(!(try store.acceptCounter(p, 7, 5)));
    try std.testing.expect(!(try store.acceptCounter(p, 7, 4)));
    try std.testing.expect(try store.acceptCounter(p, 7, 6));
    try std.testing.expectEqual(@as(u64, 1), try store.nextRequestCounter(p));
    try std.testing.expectEqual(@as(u64, 2), try store.nextRequestCounter(p));
}

test "v2 writes keep history and version metadata" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const p = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer p.close();
    const store = @import("v2store.zig");
    const v2sync = @import("v2sync.zig");
    try store.ensureTables(p);
    try v2sync.set(p, "k", "first");
    try v2sync.set(p, "k", "second");
    const version = (try store.getVersion(p, "k")).?;
    try std.testing.expect(version.id.len > 0);
    const history = try store.getHistory(p, "k");
    try std.testing.expectEqual(@as(usize, 2), history.len);
    try std.testing.expectEqualStrings("second", history[0].value);
    try std.testing.expectEqualStrings("first", history[1].value);
    try std.testing.expectEqualStrings("k", (try p.getEntry("k")).?.key);
}

test "lamport state and entry are written in one transaction" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const p = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer p.close();
    try persist.set(p, "atomic", "value");
    const entry = (try p.getEntry("atomic")).?;
    try std.testing.expectEqual(p.state.counter, entry.counter);
    try std.testing.expect(p.state.counter > 0);

    var stmt = try p.rawPrepare("select state from state;");
    defer stmt.finalize();
    try std.testing.expect(try stmt.step() == .row);
    const text = try stmt.columnText(alloc, 0);
    const decoded = try model.decodeState(alloc, text);
    try std.testing.expectEqual(decoded.counter, entry.counter);
}

test "opt-in tuning creates indexes and enables WAL" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const p = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer p.close();
    try p.tune();
    try std.testing.expect(p.tuned);

    var stmt = try p.rawPrepare("select name from sqlite_master where type='index' and name like 'idx_entries_%';");
    defer stmt.finalize();
    var found: usize = 0;
    while (try stmt.step() == .row) found += 1;
    try std.testing.expectEqual(@as(usize, 4), found);
}

test "opt-in push fix overrides the Go stale-flag quirk" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const legacy = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer legacy.close();
    try persist.set(legacy, "key", "v1");
    try legacy.markPushed("key"); // simulate a successful push
    try persist.set(legacy, "key", "v2");
    // The overwritten entry inherited the old row's (already pushed) flag.
    try std.testing.expectEqual(@as(usize, 0), (try legacy.getUpdates(.{})).len);

    const fixed = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer fixed.close();
    fixed.fix_push_flag = true;
    try persist.set(fixed, "key", "v1");
    try fixed.markPushed("key");
    try persist.set(fixed, "key", "v2");
    const updates = try fixed.getUpdates(.{});
    try std.testing.expectEqual(@as(usize, 1), updates.len);
    try std.testing.expectEqualStrings("v2", updates[0].value);
}

test "deleted keys are excluded from ls" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const p = try persist.Persistence.open(alloc, std.testing.io, ":memory:");
    defer p.close();
    try persist.set(p, "b", "value");
    try persist.set(p, "a", "value");
    try persist.delete(p, "b");
    const keys = try p.getKeys();
    try std.testing.expectEqual(@as(usize, 1), keys.len);
    try std.testing.expectEqualStrings("a", keys[0]);
    const deleted = (try p.getEntry("b")).?;
    try std.testing.expectEqual(@as(usize, 0), deleted.value.len);
}
