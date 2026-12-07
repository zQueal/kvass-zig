//! Command line interface. Parsing, validation, usage text and exit codes
//! follow teris-io/cli v1.0.1 (the library used by the Go original).
const std = @import("std");
const model = @import("model.zig");
const persist = @import("persist.zig");
const crypto = @import("crypto.zig");
const sync = @import("sync.zig");
const qr = @import("qr.zig");
const observe = @import("observe.zig");
const v2sync = @import("v2sync.zig");
const v2store = @import("v2store.zig");
const v2 = @import("v2.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;

const ValueType = enum { string, int, boolean };

const ArgDef = struct {
    key: []const u8,
    descr: []const u8,
    typ: ValueType = .string,
    optional: bool = false,
};

const OptDef = struct {
    key: []const u8,
    descr: []const u8,
    typ: ValueType = .string,
};

const ActionFn = *const fn (Allocator, Io, *const std.process.Environ.Map, []const []const u8, *const Options) anyerror!u8;

const Command = struct {
    key: []const u8,
    descr: []const u8,
    args: []const ArgDef = &.{},
    opts: []const OptDef = &.{},
    subcommands: []const *const Command = &.{},
    action: ?ActionFn = null,
};

const Options = struct {
    db: ?[]const u8 = null,
    bind: ?[]const u8 = null,
    help: bool = false,
    // Opt-in deviations from the original's quirks; hidden from --help so
    // default output remains byte-for-byte compatible.
    fix_push_flag: bool = false,
    fix_get_newline: bool = false,
    tune: bool = false,
    verbose: bool = false,
    json: bool = false,
    v2: bool = false,
};

const app_opts = [_]OptDef{
    .{ .key = "db", .descr = "the database file to use (default: ~/.kvassdb.sqlite)" },
};

const fix_opts = [_]OptDef{
    .{ .key = "fix-push-flag", .descr = "do not inherit the stale push flag when overwriting a key", .typ = .boolean },
    .{ .key = "fix-get-newline", .descr = "print the missing-key newline to stdout instead of stderr", .typ = .boolean },
    .{ .key = "tune", .descr = "enable WAL mode and indexes for better performance", .typ = .boolean },
    .{ .key = "verbose", .descr = "log sync activity to stderr", .typ = .boolean },
    .{ .key = "json", .descr = "emit machine-readable JSON", .typ = .boolean },
    .{ .key = "v2", .descr = "use the HLC-based v2 sync protocol", .typ = .boolean },
};

const cmd_ls = Command{ .key = "ls", .descr = "list keys", .action = actLs };
const cmd_get = Command{
    .key = "get",
    .descr = "get a value",
    .args = &.{.{ .key = "key", .descr = "the key to get" }},
    .action = actGet,
};
const cmd_set = Command{
    .key = "set",
    .descr = "set a value",
    .args = &.{
        .{ .key = "key", .descr = "the key to set" },
        .{ .key = "value", .descr = "the value to set (ommit for stdin)", .optional = true },
    },
    .action = actSet,
};
const cmd_rm = Command{
    .key = "rm",
    .descr = "remove a key",
    .args = &.{.{ .key = "key", .descr = "the key to remove" }},
    .action = actRm,
};
const cmd_url = Command{
    .key = "url",
    .descr = "show shareable url of an entry",
    .args = &.{.{ .key = "key", .descr = "the key of your entry" }},
    .action = actUrl,
};
const cmd_qr = Command{
    .key = "qr",
    .descr = "print shareable qr code of entry to console",
    .args = &.{.{ .key = "key", .descr = "the key of your entry" }},
    .action = actQr,
};
const cmd_serve = Command{
    .key = "serve",
    .descr = "start in server mode [--bind=\"ip:port\" (default: 0.0.0.0:8000)]",
    .opts = &.{.{ .key = "bind", .descr = "bind address (default: \"0.0.0.0:8000\" meaning all interfaces, port 8000)" }},
    .action = actServe,
};
const cmd_config_show = Command{ .key = "show", .descr = "print current config", .action = actConfigShow };
const cmd_config_key = Command{
    .key = "key",
    .descr = "set encryption key",
    .args = &.{.{ .key = "key", .descr = "the hex-encoded enryption key" }},
    .action = actConfigKey,
};
const cmd_config_pid = Command{
    .key = "pid",
    .descr = "set process id (lower pid wins in case of conflicts",
    .args = &.{.{ .key = "id", .descr = "the new process id.", .typ = .int }},
    .action = actConfigPid,
};
const cmd_config_remote = Command{
    .key = "remote",
    .descr = "set remote server",
    .args = &.{.{ .key = "host", .descr = "example: \"1.2.3.4:4242\", \"\" means using no remote" }},
    .action = actConfigRemote,
};
const cmd_config = Command{
    .key = "config",
    .descr = "set config parameters",
    .subcommands = &.{ &cmd_config_show, &cmd_config_key, &cmd_config_remote, &cmd_config_pid },
};

const app_commands = [_]*const Command{
    &cmd_ls, &cmd_get, &cmd_set, &cmd_rm, &cmd_url, &cmd_qr, &cmd_config, &cmd_serve,
};

// Hidden commands are accepted by the parser but omitted from --help so the
// default usage text stays byte-for-byte identical to the Go original.
const cmd_status = Command{ .key = "status", .descr = "show sync status", .action = actStatus };
const cmd_v2_log = Command{
    .key = "log",
    .descr = "show version history of a key",
    .args = &.{.{ .key = "key", .descr = "the key to inspect" }},
    .action = actV2Log,
};
const cmd_v2_conflicts = Command{ .key = "conflicts", .descr = "list unresolved sync conflicts", .action = actV2Conflicts };
const cmd_v2_resolve = Command{
    .key = "resolve",
    .descr = "resolve a conflict by version id",
    .args = &.{
        .{ .key = "key", .descr = "the conflicting key" },
        .{ .key = "version", .descr = "the version id to keep" },
    },
    .action = actV2Resolve,
};
const cmd_v2 = Command{
    .key = "v2",
    .descr = "v2 protocol tools",
    .subcommands = &.{ &cmd_v2_log, &cmd_v2_conflicts, &cmd_v2_resolve },
    .action = actV2Root,
};
const all_commands = app_commands ++ [_]*const Command{ &cmd_status, &cmd_v2 };

const app_description = "- a personal KV store";

fn findCommand(cmds: []const *const Command, key: []const u8) ?*const Command {
    for (cmds) |cmd| if (std.mem.eql(u8, cmd.key, key)) return cmd;
    return null;
}

const Parsed = struct {
    invocation: std.array_list.Managed([]const u8),
    args: std.array_list.Managed([]const u8),
    opts: Options = .{},
    err_msg: ?[]const u8 = null,
};

fn setOption(opts: *Options, key: []const u8, value: []const u8) bool {
    if (std.mem.eql(u8, key, "db")) {
        opts.db = value;
        return true;
    }
    if (std.mem.eql(u8, key, "bind")) {
        opts.bind = value;
        return true;
    }
    return false;
}

fn parse(alloc: Allocator, argv: []const []const u8) !Parsed {
    var result = Parsed{
        .invocation = std.array_list.Managed([]const u8).init(alloc),
        .args = std.array_list.Managed([]const u8).init(alloc),
    };
    var cmd_list: []const *const Command = &all_commands;
    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const cmd = findCommand(cmd_list, argv[i]) orelse break;
        try result.invocation.append(cmd.key);
        cmd_list = cmd.subcommands;
    }

    var accepted = std.array_list.Managed([]const u8).init(alloc);
    for (app_opts) |o| try accepted.append(o.key);
    for (fix_opts) |o| try accepted.append(o.key);
    for (result.invocation.items) |key| {
        const cmd = findCommand(&all_commands, key) orelse continue;
        for (cmd.opts) |o| try accepted.append(o.key);
        if (std.mem.eql(u8, key, "config")) {
            // config subcommands define no options.
        }
    }

    var passthrough = false;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];
        if (std.mem.eql(u8, arg, "--")) {
            passthrough = true;
            continue;
        }
        if (!passthrough and std.mem.startsWith(u8, arg, "--")) {
            const body = arg[2..];
            if (std.mem.eql(u8, body, "help")) {
                result.opts.help = true;
                result.args.clearRetainingCapacity();
                return result;
            }
            const eq = std.mem.indexOfScalar(u8, body, '=');
            const key = if (eq) |p| body[0..p] else body;
            var known = false;
            var is_bool = false;
            for (accepted.items) |a| {
                if (std.mem.eql(u8, a, key)) known = true;
            }
            for (fix_opts) |o| {
                if (std.mem.eql(u8, o.key, key)) is_bool = true;
            }
            if (!known) {
                result.err_msg = try std.fmt.allocPrint(alloc, "unknown option --{s}", .{key});
                return result;
            }
            if (is_bool) {
                if (eq != null) {
                    result.err_msg = try std.fmt.allocPrint(alloc, "boolean options have true assigned implicitly, found value for --{s}", .{key});
                    return result;
                }
                if (std.mem.eql(u8, key, "fix-push-flag")) result.opts.fix_push_flag = true;
                if (std.mem.eql(u8, key, "fix-get-newline")) result.opts.fix_get_newline = true;
                if (std.mem.eql(u8, key, "tune")) result.opts.tune = true;
                if (std.mem.eql(u8, key, "verbose")) result.opts.verbose = true;
                if (std.mem.eql(u8, key, "json")) result.opts.json = true;
                if (std.mem.eql(u8, key, "v2")) result.opts.v2 = true;
                continue;
            }
            if (eq == null) {
                result.err_msg = try std.fmt.allocPrint(alloc, "missing value for option --{s}", .{key});
                return result;
            }
            _ = setOption(&result.opts, key, body[eq.? + 1 ..]);
            continue;
        }
        if (!passthrough and arg.len > 1 and arg[0] == '-') {
            for (arg[1..]) |ch| {
                if (ch == 'h') {
                    result.opts.help = true;
                    result.args.clearRetainingCapacity();
                    return result;
                }
                result.err_msg = try std.fmt.allocPrint(alloc, "unknown flag -{c}", .{ch});
                return result;
            }
            continue;
        }
        try result.args.append(arg);
    }

    // validate positional args of the deepest command
    var expected: []const ArgDef = &.{};
    if (result.invocation.items.len > 0) {
        var cmd_list2: []const *const Command = &all_commands;
        var cmd: ?*const Command = null;
        for (result.invocation.items) |key| {
            cmd = findCommand(cmd_list2, key);
            if (cmd) |c| cmd_list2 = c.subcommands;
        }
        if (cmd) |c| expected = c.args;
    }
    if (expected.len == 0 or !expected[expected.len - 1].optional) {
        if (expected.len > result.args.items.len) {
            result.err_msg = try std.fmt.allocPrint(alloc, "missing required argument {s}", .{expected[result.args.items.len].key});
            return result;
        } else if (expected.len < result.args.items.len) {
            const extra = result.args.items[expected.len..];
            var b = std.Io.Writer.Allocating.init(alloc);
            try b.writer.writeAll("unknown arguments [");
            for (extra, 0..) |a, idx| {
                if (idx != 0) try b.writer.writeByte(' ');
                try b.writer.writeAll(a);
            }
            try b.writer.writeByte(']');
            result.err_msg = try b.toOwnedSlice();
            return result;
        }
    }
    for (expected, 0..) |arg_def, idx| {
        if (idx >= result.args.items.len) {
            if (!arg_def.optional) {
                result.err_msg = try std.fmt.allocPrint(alloc, "missing required argument {s}", .{arg_def.key});
                return result;
            }
            break;
        }
        if (arg_def.typ == .int) {
            _ = std.fmt.parseInt(i64, result.args.items[idx], 10) catch {
                result.err_msg = try std.fmt.allocPrint(alloc, "argument {s} must be an integer value, found {s}", .{ arg_def.key, result.args.items[idx] });
                return result;
            };
        }
    }
    return result;
}

fn appendOptString(w: *std.Io.Writer, opts: []const OptDef) !void {
    for (opts) |o| try w.print(" [--{s}=string]", .{o.key});
}

fn appendArgString(w: *std.Io.Writer, args: []const ArgDef) !void {
    for (args) |a| {
        if (a.optional) {
            try w.print(" [{s}]", .{a.key});
        } else {
            try w.print(" <{s}>", .{a.key});
        }
    }
}

const UsageLine = struct { section: []const u8, key: []const u8, value: []const u8 };

fn commandAt(invocation: []const []const u8) ?*const Command {
    var cmds: []const *const Command = &all_commands;
    var found: ?*const Command = null;
    for (invocation) |key| {
        found = findCommand(cmds, key) orelse return null;
        cmds = found.?.subcommands;
    }
    return found;
}

fn usageParts(alloc: Allocator, appname: []const u8, invocation: []const []const u8, full: bool) ![]u8 {
    var buf = std.Io.Writer.Allocating.init(alloc);
    const w = &buf.writer;
    const cmd = commandAt(invocation);
    const args: []const ArgDef = if (cmd) |c| c.args else &.{};
    const subcmds: []const *const Command = if (cmd) |c| c.subcommands else &app_commands;

    try w.writeAll(appname);
    for (invocation) |key| try w.print(" {s}", .{key});
    try appendOptString(w, &app_opts);
    if (cmd) |c| try appendOptString(w, c.opts);
    try appendArgString(w, args);

    if (!full) return buf.toOwnedSlice();

    try w.writeAll("\n\nDescription:\n    ");
    try w.writeAll(if (cmd) |c| c.descr else app_description);
    try w.writeByte('\n');

    var lines = std.array_list.Managed(UsageLine).init(alloc);
    var maxkey: usize = 0;
    var inv_text = std.Io.Writer.Allocating.init(alloc);
    try inv_text.writer.writeAll(appname);
    for (invocation) |key| try inv_text.writer.print(" {s}", .{key});
    const inv = try inv_text.toOwnedSlice();

    for (args) |a| {
        const value = if (a.optional) try std.fmt.allocPrint(alloc, "{s}, optional", .{a.descr}) else a.descr;
        const key = a.key;
        try lines.append(.{ .section = "Arguments", .key = key, .value = value });
        maxkey = @max(maxkey, key.len);
    }
    for (app_opts) |o| {
        const key = try std.fmt.allocPrint(alloc, "    --{s}", .{o.key});
        try lines.append(.{ .section = "Options", .key = key, .value = o.descr });
        maxkey = @max(maxkey, key.len);
    }
    if (cmd) |c| for (c.opts) |o| {
        const key = try std.fmt.allocPrint(alloc, "    --{s}", .{o.key});
        try lines.append(.{ .section = "Options", .key = key, .value = o.descr });
        maxkey = @max(maxkey, key.len);
    };
    for (subcmds) |c| {
        const key = try std.fmt.allocPrint(alloc, "{s} {s}", .{ inv, c.key });
        try lines.append(.{ .section = "Sub-commands", .key = key, .value = c.descr });
        maxkey = @max(maxkey, key.len);
    }

    var last_section: []const u8 = "";
    for (lines.items) |line| {
        if (!std.mem.eql(u8, line.section, last_section)) {
            try w.print("\n{s}:\n", .{line.section});
            last_section = line.section;
        }
        try w.writeAll("    ");
        try w.writeAll(line.key);
        for (0..3 + maxkey - line.key.len) |_| try w.writeByte(' ');
        try w.print("{s}\n", .{line.value});
    }
    return buf.toOwnedSlice();
}

fn out(io: Io, text: []const u8) !void {
    try std.Io.File.stdout().writeStreamingAll(io, text);
}

fn errout(io: Io, text: []const u8) void {
    std.Io.File.stderr().writeStreamingAll(io, text) catch {};
}

fn logRemoteError(io: Io, err: anyerror) void {
    var buf: [256]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "Couldn't get updates from server.  {s}\n", .{@errorName(err)}) catch "Couldn't get updates from server.\n";
    errout(io, msg);
}

fn getPersistance(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, opts: *const Options) !*persist.Persistence {
    var path: []const u8 = undefined;
    if (opts.db) |db| {
        path = db;
    } else {
        const home_key: []const u8 = if (builtin.os.tag == .windows) "USERPROFILE" else "HOME";
        const home = environ.get(home_key) orelse return error.HomeNotFound;
        path = try std.fs.path.join(alloc, &.{ home, ".kvassdb.sqlite" });
    }
    const p = try persist.Persistence.open(alloc, io, path);
    p.fix_push_flag = opts.fix_push_flag;
    p.v2_enabled = opts.v2;
    if (p.v2_enabled) try v2store.ensureTables(p);
    if (opts.tune) try p.tune();
    sync.verbose = opts.verbose;
    return p;
}

const builtin = @import("builtin");

fn actLs(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    _ = args;
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    if (p.v2_enabled) {
        v2sync.pull(p) catch |err| logRemoteError(io, err);
    } else {
        sync.getRemoteUpdates(p) catch |err| logRemoteError(io, err);
    }
    const keys = try p.getKeys();
    if (opts.json) {
        try out(io, try observe.keysJson(alloc, keys));
        return 0;
    }
    for (keys) |key| {
        const line = try std.fmt.allocPrint(alloc, "{s}\n", .{key});
        try out(io, line);
    }
    return 0;
}

fn actStatus(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    _ = args;
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    const pending = (try p.getUpdates(.{ .counter = p.state.remote_counter, .process_id = model.ReservedProcessID })).len;
    const reachable = sync.probe(alloc, io, p.state.remote_hostname);
    const protocol: []const u8 = if (p.v2_enabled) "v2" else "v1";
    const conflict_count: usize = if (p.v2_enabled) (try v2store.listConflicts(p)).len else 0;
    if (opts.json) {
        try out(io, try observe.statusJson(alloc, p.state.pid, p.state.remote_hostname, p.state.counter, p.state.remote_counter, pending, conflict_count, reachable, protocol));
        return 0;
    }
    const remote = if (p.state.remote_hostname.len == 0) "(None)" else p.state.remote_hostname;
    const text = try std.fmt.allocPrint(
        alloc,
        "Protocol:       \t{s}\nCounter:        \t{d}\nRemoteCounter:  \t{d}\nPending pushes: \t{d}\nRemote:         \t{s}\nReachable:      \t{s}\nConflicts:      \t{d}\n",
        .{ protocol, p.state.counter, p.state.remote_counter, pending, remote, if (reachable) "yes" else "no", conflict_count },
    );
    try out(io, text);
    return 0;
}

fn actGet(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    if (p.v2_enabled) {
        v2sync.pull(p) catch |err| logRemoteError(io, err);
    } else {
        sync.getRemoteUpdates(p) catch |err| logRemoteError(io, err);
    }
    const entry = try p.getEntry(args[0]);
    if (entry == null) {
        // Go's builtin println() writes to stderr; --fix-get-newline
        // opts into the arguably more useful stdout behavior.
        if (opts.fix_get_newline) {
            try out(io, "\n");
        } else {
            errout(io, "\n");
        }
        return 0;
    }
    try out(io, entry.?.value);
    return 0;
}

fn actSet(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    var value: []const u8 = undefined;
    if (args.len < 2) {
        var buf: [8192]u8 = undefined;
        var reader = std.Io.File.stdin().reader(io, &buf);
        value = try reader.interface.allocRemaining(alloc, .unlimited);
    } else {
        value = try std.fmt.allocPrint(alloc, "{s}\n", .{args[1]});
    }
    var push_error: ?[]const u8 = null;
    if (p.v2_enabled) {
        try v2sync.set(p, args[0], value);
        v2sync.push(p, &push_error) catch {
            const msg = try std.fmt.allocPrint(alloc, "Could not push changes to server:  {s}\n", .{push_error orelse "v2 push failed"});
            try out(io, msg);
            return 1;
        };
    } else {
        try persist.set(p, args[0], value);
        sync.push(p, &push_error) catch {
            const msg = try std.fmt.allocPrint(alloc, "Could not push changes to server:  {s}\n", .{push_error orelse "Error posting update to server: <nil>"});
            try out(io, msg);
            return 1;
        };
    }
    return 0;
}

fn actRm(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    var push_error: ?[]const u8 = null;
    if (p.v2_enabled) {
        try v2sync.delete(p, args[0]);
        v2sync.push(p, &push_error) catch {
            const msg = try std.fmt.allocPrint(alloc, "Could not push changes to server:  {s}\n", .{push_error orelse "v2 push failed"});
            try out(io, msg);
            return 1;
        };
    } else {
        try persist.delete(p, args[0]);
        sync.push(p, &push_error) catch {
            const msg = try std.fmt.allocPrint(alloc, "Could not push changes to server:  {s}\n", .{push_error orelse "Error posting update to server: <nil>"});
            try out(io, msg);
            return 1;
        };
    }
    return 0;
}

fn actServe(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    _ = args;
    const bind = opts.bind orelse "0.0.0.0:8000";
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    try sync.runServer(p, bind);
    return 0;
}

fn actConfigShow(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    _ = args;
    const p = try getPersistance(alloc, io, environ, opts);
    const remote = if (p.state.remote_hostname.len == 0) "(None)" else p.state.remote_hostname;
    if (opts.json) {
        try out(io, try observe.configJson(alloc, p.state.key, p.state.pid, remote, p.state.remote_counter, p.state.counter));
        return 0;
    }
    const text = try std.fmt.allocPrint(alloc, "Encryption Key:  \t{s}\nProcessID:       \t{d}\nRemote:          \t{s}\n", .{ p.state.key, p.state.pid, remote });
    try out(io, text);
    return 0;
}

fn isHexDigit(ch: u8) bool {
    return (ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f') or (ch >= 'A' and ch <= 'F');
}

fn actConfigKey(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const trimmed = std.mem.trim(u8, args[0], " \t\r\n");
    if (trimmed.len % 2 != 0) {
        try out(io, "Error, could not decode supplied key.\n");
        return 1;
    }
    for (trimmed) |ch| {
        if (!isHexDigit(ch)) {
            try out(io, "Error, could not decode supplied key.\n");
            return 1;
        }
    }
    if (trimmed.len != 64) {
        try out(io, "Error, key has to be 32 bytes long.\n");
        return 1;
    }
    _ = try crypto.decodeHexKey(trimmed);
    const p = try getPersistance(alloc, io, environ, opts);
    p.state.key = args[0];
    try p.commitState();
    return 0;
}

fn actConfigPid(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const pid64 = try std.fmt.parseInt(u64, args[0], 10);
    if (pid64 == 0 or pid64 > std.math.maxInt(u32)) {
        try out(io, "PID has to be in [1,4294967295] (inclusive).\n");
        return 1;
    }
    const p = try getPersistance(alloc, io, environ, opts);
    p.state.pid = @intCast(pid64);
    try p.commitState();
    return 0;
}

test "Go-compatible ParseRequestURI acceptance" {
    try std.testing.expect(goRequestUriAccepted("http://localhost:8000"));
    try std.testing.expect(goRequestUriAccepted("ftp://example.com"));
    try std.testing.expect(goRequestUriAccepted("/absolute/path"));
    try std.testing.expect(goRequestUriAccepted("yourserver.com:8000")); // opaque URI in Go
    try std.testing.expect(!goRequestUriAccepted("1.2.3.4:4242"));
    try std.testing.expect(!goRequestUriAccepted("localhost"));
    try std.testing.expect(!goRequestUriAccepted(""));
}

/// Mirrors Go's getScheme + parse(rawURL, viaRequest=true) acceptance rule:
/// an absolute URI (with any scheme, opaque or hierarchical) or an absolute
/// path is accepted; everything else gets the "http://" prefix.
fn goRequestUriAccepted(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (ch < ' ' or ch == 0x7f) return false;
    }
    if (std.mem.eql(u8, text, "*")) return true;

    var i: usize = 0;
    var has_scheme = false;
    while (i < text.len) : (i += 1) {
        const ch = text[i];
        if (std.ascii.isAlphabetic(ch)) continue;
        if (i != 0 and (std.ascii.isDigit(ch) or ch == '+' or ch == '-' or ch == '.')) continue;
        if (ch == ':' and i != 0) {
            has_scheme = true;
            i += 1;
            break;
        }
        break;
    }
    const rest = if (has_scheme) text[i..] else text;
    if (rest.len == 0) return has_scheme;
    if (rest[0] != '/') return has_scheme; // opaque URI, e.g. "host:8000"
    return true;
}

fn actConfigRemote(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const host = std.mem.trim(u8, args[0], " \t\r\n");
    const p = try getPersistance(alloc, io, environ, opts);
    // url.ParseRequestURI accepts absolute URIs and absolute paths; anything
    // else gets the "http://" prefix just like the Go implementation.
    if (goRequestUriAccepted(host)) {
        p.state.remote_hostname = host;
    } else {
        p.state.remote_hostname = try std.fmt.allocPrint(alloc, "http://{s}", .{host});
    }
    try p.commitState();
    return 0;
}

fn shareUrl(alloc: Allocator, p: *persist.Persistence, key: []const u8) !?[]const u8 {
    const entry = try p.getEntry(key);
    if (entry == null) return null;
    const result: []const u8 = try std.fmt.allocPrint(alloc, "{s}/get?q={s}", .{ p.state.remote_hostname, entry.?.url_token });
    return result;
}

fn actUrl(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    const url = (try shareUrl(alloc, p, args[0])) orelse {
        errout(io, "Key not found.\n");
        return 1;
    };
    const line = try std.fmt.allocPrint(alloc, "{s}\n", .{url});
    try out(io, line);
    return 0;
}

fn actQr(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    if (p.v2_enabled) {
        v2sync.pull(p) catch |err| logRemoteError(io, err);
    } else {
        sync.getRemoteUpdates(p) catch |err| logRemoteError(io, err);
    }
    const url = (try shareUrl(alloc, p, args[0])) orelse {
        errout(io, "Key not found.\n");
        return 1;
    };
    const rendered = try qr.renderAlloc(alloc, url);
    try out(io, rendered);
    return 0;
}

fn actV2Root(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    _ = alloc;
    _ = io;
    _ = environ;
    _ = args;
    _ = opts;
    return 1;
}

fn actV2Log(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    const rows = try v2store.getHistory(p, args[0]);
    for (rows) |row| {
        const line = try std.fmt.allocPrint(alloc, "{s} parent={s} hlc={d}.{d} value_bytes={d}\n", .{ row.version_id, row.parent_id, row.hlc.wall, row.hlc.logical, row.value.len });
        try out(io, line);
    }
    return 0;
}

fn actV2Conflicts(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    _ = args;
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    const rows = try v2store.listConflicts(p);
    if (opts.json) {
        var list = std.array_list.Managed(observe.Conflict).init(alloc);
        for (rows) |row| {
            try list.append(.{
                .key = row.key,
                .current_id = row.current_id,
                .incoming_id = row.incoming.version.id,
                .wall_ms = row.incoming.version.hlc.wall,
            });
        }
        try out(io, try observe.conflictsJson(alloc, list.items));
        return 0;
    }
    for (rows) |row| {
        const line = try std.fmt.allocPrint(alloc, "{s}\tcurrent={s}\tincoming={s}\thlc={d}\n", .{ row.key, row.current_id, row.incoming.version.id, row.incoming.version.hlc.wall });
        try out(io, line);
    }
    return 0;
}

fn actV2Resolve(alloc: Allocator, io: Io, environ: *const std.process.Environ.Map, args: []const []const u8, opts: *const Options) !u8 {
    const p = try getPersistance(alloc, io, environ, opts);
    defer p.close();
    if (try v2store.resolveConflict(p, args[0], args[1])) {
        try out(io, "resolved\n");
        return 0;
    }
    try out(io, "version not found\n");
    return 1;
}

fn appName(alloc: Allocator, argv0: []const u8) ![]const u8 {
    const base = std.fs.path.basename(argv0);
    const ext = std.fs.path.extension(base);
    const name = base[0 .. base.len - ext.len];
    return alloc.dupe(u8, name);
}

pub fn run(alloc: Allocator, io: Io, argv: []const []const u8, environ: *const std.process.Environ.Map) !u8 {
    for (argv[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--version")) {
            const line = try std.fmt.allocPrint(alloc, "{s}\n", .{observe.versionString()});
            try out(io, line);
            return 0;
        }
    }
    const name = try appName(alloc, argv[0]);
    var parsed = try parse(alloc, argv);
    if (parsed.err_msg) |msg| {
        const text = try std.fmt.allocPrint(alloc, "fatal: {s}\nusage: {s}\n", .{ msg, try usageParts(alloc, name, parsed.invocation.items, false) });
        try out(io, text);
        return 1;
    }
    if (parsed.opts.help) {
        try out(io, try usageParts(alloc, name, parsed.invocation.items, true));
        return 0;
    }
    const cmd = commandAt(parsed.invocation.items);
    if (cmd == null or cmd.?.action == null) {
        try out(io, try usageParts(alloc, name, parsed.invocation.items, true));
        return 1;
    }
    return try cmd.?.action.?(alloc, io, environ, parsed.args.items, &parsed.opts);
}
