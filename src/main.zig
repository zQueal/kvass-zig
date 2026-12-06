const std = @import("std");
const cli = @import("cli.zig");

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const argv = try init.minimal.args.toSlice(alloc);
    const code = cli.run(alloc, init.io, argv, init.environ_map) catch |err| {
        var buf: [512]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "panic: {s}\n", .{@errorName(err)}) catch "panic\n";
        std.Io.File.stderr().writeStreamingAll(init.io, msg) catch {};
        std.process.exit(2);
    };
    if (code != 0) std.process.exit(code);
}
