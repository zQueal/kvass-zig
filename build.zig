const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sqlite_dir = "vendor/sqlite/sqlite-amalgamation-3490100";
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("src/c_all.h"),
        .target = target,
        .optimize = optimize,
    });
    translate_c.addIncludePath(b.path(sqlite_dir));

    const kvass = b.addExecutable(.{
        .name = "kvass",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "c", .module = translate_c.createModule() },
            },
        }),
    });
    kvass.root_module.addCSourceFile(.{
        .file = b.path(sqlite_dir ++ "/sqlite3.c"),
        .flags = &.{
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-DSQLITE_DQS=0",
        },
    });
    b.installArtifact(kvass);

    const run = b.addRunArtifact(kvass);
    if (b.args) |args| run.addArgs(args);
    b.step("run", "Run kvass").dependOn(&run.step);

    const test_exe = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{
                .{ .name = "c", .module = translate_c.createModule() },
            },
        }),
    });
    test_exe.root_module.addCSourceFile(.{
        .file = b.path(sqlite_dir ++ "/sqlite3.c"),
        .flags = &.{
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-DSQLITE_DQS=0",
        },
    });
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(test_exe).step);
}
