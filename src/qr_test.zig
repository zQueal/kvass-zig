//! Test entry point for the QR module. Running
//!   zig test src/qr_test.zig
//! also runs the inline tests declared in qr.zig.

test {
    _ = @import("qr.zig");
}
