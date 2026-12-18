// Internal prototype module barrel for `exp-direct-probe-proto` ONLY.
// NOT exported from `src/root.zig` (public API remains unfrozen and unchanged).
pub const Identity = @import("identity.zig").Identity;
pub const openssl = @import("transport/openssl.zig");
pub const probe = @import("routing/probe.zig");
pub const direct_probe = @import("routing/direct_probe.zig");
pub const budget = @import("runtime/budget.zig");
