// Public entry point for the `octoii_net` Zig SDK.
// See `README.md` and `rfcs/` (distributed with the package) for usage,
// ownership/concurrency rules, error semantics, and retryability contracts.

// --- Core stable API (Endpoint -> Connection -> Stream, default zero-allocator) ---
pub const PeerId = identity.PeerId;
pub const Identity = identity.Identity;
pub const AddressCandidate = identity.AddressCandidate;
pub const CandidateOrigin = identity.CandidateOrigin;
pub const PeerAddress = peer_address.PeerAddress;
pub const DirectEndpoint = peer_address.DirectEndpoint;
pub const RelayHint = peer_address.RelayHint;

pub const Limits = budget.Limits;
pub const BudgetSnapshot = budget.BudgetSnapshot;
pub const StreamClass = budget.StreamClass;

pub const Runtime = endpoint.Runtime;
pub const Config = endpoint.Config;
pub const CancelToken = endpoint.CancelToken;
pub const AdmissionDecision = endpoint.AdmissionDecision;
pub const AdmissionFn = endpoint.AdmissionFn;
pub const ConnectionHandlerFn = endpoint.ConnectionHandlerFn;
pub const ProtocolConfig = endpoint.ProtocolConfig;
pub const ConnectOptions = endpoint.ConnectOptions;
pub const StreamOptions = endpoint.StreamOptions;
pub const IoOptions = endpoint.IoOptions;

pub const Endpoint = endpoint.Endpoint;
pub const Connection = endpoint.Connection;
pub const Stream = endpoint.Stream;

pub const InitError = endpoint.InitError;
pub const ConnectError = endpoint.ConnectError;
pub const AcceptError = endpoint.AcceptError;
pub const StreamOpenError = endpoint.StreamOpenError;
pub const StreamAcceptError = endpoint.StreamAcceptError;
pub const StreamReadError = endpoint.StreamReadError;
pub const StreamWriteError = endpoint.StreamWriteError;

// --- Experimental public APIs (RFC 0002 / ADR 0002: Relay, path switching, opt-in ICE) ---
pub const RelayStatus = @import("recovery.zig").Status;
pub const ReconnectPolicy = @import("recovery.zig").Policy;
pub const RelayProtocol = relay_client.Protocol;
pub const RelayRole = relay_client.Role;
pub const RelayConfig = relay_client.Config;
pub const RelayBinding = endpoint.RelayBinding;
pub const RelayPeer = endpoint.RelayPeer;
pub const IceConfig = endpoint.IceConfig;
pub const IceLoopbackFamily = endpoint.IceLoopbackFamily;
pub const IcePrefix = endpoint.IcePrefix;
pub const IceStunConfig = endpoint.IceStunConfig;
pub const AutoPathConfig = @import("adaptive.zig").Config;
pub const PathStatus = @import("path.zig").Status;
pub const PathKind = @import("path.zig").Kind;

// --- Legacy submodule re-exports (retained for backward compatibility) ---
pub const peer_address = @import("peer_address.zig");
pub const relay_client = @import("relay_client.zig");
pub const identity = @import("identity.zig");
pub const budget = @import("budget.zig");
pub const openssl = @import("openssl.zig");
pub const endpoint = @import("endpoint.zig");

test {
    _ = @import("path.zig");
    _ = @import("wake.zig");
    _ = @import("ice_control.zig");
    _ = @import("ice_packets.zig");
    @import("std").testing.refAllDecls(@This());
}
