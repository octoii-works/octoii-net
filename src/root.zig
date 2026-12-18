// Public entry point for the `octoii_net` Zig SDK.
// See `README.md` and `rfcs/` (distributed with the package) for usage,
// ownership/concurrency rules, error semantics, and migration contracts.

const peer_address = @import("peer_address.zig");
const relay_client = @import("transport/relay_client.zig");
const identity = @import("identity.zig");
const budget = @import("runtime/budget.zig");
const endpoint = @import("endpoint.zig");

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
pub const AdmissionInfo = endpoint.AdmissionInfo;
pub const AdmissionFn = endpoint.AdmissionFn;
pub const ConnectionOrigin = endpoint.ConnectionOrigin;
pub const AllowedOrigin = endpoint.AllowedOrigin;
pub const DirectPairingWindowOptions = endpoint.DirectPairingWindowOptions;
pub const DirectPairingWindowOpened = endpoint.DirectPairingWindowOpened;
pub const ConnectionHandlerFn = endpoint.ConnectionHandlerFn;
pub const ProtocolConfig = endpoint.ProtocolConfig;
pub const ConnectOptions = endpoint.ConnectOptions;
pub const StreamOptions = endpoint.StreamOptions;
pub const IoOptions = endpoint.IoOptions;
pub const AsyncConnectOptions = endpoint.AsyncConnectOptions;
pub const AsyncConnectAddressOptions = endpoint.AsyncConnectAddressOptions;

pub const Endpoint = endpoint.Endpoint;
pub const Connection = endpoint.Connection;
pub const Stream = endpoint.Stream;
pub const OpId = endpoint.OpId;
pub const HostWaker = endpoint.HostWaker;
pub const DrainResult = endpoint.DrainResult;
pub const EventBuffer = endpoint.EventBuffer;
pub const EndpointEvent = endpoint.EndpointEvent;
pub const ConnectionWatchEvent = endpoint.ConnectionWatchEvent;
pub const StreamWatchEvent = endpoint.StreamWatchEvent;
pub const OpResult = endpoint.OpResult;
pub const SubmitError = endpoint.SubmitError;
pub const ConnectionProbeOptions = endpoint.ConnectionProbeOptions;
pub const ConnectionProbeOutcome = endpoint.ConnectionProbeOutcome;
pub const ConnectionProbeResult = endpoint.ConnectionProbeResult;
pub const SubmitProbeError = endpoint.SubmitProbeError;

pub const InitError = endpoint.InitError;
pub const ConnectError = endpoint.ConnectError;
pub const AcceptError = endpoint.AcceptError;
pub const StreamOpenError = endpoint.StreamOpenError;
pub const StreamAcceptError = endpoint.StreamAcceptError;
pub const StreamReadError = endpoint.StreamReadError;
pub const StreamWriteError = endpoint.StreamWriteError;

// --- Experimental public APIs (Relay, path switching, opt-in ICE) ---
pub const RelayStatus = @import("routing/recovery.zig").Status;
pub const ManagedContactStatus = endpoint.ManagedContactStatus;
pub const RelayContactFailure = endpoint.RelayContactFailure;
pub const RelayContactsSyncResult = endpoint.RelayContactsSyncResult;
pub const RelayInviteOptions = endpoint.RelayInviteOptions;
pub const RelayInviteOpened = endpoint.RelayInviteOpened;
pub const AsyncRelayOpOptions = endpoint.AsyncRelayOpOptions;
pub const ReconnectPolicy = @import("routing/recovery.zig").Policy;
pub const RelayRole = relay_client.Role;
pub const RelayBackend = relay_client.Backend;
pub const RelayConfig = relay_client.Config;
pub const RelayBinding = endpoint.RelayBinding;
pub const RelayPeer = endpoint.RelayPeer;
pub const PathPolicy = endpoint.PathPolicy;
pub const IceConfig = endpoint.IceConfig;
pub const IceLoopbackFamily = endpoint.IceLoopbackFamily;
pub const IcePrefix = endpoint.IcePrefix;
pub const IceStunConfig = endpoint.IceStunConfig;
pub const AutoPathConfig = @import("routing/adaptive.zig").Config;
pub const PathStatus = @import("routing/path.zig").Status;
pub const PathKind = @import("routing/path.zig").Kind;

// --- Explicitly unstable Reactor diagnostics namespace ---
pub const unstable_diagnostics = endpoint.unstable_diagnostics;

test {
    _ = @import("identity.zig");
    _ = @import("peer_address.zig");
    _ = @import("runtime/wake.zig");
    _ = @import("runtime/sync.zig");
    _ = @import("runtime/cmd.zig");
    _ = @import("runtime/async_ops.zig");
    _ = @import("runtime/budget.zig");
    _ = @import("runtime/reactor.zig");
    _ = @import("transport/openssl.zig");
    _ = @import("transport/net_if.zig");
    _ = @import("transport/ws.zig");
    _ = @import("transport/relay_control.zig");
    _ = @import("transport/cloudflare_auth.zig");
    _ = @import("transport/relay_client.zig");
    _ = @import("routing/path.zig");
    _ = @import("routing/path_policy.zig");
    _ = @import("routing/path_decision.zig");
    _ = @import("routing/probe.zig");
    _ = @import("routing/direct_probe.zig");
    _ = @import("routing/adaptive.zig");
    _ = @import("routing/liveness.zig");
    _ = @import("routing/recovery.zig");
    _ = @import("routing/contact_sync.zig");
    _ = @import("routing/invite_window.zig");
    _ = @import("routing/dial_machine.zig");
    _ = @import("routing/admission_policy.zig");
    _ = @import("ice/agent.zig");
    _ = @import("ice/control.zig");
    _ = @import("ice/packets.zig");
    _ = @import("core/stream.zig");
    _ = @import("core/relay_session.zig");
    _ = @import("core/internal_tests.zig");
    _ = @import("sim/engine.zig");
    _ = @import("sim/recovery_sim.zig");
    _ = @import("sim/capacity_sim.zig");
    _ = @import("sim/dial_sim.zig");
    _ = @import("sim/admission_probe_sim.zig");
    _ = @import("sim/contact_sync_sim.zig");
    @import("std").testing.refAllDecls(@This());
}
