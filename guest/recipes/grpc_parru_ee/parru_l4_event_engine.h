#ifndef PARRU_L4_EVENT_ENGINE_H
#define PARRU_L4_EVENT_ENGINE_H

#include <grpc/event_engine/event_engine.h>
#include <grpc/event_engine/memory_allocator.h>
#include <grpc/event_engine/slice_buffer.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace grpc_event_engine::experimental {

/// Non-POSIX cooperative EventEngine for Parru Wasm64 (`GuestGrpcCore` mode).
///
/// - Zero POSIX sockets, zero epoll/kqueue/poll, zero c-ares, zero pthreads.
/// - Supports real in-sandbox memory-pipe loopback endpoints for `grpc.server()`
///   and client channels (including full BoringSSL TLS handshake over memory pipes).
/// - Supports capability-checked host-brokered authorization (`l4.grpc-guest-authorize`).
/// - Cooperative FIFO/deadline task scheduler pumped deterministically on every
///   read/write/wait boundary and exposed via `parru_l4_grpc_pump()`.
class ParruL4EventEngine final : public EventEngine {
 public:
  ParruL4EventEngine();
  ~ParruL4EventEngine() override;

  bool IsWorkerThread() override;

  absl::StatusOr<std::unique_ptr<DNSResolver>> GetDNSResolver(
      const DNSResolver::ResolverOptions& options) override;

  void Run(Closure* closure) override;
  void Run(absl::AnyInvocable<void()> closure) override;

  TaskHandle RunAfter(Duration when, Closure* closure) override;
  TaskHandle RunAfter(Duration when, absl::AnyInvocable<void()> closure) override;
  bool Cancel(TaskHandle handle) override;

  absl::StatusOr<std::unique_ptr<Listener>> CreateListener(
      Listener::AcceptCallback on_accept,
      absl::AnyInvocable<void(absl::Status)> on_shutdown,
      const EndpointConfig& config,
      std::unique_ptr<MemoryAllocatorFactory> memory_allocator_factory) override;

  ConnectionHandle Connect(OnConnectCallback on_connect,
                           const ResolvedAddress& addr,
                           const EndpointConfig& args,
                           MemoryAllocator memory_allocator,
                           Duration timeout) override;
  bool CancelConnect(ConnectionHandle handle) override;

  /// Pump ready cooperative tasks and expired timers (non-blocking).
  /// Returns number of callbacks executed.
  static size_t PumpOnce();

  /// Register a host capability check hook (wired to `l4.grpc-guest-authorize`).
  /// Returns 0 if allowed, non-zero if denied by session policy.
  using AuthorizeFn = int32_t (*)(const char* authority, size_t authority_len, int32_t use_tls);
  static void SetAuthorizeHook(AuthorizeFn fn);
};

std::shared_ptr<EventEngine> MakeParruL4EventEngine();

}  // namespace grpc_event_engine::experimental

extern "C" {
/// Cooperative pump entrypoint callable from Python / Cython glue.
size_t parru_l4_grpc_pump_once(void);
}

#endif  // PARRU_L4_EVENT_ENGINE_H
