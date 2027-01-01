#include "parru_l4_event_engine.h"

#include <absl/status/status.h>
#include <absl/status/statusor.h>
#include <absl/strings/str_cat.h>
#include <absl/time/clock.h>
#include <grpc/event_engine/slice.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <parru_l4.h>

namespace grpc_event_engine::experimental {
namespace {

using Clock = std::chrono::steady_clock;

ParruL4EventEngine::AuthorizeFn g_authorize_hook = nullptr;

struct ScheduledTask {
  int64_t id = 0;
  Clock::time_point due;
  bool cancelled = false;
  EventEngine::Closure* closure = nullptr;
  absl::AnyInvocable<void()> fn;
};

struct SchedulerState {
  int64_t next_task_id = 1;
  std::deque<ScheduledTask> immediate;
  std::vector<ScheduledTask> timers;
  bool pumping = false;
};

SchedulerState& GetScheduler() {
  static SchedulerState state;
  return state;
}

uint16_t ExtractPort(const EventEngine::ResolvedAddress& addr) {
  if (addr.size() < sizeof(sockaddr_in)) return 0;
  const auto* sa = addr.address();
  if (sa->sa_family == AF_INET) {
    sockaddr_in sin{};
    std::memcpy(&sin, sa, sizeof(sin));
    return ntohs(sin.sin_port);
  }
  if (sa->sa_family == AF_INET6 && addr.size() >= sizeof(sockaddr_in6)) {
    sockaddr_in6 sin6{};
    std::memcpy(&sin6, sa, sizeof(sin6));
    return ntohs(sin6.sin6_port);
  }
  return 0;
}

EventEngine::ResolvedAddress MakeLoopbackAddr(uint16_t port) {
  sockaddr_in sin{};
  sin.sin_family = AF_INET;
  sin.sin_port = htons(port);
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  return EventEngine::ResolvedAddress(reinterpret_cast<const sockaddr*>(&sin),
                                      static_cast<socklen_t>(sizeof(sin)));
}

std::string FormatAuthority(const EventEngine::ResolvedAddress& addr) {
  uint16_t port = ExtractPort(addr);
  if (addr.address()->sa_family == AF_INET6 && addr.size() >= sizeof(sockaddr_in6)) {
    sockaddr_in6 sin6{};
    std::memcpy(&sin6, addr.address(), sizeof(sin6));
    char buf[INET6_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET6, &sin6.sin6_addr, buf, sizeof(buf)) != nullptr) {
      return absl::StrCat("[", buf, "]:", port);
    }
  }
  if (addr.address()->sa_family == AF_INET && addr.size() >= sizeof(sockaddr_in)) {
    sockaddr_in sin{};
    std::memcpy(&sin, addr.address(), sizeof(sin));
    char buf[INET_ADDRSTRLEN] = {};
    if (inet_ntop(AF_INET, &sin.sin_addr, buf, sizeof(buf)) != nullptr) {
      return absl::StrCat(buf, ":", port);
    }
  }
  return absl::StrCat("127.0.0.1:", port);
}

struct PipeHalf {
  std::deque<uint8_t> bytes;
  bool closed = false;
  absl::AnyInvocable<void(absl::Status)> pending_read;
  SliceBuffer* pending_buf = nullptr;
};

struct PipePair {
  PipeHalf a_to_b;
  PipeHalf b_to_a;
};

class MemoryPipeEndpoint final : public EventEngine::Endpoint {
 public:
  MemoryPipeEndpoint(std::shared_ptr<PipePair> pair, bool is_side_a,
                     EventEngine::ResolvedAddress local_addr,
                     EventEngine::ResolvedAddress peer_addr,
                     std::weak_ptr<ParruL4EventEngine> engine)
      : pair_(std::move(pair)),
        is_side_a_(is_side_a),
        local_addr_(local_addr),
        peer_addr_(peer_addr),
        engine_(std::move(engine)) {}

  ~MemoryPipeEndpoint() override {
    PipeHalf& out = is_side_a_ ? pair_->a_to_b : pair_->b_to_a;
    PipeHalf& in = is_side_a_ ? pair_->b_to_a : pair_->a_to_b;
    out.closed = true;
    in.closed = true;
    if (out.pending_read) {
      auto cb = std::move(out.pending_read);
      out.pending_buf = nullptr;
      EnqueueOrCall(std::move(cb), absl::CancelledError("peer endpoint closed"));
    }
    if (in.pending_read) {
      auto cb = std::move(in.pending_read);
      in.pending_buf = nullptr;
      EnqueueOrCall(std::move(cb), absl::CancelledError("endpoint closed"));
    }
  }

  bool Read(absl::AnyInvocable<void(absl::Status)> on_read,
            SliceBuffer* buffer, ReadArgs args) override {
    (void)args;
    PipeHalf& in = is_side_a_ ? pair_->b_to_a : pair_->a_to_b;
    if (!in.bytes.empty()) {
      DrainIntoSliceBuffer(in, buffer);
      return true;
    }
    if (in.closed) {
      EnqueueOrCall(std::move(on_read), absl::UnavailableError("pipe EOF"));
      return false;
    }
    in.pending_read = std::move(on_read);
    in.pending_buf = buffer;
    return false;
  }

  bool Write(absl::AnyInvocable<void(absl::Status)> on_writable,
             SliceBuffer* data, WriteArgs args) override {
    (void)args;
    PipeHalf& out = is_side_a_ ? pair_->a_to_b : pair_->b_to_a;
    if (out.closed) {
      EnqueueOrCall(std::move(on_writable), absl::UnavailableError("peer closed"));
      return false;
    }
    for (size_t i = 0; i < data->Count(); ++i) {
      const Slice& s = data->RefSlice(i);
      const uint8_t* p = reinterpret_cast<const uint8_t*>(s.data());
      out.bytes.insert(out.bytes.end(), p, p + s.size());
    }
    data->Clear();
    if (out.pending_read && out.pending_buf != nullptr) {
      DrainIntoSliceBuffer(out, out.pending_buf);
      auto cb = std::move(out.pending_read);
      out.pending_buf = nullptr;
      EnqueueOrCall(std::move(cb), absl::OkStatus());
    }
    return true;
  }

  const EventEngine::ResolvedAddress& GetPeerAddress() const override { return peer_addr_; }
  const EventEngine::ResolvedAddress& GetLocalAddress() const override { return local_addr_; }
  std::shared_ptr<TelemetryInfo> GetTelemetryInfo() const override { return nullptr; }

 private:
  static void DrainIntoSliceBuffer(PipeHalf& half, SliceBuffer* buf) {
    if (half.bytes.empty() || buf == nullptr) return;
    std::string chunk(half.bytes.begin(), half.bytes.end());
    half.bytes.clear();
    buf->Append(Slice::FromCopiedBuffer(chunk.data(), chunk.size()));
  }

  void EnqueueOrCall(absl::AnyInvocable<void(absl::Status)> cb, absl::Status st) {
    if (auto eng = engine_.lock()) {
      eng->Run([c = std::move(cb), s = std::move(st)]() mutable { c(std::move(s)); });
    } else {
      cb(std::move(st));
    }
  }

  std::shared_ptr<PipePair> pair_;
  bool is_side_a_;
  EventEngine::ResolvedAddress local_addr_;
  EventEngine::ResolvedAddress peer_addr_;
  std::weak_ptr<ParruL4EventEngine> engine_;
};

class LoopbackListener;

struct ListenerRegistry {
  uint16_t next_ephemeral = 40000;
  std::map<uint16_t, LoopbackListener*> by_port;
};

ListenerRegistry& GetListeners() {
  static ListenerRegistry reg;
  return reg;
}

class LoopbackListener final : public EventEngine::Listener {
 public:
  LoopbackListener(AcceptCallback on_accept,
                   absl::AnyInvocable<void(absl::Status)> on_shutdown,
                   std::unique_ptr<MemoryAllocatorFactory> alloc_factory,
                   std::weak_ptr<ParruL4EventEngine> engine)
      : on_accept_(std::move(on_accept)),
        on_shutdown_(std::move(on_shutdown)),
        alloc_factory_(std::move(alloc_factory)),
        engine_(std::move(engine)) {}

  ~LoopbackListener() override {
    for (uint16_t p : ports_) {
      auto it = GetListeners().by_port.find(p);
      if (it != GetListeners().by_port.end() && it->second == this) {
        GetListeners().by_port.erase(it);
      }
    }
    if (on_shutdown_) {
      on_shutdown_(absl::OkStatus());
    }
  }

  absl::StatusOr<int> Bind(const EventEngine::ResolvedAddress& addr) override {
    uint16_t port = ExtractPort(addr);
    auto& reg = GetListeners();
    if (port == 0) {
      while (reg.by_port.count(reg.next_ephemeral) != 0) {
        reg.next_ephemeral = reg.next_ephemeral >= 60000 ? 40000 : (reg.next_ephemeral + 1);
      }
      port = reg.next_ephemeral++;
    }
    if (reg.by_port.count(port) != 0) {
      return absl::AlreadyExistsError(absl::StrCat("loopback port already bound: ", port));
    }
    reg.by_port[port] = this;
    ports_.push_back(port);
    return static_cast<int>(port);
  }

  absl::Status Start() override {
    started_ = true;
    return absl::OkStatus();
  }

  bool AcceptPair(std::shared_ptr<PipePair> pair,
                  const EventEngine::ResolvedAddress& server_addr,
                  const EventEngine::ResolvedAddress& client_addr) {
    if (!started_ || !on_accept_) return false;
    auto ep = std::make_unique<MemoryPipeEndpoint>(
        std::move(pair), /*is_side_a=*/false, server_addr, client_addr, engine_);
    MemoryAllocator alloc = alloc_factory_
                                ? alloc_factory_->CreateMemoryAllocator("parru-l4-ep")
                                : MemoryAllocator();
    if (auto eng = engine_.lock()) {
      eng->Run([this, e = std::move(ep), a = std::move(alloc)]() mutable {
        on_accept_(std::move(e), std::move(a));
      });
    } else {
      on_accept_(std::move(ep), std::move(alloc));
    }
    return true;
  }

 private:
  AcceptCallback on_accept_;
  absl::AnyInvocable<void(absl::Status)> on_shutdown_;
  std::unique_ptr<MemoryAllocatorFactory> alloc_factory_;
  std::weak_ptr<ParruL4EventEngine> engine_;
  std::vector<uint16_t> ports_;
  bool started_ = false;
};

class CapabilityDNSResolver final : public EventEngine::DNSResolver {
 public:
  void LookupHostname(LookupHostnameCallback on_resolve,
                      absl::string_view name,
                      absl::string_view default_port) override {
    uint16_t port = 443;
    if (!default_port.empty()) {
      int parsed = std::atoi(std::string(default_port).c_str());
      if (parsed > 0 && parsed <= 65535) port = static_cast<uint16_t>(parsed);
    }
    absl::string_view host = name;
    absl::string_view inline_port;
    if (!host.empty() && host.front() == '[') {
      size_t close = host.find(']');
      if (close != absl::string_view::npos) {
        if (close + 1 < host.size() && host[close + 1] == ':') {
          inline_port = host.substr(close + 2);
        }
        host = host.substr(1, close - 1);
      }
    } else {
      size_t colon = host.rfind(':');
      if (colon != absl::string_view::npos && host.find(':') == colon) {
        inline_port = host.substr(colon + 1);
        host = host.substr(0, colon);
      }
    }
    if (!inline_port.empty()) {
      int parsed = std::atoi(std::string(inline_port).c_str());
      if (parsed > 0 && parsed <= 65535) port = static_cast<uint16_t>(parsed);
    }
    // Loopback resolution is permitted strictly inside the sandbox memory-pipe fabric.
    if (host == "localhost" || host == "127.0.0.1" || host == "::1" ||
        host == "loopback.parru") {
      on_resolve(std::vector<EventEngine::ResolvedAddress>{MakeLoopbackAddr(port)});
      return;
    }
    // External DNS is denied in guest space (no guest POSIX DNS/UDP sockets).
    on_resolve(absl::PermissionDeniedError(
        absl::StrCat("guest DNS disabled in non-POSIX L4 sandbox for host: ", name)));
  }

  void LookupSRV(LookupSRVCallback on_resolve, absl::string_view name) override {
    on_resolve(absl::UnimplementedError(
        absl::StrCat("guest SRV lookup disabled in L4 sandbox: ", name)));
  }

  void LookupTXT(LookupTXTCallback on_resolve, absl::string_view name) override {
    on_resolve(absl::UnimplementedError(
        absl::StrCat("guest TXT lookup disabled in L4 sandbox: ", name)));
  }
};

}  // namespace

ParruL4EventEngine::ParruL4EventEngine() = default;
ParruL4EventEngine::~ParruL4EventEngine() = default;

void ParruL4EventEngine::SetAuthorizeHook(AuthorizeFn fn) {
  g_authorize_hook = fn;
}

bool ParruL4EventEngine::IsWorkerThread() {
  // Single cooperative execution thread inside Wasm64 sandbox.
  return true;
}

absl::StatusOr<std::unique_ptr<EventEngine::DNSResolver>>
ParruL4EventEngine::GetDNSResolver(const DNSResolver::ResolverOptions& options) {
  if (!options.dns_server.empty()) {
    return absl::PermissionDeniedError("custom guest DNS server disallowed in L4 sandbox");
  }
  return std::make_unique<CapabilityDNSResolver>();
}

void ParruL4EventEngine::Run(Closure* closure) {
  if (closure == nullptr) return;
  auto& sched = GetScheduler();
  ScheduledTask t;
  t.id = sched.next_task_id++;
  t.due = Clock::now();
  t.closure = closure;
  sched.immediate.push_back(std::move(t));
}

void ParruL4EventEngine::Run(absl::AnyInvocable<void()> closure) {
  auto& sched = GetScheduler();
  ScheduledTask t;
  t.id = sched.next_task_id++;
  t.due = Clock::now();
  t.fn = std::move(closure);
  sched.immediate.push_back(std::move(t));
}

EventEngine::TaskHandle ParruL4EventEngine::RunAfter(Duration when, Closure* closure) {
  if (closure == nullptr) return TaskHandle::kInvalid;
  auto& sched = GetScheduler();
  ScheduledTask t;
  t.id = sched.next_task_id++;
  t.due = Clock::now() + when;
  t.closure = closure;
  int64_t id = t.id;
  sched.timers.push_back(std::move(t));
  return TaskHandle{id, 0};
}

EventEngine::TaskHandle ParruL4EventEngine::RunAfter(
    Duration when, absl::AnyInvocable<void()> closure) {
  auto& sched = GetScheduler();
  ScheduledTask t;
  t.id = sched.next_task_id++;
  t.due = Clock::now() + when;
  t.fn = std::move(closure);
  int64_t id = t.id;
  sched.timers.push_back(std::move(t));
  return TaskHandle{id, 0};
}

bool ParruL4EventEngine::Cancel(TaskHandle handle) {
  auto& sched = GetScheduler();
  for (auto& t : sched.timers) {
    if (t.id == handle.keys[0] && !t.cancelled) {
      t.cancelled = true;
      t.closure = nullptr;
      t.fn = nullptr;
      return true;
    }
  }
  return false;
}

absl::StatusOr<std::unique_ptr<EventEngine::Listener>>
ParruL4EventEngine::CreateListener(
    Listener::AcceptCallback on_accept,
    absl::AnyInvocable<void(absl::Status)> on_shutdown,
    const EndpointConfig& config,
    std::unique_ptr<MemoryAllocatorFactory> memory_allocator_factory) {
  (void)config;
  auto self = std::static_pointer_cast<ParruL4EventEngine>(MakeParruL4EventEngine());
  return std::make_unique<LoopbackListener>(
      std::move(on_accept), std::move(on_shutdown), std::move(memory_allocator_factory), self);
}

EventEngine::ConnectionHandle ParruL4EventEngine::Connect(
    OnConnectCallback on_connect,
    const ResolvedAddress& addr,
    const EndpointConfig& args,
    MemoryAllocator memory_allocator,
    Duration timeout) {
  (void)args;
  (void)memory_allocator;
  (void)timeout;
  uint16_t port = ExtractPort(addr);
  std::string authority = FormatAuthority(addr);

  bool use_tls_bool =
      args.GetVoidPointer("grpc.internal.security_connector") != nullptr ||
      args.GetString("grpc.ssl_target_name_override").has_value();
  int32_t use_tls = use_tls_bool ? 1 : 0;

  // Enforce host capability policy if registered (`l4.grpc-guest-authorize`).
  if (g_authorize_hook != nullptr) {
    bool allowed = g_authorize_hook(authority.data(), authority.size(), use_tls) == 0;
    if (!allowed && (authority.rfind("127.0.0.1:", 0) == 0 ||
                     authority.rfind("[::1]:", 0) == 0)) {
      std::string alt = absl::StrCat("localhost:", port);
      allowed = g_authorize_hook(alt.data(), alt.size(), use_tls) == 0;
    }
    if (!allowed) {
      Run([cb = std::move(on_connect), authority]() mutable {
        cb(absl::PermissionDeniedError(
            absl::StrCat("gRPC GuestGrpcCore connect denied by session policy: ", authority)));
      });
      return ConnectionHandle::kInvalid;
    }
  }

  auto it = GetListeners().by_port.find(port);
  if (it != GetListeners().by_port.end()) {
    auto pair = std::make_shared<PipePair>();
    ResolvedAddress client_addr = MakeLoopbackAddr(0);
    ResolvedAddress server_addr = MakeLoopbackAddr(port);
    if (it->second->AcceptPair(pair, server_addr, client_addr)) {
      auto self = std::static_pointer_cast<ParruL4EventEngine>(MakeParruL4EventEngine());
      auto client_ep = std::make_unique<MemoryPipeEndpoint>(
          std::move(pair), /*is_side_a=*/true, client_addr, server_addr, self);
      Run([cb = std::move(on_connect), ep = std::move(client_ep)]() mutable {
        cb(std::move(ep));
      });
      return ConnectionHandle::kInvalid;
    }
  }

  Run([cb = std::move(on_connect), authority]() mutable {
    cb(absl::UnavailableError(
        absl::StrCat("no in-sandbox L4 loopback listener for ", authority)));
  });
  return ConnectionHandle::kInvalid;
}

bool ParruL4EventEngine::CancelConnect(ConnectionHandle handle) {
  (void)handle;
  return false;
}

size_t ParruL4EventEngine::PumpOnce() {
  auto& sched = GetScheduler();
  if (sched.pumping) return 0;
  sched.pumping = true;
  size_t ran = 0;

  auto now = Clock::now();
  std::vector<ScheduledTask> due_tasks;
  while (!sched.immediate.empty()) {
    due_tasks.push_back(std::move(sched.immediate.front()));
    sched.immediate.pop_front();
  }
  auto it = sched.timers.begin();
  while (it != sched.timers.end()) {
    if (it->cancelled) {
      it = sched.timers.erase(it);
    } else if (it->due <= now) {
      due_tasks.push_back(std::move(*it));
      it = sched.timers.erase(it);
    } else {
      ++it;
    }
  }

  for (auto& t : due_tasks) {
    if (t.cancelled) continue;
    ++ran;
    if (t.closure != nullptr) {
      t.closure->Run();
    } else if (t.fn) {
      t.fn();
    }
  }
  sched.pumping = false;
  return ran;
}

extern "C" int32_t parru_l4_grpc_authorize_hook(
    const char* authority, size_t authority_len, int32_t use_tls);

std::shared_ptr<EventEngine> MakeParruL4EventEngine() {
  static auto singleton = []() {
    ParruL4EventEngine::SetAuthorizeHook(parru_l4_grpc_authorize_hook);
    return std::make_shared<ParruL4EventEngine>();
  }();
  return singleton;
}

}  // namespace grpc_event_engine::experimental

extern "C" size_t parru_l4_grpc_pump_once(void) {
  return grpc_event_engine::experimental::ParruL4EventEngine::PumpOnce();
}
