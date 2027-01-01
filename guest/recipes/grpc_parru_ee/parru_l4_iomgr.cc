// Non-POSIX cooperative GPR + IOMGR + BoringSSL entropy glue for Parru Wasm64.
//
// Zero POSIX sockets, zero epoll/kqueue/poll, zero c-ares, zero pthreads.
// All synchronization is cooperative on the single Wasm64 execution thread and
// pumps ParruL4EventEngine + ExecCtx + generic timers + optional idle server hook.

#include <grpc/support/alloc.h>
#include <grpc/support/cpu.h>
#include <grpc/support/log.h>
#include <grpc/support/port_platform.h>
#include <grpc/support/string_util.h>
#include <grpc/support/sync.h>
#include <grpc/support/thd_id.h>
#include <grpc/support/time.h>

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <parru_l4.h>
#include <time.h>

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "absl/functional/function_ref.h"
#include "absl/status/status.h"
#include "absl/strings/string_view.h"

#include "src/core/lib/iomgr/closure.h"
#include "src/core/lib/iomgr/endpoint.h"
#include "src/core/lib/iomgr/error.h"
#include "src/core/lib/iomgr/event_engine_shims/endpoint.h"
#include "src/core/lib/iomgr/event_engine_shims/tcp_client.h"
#include "src/core/lib/iomgr/exec_ctx.h"
#include "src/core/lib/iomgr/iomgr_internal.h"
#include "src/core/lib/iomgr/pollset.h"
#include "src/core/lib/iomgr/pollset_set.h"
#include "src/core/lib/iomgr/tcp_client.h"
#include "src/core/lib/iomgr/tcp_server.h"
#include "src/core/lib/iomgr/timer.h"
#include "src/core/lib/iomgr/timer_manager.h"
#include "src/core/lib/event_engine/default_event_engine.h"
#include "src/core/lib/event_engine/resolved_address_internal.h"
#include "src/core/lib/resource_quota/memory_quota.h"
#include "src/core/lib/resource_quota/resource_quota.h"
#include "src/core/util/directory_reader.h"
#include "src/core/util/env.h"
#include "src/core/util/stat.h"
#include "src/core/util/thd.h"
#include "src/core/util/time_precise.h"
#include "src/core/util/tmpfile.h"

#include "parru_l4_event_engine.h"

extern "C" void parru_l4_grpc_invoke_idle_hook(void) __attribute__((weak));

// ---------------------------------------------------------------------------
// Cooperative pump helper
// ---------------------------------------------------------------------------

namespace {

inline gpr_timespec gpr_from_ns_clock(uint64_t ns, gpr_clock_type type) {
  gpr_timespec out;
  out.tv_sec = static_cast<int64_t>(ns / 1000000000ULL);
  out.tv_nsec = static_cast<int32_t>(ns % 1000000000ULL);
  out.clock_type = type;
  return out;
}

inline uint64_t now_mono_ns() {
  uint64_t ns = parru_l4_monotonic_ns();
  // Match gRPC posix/time.cc offset to avoid tiny-timestamp edge cases.
  return ns + 5000000000ULL;
}

inline void pump_cooperative_tick(bool allow_idle_hook) {
  size_t ran = parru_l4_grpc_pump_once();
  if (grpc_core::ExecCtx::Get() != nullptr) {
    grpc_core::ExecCtx::Get()->Flush();
  }
  grpc_timer_check(nullptr);
  if (grpc_core::ExecCtx::Get() != nullptr) {
    grpc_core::ExecCtx::Get()->Flush();
  }
  if (allow_idle_hook && ran == 0 && parru_l4_grpc_invoke_idle_hook != nullptr) {
    parru_l4_grpc_invoke_idle_hook();
    parru_l4_grpc_pump_once();
    if (grpc_core::ExecCtx::Get() != nullptr) {
      grpc_core::ExecCtx::Get()->Flush();
    }
  }
}

inline bool past_deadline(gpr_timespec abs_deadline) {
  if (gpr_time_cmp(abs_deadline, gpr_inf_future(abs_deadline.clock_type)) >= 0) {
    return false;
  }
  gpr_timespec now = gpr_now(abs_deadline.clock_type == GPR_TIMESPAN
                                 ? GPR_CLOCK_MONOTONIC
                                 : abs_deadline.clock_type);
  return gpr_time_cmp(now, abs_deadline) >= 0;
}

}  // namespace

// ---------------------------------------------------------------------------
// GPR custom sync (single-threaded cooperative)
// ---------------------------------------------------------------------------

extern "C" {

void gpr_mu_init(gpr_mu* mu) { *mu = 0; }
void gpr_mu_destroy(gpr_mu* mu) { *mu = 0; }
void gpr_mu_lock(gpr_mu* mu) { *mu = 1; }
void gpr_mu_unlock(gpr_mu* mu) { *mu = 0; }
int gpr_mu_trylock(gpr_mu* mu) {
  if (*mu != 0) return 0;
  *mu = 1;
  return 1;
}

void gpr_cv_init(gpr_cv* cv) { *cv = 0; }
void gpr_cv_destroy(gpr_cv* cv) { *cv = 0; }
void gpr_cv_signal(gpr_cv* cv) { (*cv)++; }
void gpr_cv_broadcast(gpr_cv* cv) { (*cv)++; }

int gpr_cv_wait(gpr_cv* cv, gpr_mu* mu, gpr_timespec abs_deadline) {
  int32_t seen = *cv;
  gpr_timespec eff_deadline = abs_deadline;
  if (abs_deadline.clock_type == GPR_TIMESPAN) {
    eff_deadline = gpr_time_add(gpr_now(GPR_CLOCK_MONOTONIC), abs_deadline);
  }
  gpr_mu_unlock(mu);
  // Bounded cooperative spin to prevent deadlocking single-threaded guests.
  const int kMaxTicks = 4096;
  int ticks = 0;
  int timed_out = 0;
  while (*cv == seen) {
    pump_cooperative_tick(/*allow_idle_hook=*/true);
    if (*cv != seen) break;
    if (past_deadline(eff_deadline)) {
      timed_out = 1;
      break;
    }
    if (++ticks >= kMaxTicks) {
      timed_out = 1;
      break;
    }
  }
  gpr_mu_lock(mu);
  return timed_out;
}

void gpr_once_init(gpr_once* once, void (*init_function)(void)) {
  if (*once == 0) {
    *once = 1;
    init_function();
  }
}

// ---------------------------------------------------------------------------
// GPR CPU, thread id, string, time
// ---------------------------------------------------------------------------

unsigned gpr_cpu_num_cores(void) { return 1; }
unsigned gpr_cpu_current_cpu(void) { return 0; }
gpr_thd_id gpr_thd_currentid(void) { return 1; }

int gpr_asprintf(char** strp, const char* format, ...) {
  va_list args;
  char buf[64];
  va_start(args, format);
  int ret = vsnprintf(buf, sizeof(buf), format, args);
  va_end(args);
  if (ret < 0) {
    *strp = nullptr;
    return -1;
  }
  size_t len = static_cast<size_t>(ret) + 1;
  *strp = static_cast<char*>(gpr_malloc(len));
  if (*strp == nullptr) return -1;
  if (len <= sizeof(buf)) {
    memcpy(*strp, buf, len);
    return ret;
  }
  va_start(args, format);
  ret = vsnprintf(*strp, len, format, args);
  va_end(args);
  if (ret >= 0 && static_cast<size_t>(ret) + 1 == len) {
    return ret;
  }
  gpr_free(*strp);
  *strp = nullptr;
  return -1;
}

static gpr_timespec parru_now_impl(gpr_clock_type clock_type) {
  if (clock_type == GPR_CLOCK_REALTIME || clock_type == GPR_CLOCK_PRECISE) {
    return gpr_from_ns_clock(parru_l4_system_now_ns(), clock_type);
  }
  return gpr_from_ns_clock(now_mono_ns(), GPR_CLOCK_MONOTONIC);
}

gpr_timespec (*gpr_now_impl)(gpr_clock_type clock_type) = parru_now_impl;

void gpr_time_init(void) { gpr_precise_clock_init(); }

gpr_timespec gpr_now(gpr_clock_type clock_type) {
  if (clock_type == GPR_TIMESPAN) {
    return gpr_time_0(GPR_TIMESPAN);
  }
  return gpr_now_impl(clock_type);
}

void gpr_sleep_until(gpr_timespec until) {
  gpr_timespec now = gpr_now(until.clock_type);
  if (gpr_time_cmp(now, until) >= 0) return;
  pump_cooperative_tick(/*allow_idle_hook=*/true);
  now = gpr_now(until.clock_type);
  if (gpr_time_cmp(now, until) < 0) {
    gpr_timespec diff = gpr_time_sub(until, now);
    uint64_t ns = static_cast<uint64_t>(diff.tv_sec) * 1000000000ULL +
                  static_cast<uint64_t>(diff.tv_nsec);
    // Cap sleep slice so cooperative loops remain responsive.
    if (ns > 5000000ULL) ns = 5000000ULL;
    parru_l4_sleep_ns(ns);
  }
}

}  // extern "C"

// ---------------------------------------------------------------------------
// BoringSSL entropy source (host CSPRNG via parru_l4_random_u64)
// ---------------------------------------------------------------------------

namespace bssl {
void CRYPTO_sysrand(uint8_t* out, size_t requested) {
  while (requested > 0) {
    uint64_t r = parru_l4_random_u64();
    size_t n = requested < sizeof(r) ? requested : sizeof(r);
    memcpy(out, &r, n);
    out += n;
    requested -= n;
  }
}
void CRYPTO_sysrand_for_seed(uint8_t* out, size_t requested) {
  CRYPTO_sysrand(out, requested);
}
}  // namespace bssl

// ---------------------------------------------------------------------------
// grpc_core platform helpers (env, stat, directory_reader, tmpfile, Thread)
// ---------------------------------------------------------------------------

namespace grpc_core {

std::optional<std::string> GetEnv(const char* name) {
  const char* val = getenv(name);
  if (val == nullptr) return std::nullopt;
  return std::string(val);
}

void SetEnv(const char* name, const char* value) {
  setenv(name, value, 1);
}

void UnsetEnv(const char* name) {
  unsetenv(name);
}

absl::Status GetFileModificationTime(const char* filename, time_t* timestamp) {
  struct stat st;
  if (stat(filename, &st) != 0) {
    return absl::InternalError(strerror(errno));
  }
  *timestamp = st.st_mtime;
  return absl::OkStatus();
}

namespace {
class ParruDirectoryReader final : public DirectoryReader {
 public:
  explicit ParruDirectoryReader(absl::string_view dir) : dir_(dir) {}
  absl::string_view Name() const override { return dir_; }
  absl::Status ForEach(absl::FunctionRef<void(absl::string_view)> cb) override {
    int64_t count = parru_l4_fs_listdir_count(dir_.c_str());
    if (count < 0) return absl::NotFoundError("directory not readable");
    char name_buf[512];
    int32_t is_dir = 0;
    for (int64_t i = 0; i < count; ++i) {
      if (parru_l4_fs_listdir_entry(dir_.c_str(), i, name_buf, sizeof(name_buf), &is_dir) == 0) {
        if (strcmp(name_buf, ".") != 0 && strcmp(name_buf, "..") != 0) {
          cb(name_buf);
        }
      }
    }
    return absl::OkStatus();
  }

 private:
  std::string dir_;
};
}  // namespace

std::unique_ptr<DirectoryReader> MakeDirectoryReader(absl::string_view filename) {
  return std::make_unique<ParruDirectoryReader>(filename);
}

void Thread::Signal(gpr_thd_id, int) {}
void Thread::Kill(gpr_thd_id) {}

namespace {
class CooperativeThreadImpl final : public internal::ThreadInternalsInterface {
 public:
  CooperativeThreadImpl(void (*thd_body)(void*), void* arg)
      : body_(thd_body), arg_(arg) {}
  void Start() override {
    // Non-POSIX Wasm64 has zero OS threads; keep lifecycle valid without spawning.
  }
  void Join() override {}

 private:
  void (*body_)(void*);
  void* arg_;
};
}  // namespace

Thread::Thread(const char* name, void (*thd_body)(void* arg), void* arg,
               bool* success, const Options& options)
    : state_(ALIVE), options_(options) {
  (void)name;
  (void)thd_body;
  (void)arg;
  impl_ = nullptr;
  if (success != nullptr) *success = false;
  state_ = FAILED;
}

}  // namespace grpc_core

FILE* gpr_tmpfile(const char* prefix, char** tmp_filename) {
  if (tmp_filename != nullptr) *tmp_filename = nullptr;
  static uint64_t seq = 0;
  char* path = nullptr;
  gpr_asprintf(&path, "/tmp/%s_%llu", prefix ? prefix : "grpc",
               static_cast<unsigned long long>(++seq));
  if (path == nullptr) return nullptr;
  FILE* fp = fopen(path, "w+");
  if (fp == nullptr) {
    gpr_free(path);
    return nullptr;
  }
  if (tmp_filename != nullptr) {
    *tmp_filename = path;
  } else {
    gpr_free(path);
  }
  return fp;
}

// ---------------------------------------------------------------------------
// Cooperative non-POSIX iomgr, pollset, pollset_set, tcp_client, tcp_server
// ---------------------------------------------------------------------------

namespace {

struct ParruPollset {
  gpr_mu mu;
  int kicked;
  bool shutting_down;
  grpc_closure* shutdown_closure;
};

void parru_pollset_global_init(void) {}
void parru_pollset_global_shutdown(void) {}

void parru_pollset_init(grpc_pollset* pollset, gpr_mu** mu) {
  auto* p = reinterpret_cast<ParruPollset*>(pollset);
  gpr_mu_init(&p->mu);
  p->kicked = 0;
  p->shutting_down = false;
  p->shutdown_closure = nullptr;
  *mu = &p->mu;
}

void parru_pollset_shutdown(grpc_pollset* pollset, grpc_closure* closure) {
  auto* p = reinterpret_cast<ParruPollset*>(pollset);
  p->shutting_down = true;
  p->kicked = 1;
  p->shutdown_closure = closure;
  if (closure != nullptr) {
    grpc_core::ExecCtx::Run(DEBUG_LOCATION, closure, absl::OkStatus());
  }
}

void parru_pollset_destroy(grpc_pollset* pollset) {
  auto* p = reinterpret_cast<ParruPollset*>(pollset);
  gpr_mu_destroy(&p->mu);
}

grpc_error_handle parru_pollset_work(grpc_pollset* pollset,
                                      grpc_pollset_worker** worker,
                                      grpc_core::Timestamp deadline) {
  (void)worker;
  auto* p = reinterpret_cast<ParruPollset*>(pollset);
  if (p->kicked) {
    p->kicked = 0;
    return absl::OkStatus();
  }
  gpr_mu_unlock(&p->mu);
  auto now = grpc_core::Timestamp::Now();
  if (deadline <= now) {
    pump_cooperative_tick(/*allow_idle_hook=*/true);
    gpr_mu_lock(&p->mu);
    p->kicked = 0;
    return absl::OkStatus();
  }
  // Bounded cooperative wait loop pumping EventEngine + ExecCtx + server hook.
  const int kMaxIters = 2048;
  for (int i = 0; i < kMaxIters; ++i) {
    pump_cooperative_tick(/*allow_idle_hook=*/true);
    if (p->kicked || p->shutting_down) break;
    if (grpc_core::Timestamp::Now() >= deadline) break;
  }
  gpr_mu_lock(&p->mu);
  p->kicked = 0;
  return absl::OkStatus();
}

grpc_error_handle parru_pollset_kick(grpc_pollset* pollset,
                                      grpc_pollset_worker* specific_worker) {
  (void)specific_worker;
  auto* p = reinterpret_cast<ParruPollset*>(pollset);
  p->kicked = 1;
  return absl::OkStatus();
}

size_t parru_pollset_size(void) { return sizeof(ParruPollset); }

grpc_pollset_vtable g_parru_pollset_vtable = {
    parru_pollset_global_init,
    parru_pollset_global_shutdown,
    parru_pollset_init,
    parru_pollset_shutdown,
    parru_pollset_destroy,
    parru_pollset_work,
    parru_pollset_kick,
    parru_pollset_size,
};

grpc_pollset_set* parru_ps_create(void) {
  static int dummy = 0;
  return reinterpret_cast<grpc_pollset_set*>(&dummy);
}
void parru_ps_destroy(grpc_pollset_set*) {}
void parru_ps_add_p(grpc_pollset_set*, grpc_pollset*) {}
void parru_ps_del_p(grpc_pollset_set*, grpc_pollset*) {}
void parru_ps_add_ps(grpc_pollset_set*, grpc_pollset_set*) {}
void parru_ps_del_ps(grpc_pollset_set*, grpc_pollset_set*) {}

grpc_pollset_set_vtable g_parru_pollset_set_vtable = {
    parru_ps_create,
    parru_ps_destroy,
    parru_ps_add_p,
    parru_ps_del_p,
    parru_ps_add_ps,
    parru_ps_del_ps,
};

int64_t parru_tcp_connect(
    grpc_closure* on_connect, grpc_endpoint** endpoint,
    grpc_pollset_set* interested_parties,
    const grpc_event_engine::experimental::EndpointConfig& config,
    const grpc_resolved_address* addr, grpc_core::Timestamp deadline) {
  (void)interested_parties;
  return grpc_event_engine::experimental::event_engine_tcp_client_connect(
      on_connect, endpoint, config, addr, deadline);
}

bool parru_tcp_cancel_connect(int64_t connection_handle) {
  return grpc_event_engine::experimental::event_engine_tcp_client_cancel_connect(
      connection_handle);
}

grpc_tcp_client_vtable g_parru_tcp_client_vtable = {
    parru_tcp_connect,
    parru_tcp_cancel_connect,
};

}  // namespace

struct grpc_tcp_server {
  int refs = 1;
  grpc_closure* shutdown_complete = nullptr;
  grpc_tcp_server_cb on_accept_cb = nullptr;
  void* cb_arg = nullptr;
  std::unique_ptr<grpc_event_engine::experimental::EventEngine::Listener> listener;
  std::vector<grpc_closure*> shutdown_starting;
  bool started = false;
  int pre_alloc_fd = -1;
};

namespace {

grpc_error_handle parru_tcp_server_create(
    grpc_closure* shutdown_complete,
    const grpc_event_engine::experimental::EndpointConfig& config,
    grpc_tcp_server_cb on_accept_cb, void* cb_arg, grpc_tcp_server** server) {
  auto* s = new grpc_tcp_server();
  s->shutdown_complete = shutdown_complete;
  s->on_accept_cb = on_accept_cb;
  s->cb_arg = cb_arg;

  auto ee = grpc_event_engine::experimental::MakeParruL4EventEngine();
  auto listener_or = ee->CreateListener(
      [s](std::unique_ptr<grpc_event_engine::experimental::EventEngine::Endpoint> ep,
          grpc_event_engine::experimental::MemoryAllocator) {
        grpc_core::ExecCtx exec_ctx;
        grpc_endpoint* wrapped =
            grpc_event_engine::experimental::grpc_event_engine_endpoint_create(std::move(ep));
        auto* acceptor = static_cast<grpc_tcp_server_acceptor*>(
            gpr_zalloc(sizeof(grpc_tcp_server_acceptor)));
        acceptor->from_server = s;
        acceptor->port_index = 0;
        acceptor->fd_index = 0;
        acceptor->external_connection = false;
        acceptor->listener_fd = -1;
        acceptor->pending_data = nullptr;
        s->refs++;
        s->on_accept_cb(s->cb_arg, wrapped, nullptr, acceptor);
      },
      [s](absl::Status) {
        if (s->shutdown_complete != nullptr) {
          grpc_core::ExecCtx::Run(DEBUG_LOCATION, s->shutdown_complete, absl::OkStatus());
          s->shutdown_complete = nullptr;
        }
      },
      config, nullptr);
  if (!listener_or.ok()) {
    delete s;
    return listener_or.status();
  }
  s->listener = std::move(*listener_or);
  *server = s;
  return absl::OkStatus();
}

void parru_tcp_server_start(grpc_tcp_server* s,
                             const std::vector<grpc_pollset*>*) {
  if (s->listener != nullptr && !s->started) {
    s->started = true;
    (void)s->listener->Start();
  }
}

grpc_error_handle parru_tcp_server_add_port(grpc_tcp_server* s,
                                             const grpc_resolved_address* addr,
                                             int* out_port) {
  if (s->listener == nullptr) {
    return absl::InternalError("listener not initialized");
  }
  auto res = s->listener->Bind(
      grpc_event_engine::experimental::CreateResolvedAddress(*addr));
  if (!res.ok()) return res.status();
  if (out_port != nullptr) *out_port = *res;
  return absl::OkStatus();
}

grpc_core::TcpServerFdHandler* parru_tcp_server_create_fd_handler(grpc_tcp_server*) {
  return nullptr;
}
unsigned parru_tcp_server_port_fd_count(grpc_tcp_server*, unsigned) { return 0; }
int parru_tcp_server_port_fd(grpc_tcp_server*, unsigned, unsigned) { return -1; }

grpc_tcp_server* parru_tcp_server_ref(grpc_tcp_server* s) {
  s->refs++;
  return s;
}

void parru_tcp_server_shutdown_starting_add(grpc_tcp_server* s,
                                               grpc_closure* shutdown_starting) {
  s->shutdown_starting.push_back(shutdown_starting);
}

void parru_tcp_server_unref(grpc_tcp_server* s) {
  if (--s->refs > 0) return;
  for (auto* cl : s->shutdown_starting) {
    grpc_core::ExecCtx::Run(DEBUG_LOCATION, cl, absl::OkStatus());
  }
  s->shutdown_starting.clear();
  s->listener.reset();
  if (s->shutdown_complete != nullptr) {
    grpc_core::ExecCtx::Run(DEBUG_LOCATION, s->shutdown_complete, absl::OkStatus());
    s->shutdown_complete = nullptr;
  }
  delete s;
}

void parru_tcp_server_shutdown_listeners(grpc_tcp_server* s) {
  s->listener.reset();
}

int parru_tcp_server_pre_allocated_fd(grpc_tcp_server* s) { return s->pre_alloc_fd; }
void parru_tcp_server_set_pre_allocated_fd(grpc_tcp_server* s, int fd) {
  s->pre_alloc_fd = fd;
}

grpc_tcp_server_vtable g_parru_tcp_server_vtable = {
    parru_tcp_server_create,
    parru_tcp_server_start,
    parru_tcp_server_add_port,
    parru_tcp_server_create_fd_handler,
    parru_tcp_server_port_fd_count,
    parru_tcp_server_port_fd,
    parru_tcp_server_ref,
    parru_tcp_server_shutdown_starting_add,
    parru_tcp_server_unref,
    parru_tcp_server_shutdown_listeners,
    parru_tcp_server_pre_allocated_fd,
    parru_tcp_server_set_pre_allocated_fd,
};

void parru_iomgr_init(void);

void parru_iomgr_flush(void) {
  parru_l4_grpc_pump_once();
}

void parru_iomgr_shutdown(void) {}
void parru_iomgr_shutdown_background_closure(void) {}
bool parru_iomgr_is_any_background_poller_thread(void) { return false; }
bool parru_iomgr_add_closure_to_background_poller(grpc_closure*, grpc_error_handle) {
  return false;
}

grpc_iomgr_platform_vtable g_parru_iomgr_vtable = {
    parru_iomgr_init,
    parru_iomgr_flush,
    parru_iomgr_shutdown,
    parru_iomgr_shutdown_background_closure,
    parru_iomgr_is_any_background_poller_thread,
    parru_iomgr_add_closure_to_background_poller,
};

}  // namespace

extern grpc_timer_vtable grpc_generic_timer_vtable;

namespace {
void parru_iomgr_init(void) {
  grpc_timer_manager_set_start_threaded(false);
  grpc_set_timer_impl(&grpc_generic_timer_vtable);
  grpc_set_pollset_vtable(&g_parru_pollset_vtable);
  grpc_set_pollset_set_vtable(&g_parru_pollset_set_vtable);
  grpc_set_tcp_client_impl(&g_parru_tcp_client_vtable);
  grpc_set_tcp_server_impl(&g_parru_tcp_server_vtable);
}
}  // namespace

void grpc_set_default_iomgr_platform(void) {
  grpc_timer_manager_set_start_threaded(false);
  grpc_set_timer_impl(&grpc_generic_timer_vtable);
  grpc_set_iomgr_platform_vtable(&g_parru_iomgr_vtable);
  grpc_set_pollset_vtable(&g_parru_pollset_vtable);
  grpc_set_pollset_set_vtable(&g_parru_pollset_set_vtable);
  grpc_set_tcp_client_impl(&g_parru_tcp_client_vtable);
  grpc_set_tcp_server_impl(&g_parru_tcp_server_vtable);
}

// ---------------------------------------------------------------------------
// Remaining cooperative non-POSIX GPR, iomgr, Abseil, and setjmp glue
// ---------------------------------------------------------------------------

#include <arpa/inet.h>
#include <setjmp.h>
#include "absl/base/internal/low_level_alloc.h"
#include "absl/base/internal/thread_identity.h"
#include "absl/synchronization/internal/kernel_timeout.h"
#include "absl/synchronization/internal/per_thread_sem.h"
#include "src/core/lib/event_engine/posix_engine/timer_manager.h"
#include "src/core/lib/iomgr/iomgr.h"
#include "src/core/lib/iomgr/socket_utils.h"
#include "src/core/lib/iomgr/unix_sockets_posix.h"
#include "src/core/lib/iomgr/vsock.h"
#include "src/core/util/fork.h"

extern "C" {

void gpr_event_init(gpr_event* ev) { ev->state = 0; }
void gpr_event_set(gpr_event* ev, void* value) { ev->state = reinterpret_cast<gpr_atm>(value); }
void* gpr_event_wait(gpr_event* ev, gpr_timespec abs_deadline) {
  gpr_timespec eff_deadline = abs_deadline;
  if (abs_deadline.clock_type == GPR_TIMESPAN) {
    eff_deadline = gpr_time_add(gpr_now(GPR_CLOCK_MONOTONIC), abs_deadline);
  }
  const int kMaxTicks = 4096;
  for (int i = 0; i < kMaxTicks; ++i) {
    void* v = reinterpret_cast<void*>(ev->state);
    if (v != nullptr) return v;
    pump_cooperative_tick(/*allow_idle_hook=*/true);
    if (past_deadline(eff_deadline)) break;
  }
  return reinterpret_cast<void*>(ev->state);
}

void gpr_ref_init(gpr_refcount* r, int n) { r->count = n; }
void gpr_ref(gpr_refcount* r) { r->count += 1; }
void gpr_refn(gpr_refcount* r, int n) { r->count += n; }
int gpr_unref(gpr_refcount* r) {
  r->count -= 1;
  return r->count == 0 ? 1 : 0;
}

int sigsetjmp(jmp_buf env, int savesigs) {
  (void)savesigs;
  return setjmp(env);
}

void siglongjmp(jmp_buf env, int val) {
  longjmp(env, val);
}

void ABSL_INTERNAL_C_SYMBOL(AbslInternalPerThreadSemPost)(
    absl::base_internal::ThreadIdentity* identity) {
  (void)identity;
}

bool ABSL_INTERNAL_C_SYMBOL(AbslInternalPerThreadSemWait)(
    absl::synchronization_internal::KernelTimeout t) {
  (void)t;
  pump_cooperative_tick(/*allow_idle_hook=*/true);
  return true;
}

}  // extern "C"

uint16_t grpc_htons(uint16_t hostshort) { return htons(hostshort); }
uint16_t grpc_ntohs(uint16_t netshort) { return ntohs(netshort); }
uint32_t grpc_htonl(uint32_t hostlong) { return htonl(hostlong); }
uint32_t grpc_ntohl(uint32_t netlong) { return ntohl(netlong); }

int grpc_inet_pton(int af, const char* src, void* dst) {
  return inet_pton(af, src, dst);
}

const char* grpc_inet_ntop(int af, const void* src, char* dst, size_t size) {
  return inet_ntop(af, src, dst, static_cast<socklen_t>(size));
}

int grpc_is_unix_socket(const grpc_resolved_address*) { return 0; }

absl::StatusOr<std::vector<grpc_resolved_address>> grpc_resolve_unix_domain_address(
    absl::string_view) {
  return absl::UnimplementedError("unix domain sockets disabled in non-POSIX L4 sandbox");
}

absl::StatusOr<std::vector<grpc_resolved_address>> grpc_resolve_unix_abstract_domain_address(
    absl::string_view) {
  return absl::UnimplementedError("unix abstract sockets disabled in non-POSIX L4 sandbox");
}

absl::StatusOr<std::vector<grpc_resolved_address>> grpc_resolve_vsock_address(
    absl::string_view) {
  return absl::UnimplementedError("vsock disabled in non-POSIX L4 sandbox");
}

const char* grpc_get_poll_strategy_name(void) { return "parru_l4"; }
bool grpc_iomgr_run_in_background(void) { return false; }
void grpc_fork_handlers_auto_register(void) {}

namespace grpc_event_engine::experimental {
bool TimerManager::IsTimerManagerThread() { return false; }
}  // namespace grpc_event_engine::experimental

namespace absl {
ABSL_NAMESPACE_BEGIN
namespace base_internal {
void LowLevelAlloc::Free(void* s) { free(s); }
}  // namespace base_internal
namespace synchronization_internal {
base_internal::ThreadIdentity* CreateThreadIdentity() {
  static base_internal::ThreadIdentity g_single_thread_id;
  static bool g_inited = false;
  if (!g_inited) {
    g_inited = true;
    base_internal::SetCurrentThreadIdentity(&g_single_thread_id, nullptr);
  }
  return &g_single_thread_id;
}
}  // namespace synchronization_internal
ABSL_NAMESPACE_END
}  // namespace absl
