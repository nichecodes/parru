#include <errno.h>
#include <signal.h>
#include <parru_l4.h>

static sighandler_t g_handlers[NSIG];
static ParruInterruptHook g_intr_hook = NULL;

void parru_l4_set_interrupt_hook(ParruInterruptHook hook) {
    g_intr_hook = hook;
}

int32_t parru_l4_check_interrupt(void) {
    if (g_intr_hook != NULL) {
        return g_intr_hook();
    }
    return 0;
}

sighandler_t signal(int signum, sighandler_t handler) {
    if (signum <= 0 || signum >= NSIG) {
        errno = EINVAL;
        return SIG_ERR;
    }
    sighandler_t prev = g_handlers[signum];
    g_handlers[signum] = handler;
    return prev ? prev : SIG_DFL;
}

int raise(int sig) {
    if (sig <= 0 || sig >= NSIG) {
        errno = EINVAL;
        return -1;
    }
    sighandler_t h = g_handlers[sig];
    if (h == SIG_IGN) return 0;
    if (h != SIG_DFL && h != NULL) {
        h(sig);
        return 0;
    }
    if (sig == SIGABRT) {
        __builtin_trap();
    }
    errno = ENOTSUP;
    return -1;
}

int kill(pid_t pid, int sig) {
    (void)pid;
    (void)sig;
    errno = EPERM;
    return -1;
}

int sigemptyset(sigset_t *set) { if (set) *set = 0; return 0; }
int sigfillset(sigset_t *set) { if (set) *set = ~0UL; return 0; }
int sigaddset(sigset_t *set, int signum) {
    if (!set || signum <= 0 || signum >= NSIG) { errno = EINVAL; return -1; }
    *set |= (1UL << signum);
    return 0;
}
int sigdelset(sigset_t *set, int signum) {
    if (!set || signum <= 0 || signum >= NSIG) { errno = EINVAL; return -1; }
    *set &= ~(1UL << signum);
    return 0;
}
int sigismember(const sigset_t *set, int signum) {
    if (!set || signum <= 0 || signum >= NSIG) { errno = EINVAL; return -1; }
    return ((*set & (1UL << signum)) != 0) ? 1 : 0;
}
int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact) {
    if (signum <= 0 || signum >= NSIG) { errno = EINVAL; return -1; }
    if (oldact != NULL) {
        oldact->sa_handler = g_handlers[signum] ? g_handlers[signum] : SIG_DFL;
        oldact->sa_mask = 0;
        oldact->sa_flags = 0;
    }
    if (act != NULL) {
        g_handlers[signum] = act->sa_handler;
    }
    return 0;
}
