/* Disposable guest only. Inspect just the caller's inherited loopback
 * descriptor. Never open, connect or listen on a socket in this helper. */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/proc_info.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int env_matches(const char *key, const char *value) {
    const char *s = getenv(key);
    return s && strcmp(s, value) == 0;
}

int main(int argc, char **argv) {
    if (argc != 2 || geteuid() == 0 || !env_matches("GITHUB_ACTIONS", "true") ||
        !env_matches("RUNNER_ENVIRONMENT", "github-hosted")) return 2;
    int family = AF_INET6;
    int state = TSI_S_LISTEN;
    if (strcmp(argv[1], "v4-listen") == 0) family = AF_INET;
    else if (strcmp(argv[1], "v6-closed") == 0) state = TSI_S_CLOSED;
    else if (strcmp(argv[1], "v6-listen") != 0) return 2;

    struct sockaddr_storage address = {0};
    socklen_t length = sizeof(address);
    if (getsockname(STDIN_FILENO, (struct sockaddr *)&address, &length) != 0 ||
        address.ss_family != family) return 3;
    if (family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&address;
        if (length != sizeof(*a) || !a->sin_port ||
            ntohl(a->sin_addr.s_addr) != INADDR_LOOPBACK) return 3;
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&address;
        if (length != sizeof(*a) || !a->sin6_port ||
            !IN6_IS_ADDR_LOOPBACK(&a->sin6_addr)) return 3;
    }
    struct socket_fdinfo info = {0};
    const int n = proc_pidfdinfo(getpid(), STDIN_FILENO, PROC_PIDFDSOCKETINFO,
                                 &info, sizeof(info));
    if (n != (int)sizeof(info) || info.psi.soi_kind != SOCKINFO_TCP ||
        info.psi.soi_type != SOCK_STREAM || info.psi.soi_family != family) return 4;
    return info.psi.soi_proto.pri_tcp.tcpsi_state == state ? 0 : 5;
}
