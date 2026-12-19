#define _GNU_SOURCE
#include <arpa/inet.h>
#include <getopt.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#include "common.h"
#include "confine.h"
#include "probes.h"

#define MAX_LINE 1024

static void log_msg(const char *msg)
{
    size_t len = 0;
    while (msg[len] != '\0') len++;
    ssize_t r = write(STDERR_FILENO, msg, len);
    (void)r;
}

static int write_all(int fd, const char *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int make_listener(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) die("socket");
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) die("bind");
    if (listen(fd, 8) < 0) die("listen");
    return fd;
}

static void handle_client(int cfd)
{
    char inbuf[256];
    char line[MAX_LINE + 1];
    size_t len = 0;

    for (;;) {
        ssize_t n = read(cfd, inbuf, sizeof inbuf);
        if (n < 0) {
            if (errno == EINTR) continue;
            log_msg("confined_d: client read error\n");
            return;
        }
        if (n == 0) return; /* EOF */

        for (ssize_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)inbuf[i];
            if (c == '\n') {
                line[len++] = '\n';
                if (write_all(cfd, line, len) != 0) {
                    log_msg("confined_d: client write error\n");
                    return;
                }
                len = 0;
            } else {
                if (len >= MAX_LINE) {
                    log_msg("confined_d: line over 1024 bytes, closing client\n");
                    return;
                }
                if (c >= 'a' && c <= 'z')
                    c = (unsigned char)(c - ('a' - 'A'));
                line[len++] = (char)c;
            }
        }
    }
}

static void serve(int lfd)
{
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            log_msg("confined_d: fatal accept error\n");
            _exit(3);
        }
        handle_client(cfd);
        close(cfd);
    }
}

int main(int argc, char **argv)
{
    int port = 9000;
    const char *probe = NULL;
    struct confine_opts o = { .user = "confd" };

    enum { OPT_PROBE = 256, OPT_NOSEC, OPT_NOMAC, OPT_NOPD };
    static const struct option longopts[] = {
        { "probe",        required_argument, 0, OPT_PROBE },
        { "no-seccomp",   no_argument,       0, OPT_NOSEC },
        { "no-mac",       no_argument,       0, OPT_NOMAC },
        { "no-privdrop",  no_argument,       0, OPT_NOPD  },
        { 0 }
    };

    int c;
    while ((c = getopt_long(argc, argv, "p:", longopts, NULL)) != -1) {
        switch (c) {
        case 'p':       port = atoi(optarg);  break;
        case OPT_PROBE: probe = optarg;       break;
        case OPT_NOSEC: o.no_seccomp = true;  break;
        case OPT_NOMAC: o.no_mac = true;      break;
        case OPT_NOPD:  o.no_privdrop = true; break;
        default: return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    int lfd = make_listener(port);   /* bind before dropping privileges */
    confine(&o);

    if (probe) {
        probe_result r = run_probe(probe);
        fflush(stderr);
        _exit((int)r);               /* SIGSYS death is read as BLOCKED by the harness */
    }
    serve(lfd);
    return 0;
}
