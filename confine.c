#define _GNU_SOURCE
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <seccomp.h>
#include "common.h"
#include "confine.h"

static void die_setup(const char *what)
{
    fprintf(stderr, "%s: %s\n", what, strerror(errno));
    exit(3);
}

static void die_setup_msg(const char *msg)
{
    fprintf(stderr, "%s\n", msg);
    exit(3);
}

static void drop_privileges(const char *user)
{
    struct passwd *pw = getpwnam(user);
    if (!pw) die_setup_msg("unknown user");
    if (pw->pw_uid == 0 || pw->pw_gid == 0)
        die_setup_msg("refusing to drop to root");

    if (setgroups(0, NULL) != 0) die_setup("setgroups");
    if (setgid(pw->pw_gid) != 0) die_setup("setgid");
    if (setuid(pw->pw_uid) != 0) die_setup("setuid");

    uid_t ruid = 0, euid = 0, suid = 0;
    gid_t rgid = 0, egid = 0, sgid = 0;
    if (getresgid(&rgid, &egid, &sgid) != 0) die_setup("getresgid");
    if (rgid != pw->pw_gid || egid != pw->pw_gid || sgid != pw->pw_gid)
        die_setup_msg("gid drop verification failed");

    if (getresuid(&ruid, &euid, &suid) != 0) die_setup("getresuid");
    if (ruid != pw->pw_uid || euid != pw->pw_uid || suid != pw->pw_uid)
        die_setup_msg("uid drop verification failed");

    if (setgid(0) == 0) die_setup_msg("unexpectedly regained root gid");
    if (setuid(0) == 0) die_setup_msg("unexpectedly regained root uid");
}

static void set_no_new_privs(void)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die_setup("prctl(PR_SET_NO_NEW_PRIVS)");
}

static void open_mac_fds(int *wfd_out, int *rfd_out)
{
    const char *path = "/proc/self/attr/apparmor/current";
    int wfd = open(path, O_WRONLY | O_CLOEXEC);
    if (wfd < 0 && errno == ENOENT) {
        path = "/proc/self/attr/current";
        wfd = open(path, O_WRONLY | O_CLOEXEC);
    }
    if (wfd < 0) die_setup("open apparmor attr (write)");

    int rfd = open(path, O_RDONLY | O_CLOEXEC);
    if (rfd < 0) {
        int saved = errno;
        close(wfd);
        errno = saved;
        die_setup("open apparmor attr (read)");
    }

    *wfd_out = wfd;
    *rfd_out = rfd;
}

static void allow_sc(scmp_filter_ctx ctx, int syscall, const char *name)
{
    if (seccomp_rule_add(ctx, SCMP_ACT_ALLOW, syscall, 0) != 0)
        die_setup(name);
}

static void install_seccomp(void)
{
    scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_KILL_PROCESS);
    if (!ctx) die_setup("seccomp_init");

    allow_sc(ctx, SCMP_SYS(read),         "seccomp read");
    allow_sc(ctx, SCMP_SYS(write),        "seccomp write");
    allow_sc(ctx, SCMP_SYS(accept),       "seccomp accept");
    allow_sc(ctx, SCMP_SYS(accept4),      "seccomp accept4");
    allow_sc(ctx, SCMP_SYS(close),        "seccomp close");
    allow_sc(ctx, SCMP_SYS(exit_group),   "seccomp exit_group");
    allow_sc(ctx, SCMP_SYS(exit),         "seccomp exit");
    allow_sc(ctx, SCMP_SYS(rt_sigreturn), "seccomp rt_sigreturn");

    if (seccomp_load(ctx) != 0) die_setup("seccomp_load");
    seccomp_release(ctx);
}

static void raw_stderr(const char *msg, size_t len)
{
    ssize_t r = write(STDERR_FILENO, msg, len);
    (void)r;
}

static void enter_mac(int aa_wfd, int aa_rfd)
{
    static const char cmd[] = "changeprofile confined_d";
    static const char err_w[] = "confined_d: AppArmor changeprofile failed\n";
    static const char err_r[] = "confined_d: failed to read AppArmor label\n";
    static const char err_u[] = "confined_d: AppArmor label still unconfined\n";

    ssize_t w = write(aa_wfd, cmd, sizeof(cmd) - 1);
    close(aa_wfd);
    if (w != (ssize_t)(sizeof(cmd) - 1)) {
        raw_stderr(err_w, sizeof(err_w) - 1);
        close(aa_rfd);
        _exit(3);
    }

    char label[256];
    ssize_t n = read(aa_rfd, label, sizeof(label) - 1);
    close(aa_rfd);
    if (n <= 0) {
        raw_stderr(err_r, sizeof(err_r) - 1);
        _exit(3);
    }
    label[n] = '\0';

    if (strstr(label, "unconfined") != NULL || strstr(label, "confined_d") == NULL) {
        raw_stderr(err_u, sizeof(err_u) - 1);
        _exit(3);
    }
}

void confine(const struct confine_opts *o)
{
    int aa_wfd = -1;
    int aa_rfd = -1;

    if (!o->no_privdrop) drop_privileges(o->user);
    set_no_new_privs();
    if (!o->no_mac) open_mac_fds(&aa_wfd, &aa_rfd);
    if (!o->no_seccomp) install_seccomp();
    if (!o->no_mac) enter_mac(aa_wfd, aa_rfd);
}
