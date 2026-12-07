// SPDX-FileCopyrightText: 2022-2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
// Linux pipe, fork and subreaper lifecycle from Clyth tlsserver/linux/signer.c.
// Only the dedicated child opens the private file; it execs the native signer.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>
static int serve(char *key,char *cert,char *dns) {
    struct rlimit no_core={0,0};
    if(setrlimit(RLIMIT_CORE,&no_core) || prctl(PR_SET_DUMPABLE,0L)) return 1;
    int fd=open(key,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0 || dup2(fd,7)<0 || fcntl(7,F_SETFD,0)<0) return 1;
    if(fd!=7) close(fd);
    char exe[PATH_MAX];
    ssize_t len=readlink("/proc/self/exe",exe,sizeof exe-1);
    if(len<0 || (size_t)len>=sizeof exe-1) return 1;
    exe[len]=0;
    char *last=strrchr(exe,'/');
    if(!last || sizeof "rsa-signer-core">sizeof exe-(size_t)(last+1-exe)) return 1;
    strcpy(last+1,"rsa-signer-core");
    execl(exe,exe,cert,dns,(char *)NULL);
    return 1;
}
static int private_pipe(int pair[2]) {
    if (pipe2(pair, O_CLOEXEC)) return -1;
    for (unsigned i = 0; i < 2; ++i) {
        if (pair[i] <= STDERR_FILENO) {
            int copy = fcntl(pair[i], F_DUPFD_CLOEXEC, 10);
            if (copy < 0) return -1;
            close(pair[i]);
            pair[i] = copy;
        }
    }
    return 0;
}

// The existing HTTP supervisor owns and waits for its workers. A Linux
// subreaper additionally collects their signer children, including children
// orphaned by forced worker loss. Request distribution stays in SO_REUSEPORT.
static int supervise(char **command) {
    if (prctl(PR_SET_CHILD_SUBREAPER, 1L)) return 1;
    sigset_t watched, previous;
    sigemptyset(&watched);
    int signals[] = {SIGCHLD, SIGTERM, SIGINT, SIGHUP};
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i) {
        sigaddset(&watched, signals[i]);
        if (signal(signals[i], SIG_DFL) == SIG_ERR) return 1;
    }
    if (sigprocmask(SIG_BLOCK, &watched, &previous)) return 1;
    pid_t parent = getpid(), group = fork();
    if (group < 0) return 1;
    if (group == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
            sigprocmask(SIG_SETMASK, &previous, NULL)) _exit(1);
        execv(command[0], command);
        _exit(1);
    }
    int result = 1;
    for (;;) {
        int status;
        pid_t child = waitpid(-1, &status, WNOHANG);
        if (child > 0) {
            if (child == group) {
                result = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
                group = 0;
            }
            continue;
        }
        if (child < 0) { if (errno == EINTR) continue; return errno == ECHILD ? result : 1; }
        int sig = sigwaitinfo(&watched, NULL);
        if (sig < 0) { if (errno == EINTR) continue; return 1; }
        if (sig != SIGCHLD && group > 0) kill(group, SIGTERM);
    }
}

int main(int argc, char **argv) {
    if (argc >= 3 && !strcmp(argv[1], "--supervise")) return supervise(argv + 2);
    if (argc < 4) {
        fputs("usage: rsa-signer PRIVATE.pkcs1.der LEAF.der DNS [APPLICATION ARG ...]\n", stderr);
        return 2;
    }
    if (argc == 4) return serve(argv[1],argv[2],argv[3]);
    int requests[2], replies[2];
    if (private_pipe(requests) || private_pipe(replies)) return 1;
    pid_t parent = getpid(), child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
            dup2(requests[0], STDIN_FILENO) < 0 || dup2(replies[1], STDOUT_FILENO) < 0) _exit(1);
        close(requests[0]); close(requests[1]); close(replies[0]); close(replies[1]);
        _exit(serve(argv[1],argv[2],argv[3]));
    }
    // Duplicate to temporaries first; never overwrite the other pipe end.
    int write_fd = fcntl(requests[1], F_DUPFD_CLOEXEC, 10);
    int read_fd = fcntl(replies[0], F_DUPFD_CLOEXEC, 10);
    close(requests[0]); close(requests[1]); close(replies[0]); close(replies[1]);
    if (write_fd >= 0 && read_fd >= 0 && dup2(write_fd, 3) >= 0 && dup2(read_fd, 4) >= 0 &&
        signal(SIGPIPE, SIG_IGN) != SIG_ERR && signal(SIGCHLD, SIG_IGN) != SIG_ERR) {
        execv(argv[4], argv + 4);
    }
    kill(child, SIGTERM);
    waitpid(child, NULL, 0);
    return 1;
}
