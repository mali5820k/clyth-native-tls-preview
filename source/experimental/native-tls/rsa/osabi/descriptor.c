// SPDX-FileCopyrightText: 2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
// Linux-only scalar ABI. Fixed descriptor 7 is inherited from our launcher.
// The libc adapter never decodes keys or performs cryptographic operations.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
static int left = -1;
static char utc[16];
int32_t rs_extent(void) {
    struct rlimit no_core = {0,0};
    struct stat st;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set,SIGALRM);
    if (left != -1 || setrlimit(RLIMIT_CORE,&no_core) || prctl(PR_SET_DUMPABLE,0L) ||
        signal(SIGALRM,SIG_DFL)==SIG_ERR || sigprocmask(SIG_UNBLOCK,&set,NULL) ||
        fstat(7,&st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 077) || st.st_size < 1 || st.st_size > 4096) return -1;
    left = (int)st.st_size;
    return left;
}
int32_t rs_octet(void) {
    if (left < 0) return -2;
    unsigned char c=0;
    ssize_t n;
    do n=read(7,&c,1); while(n<0 && errno==EINTR);
    int value=c;
    *(volatile unsigned char *)&c=0;
    if (!left || n!=1) {
        int complete=!left && n==0;
        left=-1;
        if (close(7)) return -2;
        return complete ? -1 : -2;
    }
    --left;
    return value;
}
int32_t rs_clock(int32_t pos) {
    if (pos<0 || pos>=15) return -1;
    if (!pos) {
        time_t now=time(NULL);
        struct tm stamp;
        if(now==(time_t)-1 || !gmtime_r(&now,&stamp) || strftime(utc,sizeof utc,"%Y%m%d%H%M%SZ",&stamp)!=15) return -1;
    }
    return (unsigned char)utc[pos];
}
int32_t rs_deadline(int32_t enabled) {
    // Match the two-second private-operation bound of the existing TLS service.
    alarm(enabled ? 2 : 0);
    return 0;
}
