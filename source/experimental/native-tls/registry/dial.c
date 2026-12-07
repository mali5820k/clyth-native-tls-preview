// SPDX-FileCopyrightText: 2026 Muhammad H. Ali
// SPDX-License-Identifier: MIT
// Linux/musl system adapter. The Clyth core owns TLS and sees all peer data as ciphertext.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

enum { TRUST_LIMIT=4194304, FRAGMENT=16384 };
static int connection=-1;
static int64_t deadline;

static int64_t millis(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC,&now)) return -1;
    return (int64_t)now.tv_sec*1000 + now.tv_nsec/1000000;
}
static void disconnect(void) {
    if (connection>=0) close(connection);
    connection=-1;
}
static int wait_io(short events) {
    struct pollfd p={connection,events,0};
    for (;;) {
        int64_t now=millis(), remain=deadline-now;
        if (now<0 || remain<=0 || remain>30000) return -1;
        int n=poll(&p,1,(int)remain);
        if (n>0) return 0;
        if (!n || errno!=EINTR) return -1;
    }
}
static int dial(const char *host,const char *port) {
    disconnect();
    int64_t now=millis();
    if (now<0) return -1;
    deadline=now+30000;
    struct addrinfo hints={0}, *list=NULL;
    hints.ai_family=AF_UNSPEC;hints.ai_socktype=SOCK_STREAM;hints.ai_flags=AI_NUMERICSERV;
    if (getaddrinfo(host,port,&hints,&list)) return -1;
    for (struct addrinfo *p=list;p;p=p->ai_next) {
        if (millis()>=deadline) break;
        connection=socket(p->ai_family,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,p->ai_protocol);
        if (connection<0) continue;
        int e=0;socklen_t len=sizeof e;
        if (!connect(connection,p->ai_addr,p->ai_addrlen) ||
            (errno==EINPROGRESS && !wait_io(POLLOUT) &&
             !getsockopt(connection,SOL_SOCKET,SO_ERROR,&e,&len) && !e)) break;
        disconnect();
    }
    freeaddrinfo(list);
    return connection<0?-1:0;
}
static int trusted_config(uint8_t **out,uint32_t *size) {
    // Configured by the local operator. Never derive trust from a network response.
    const char *path=getenv("CLYTHP_NATIVE_CA_DER");
    const char *policy=getenv("CLYTHP_NATIVE_TRUST_POLICY");
    if (policy && path) return -1;
    if (policy) path=policy;
    if (!path || path[0]!='/') return -1;
    time_t now=time(NULL); struct tm utc;
    char text[16];
    if (now==(time_t)-1 || !gmtime_r(&now,&utc) || strftime(text,sizeof text,"%Y%m%d%H%M%SZ",&utc)!=15) return -1;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return -1;
    struct stat st; int result=-1;
    if (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=TRUST_LIMIT) {
        size_t n=(size_t)st.st_size;
        uint8_t *body=malloc(15+n);
        if (body) {
            memcpy(body,text,15);
            size_t at=0;
            while (at<n) {
                ssize_t k=read(fd,body+15+at,n-at);
                if (k<0 && errno==EINTR) continue;
                if (k<=0) break;
                at+=(size_t)k;
            }
            uint8_t end;
            if (at==n && read(fd,&end,1)==0 &&
                (policy ? (n>6 && (!memcmp(body+15,"CTP1",4) || !memcmp(body+15,"CTP2",4))) : body[15]==0x30)) { *out=body;*size=(uint32_t)(15+n);result=0; }
            else free(body);
        }
    }
    close(fd);return result;
}
int pkg_raw_socket(unsigned op,const char *host,const char *port,const uint8_t *body,uint32_t n,uint8_t **out,uint32_t *size) {
    if (op==25) {
        if (trusted_config(out,size)) return -1;
        return dial(host,port);
    }
    if (op==28) { disconnect();return 0; }
    if (connection<0 || millis()>=deadline) return -1;
    if (op==26 || op==29) {
        if (!n || n>FRAGMENT+256) return -1;
        uint32_t offset=0;
        do {
            if (op!=29 && wait_io(POLLOUT)) return -1;
            ssize_t k=send(connection,body+offset,n-offset,MSG_NOSIGNAL|MSG_DONTWAIT);
            if (k<0 && op!=29 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
            if (k<=0) return -1;
            offset+=(uint32_t)k;
        } while (offset<n && op!=29);
        return offset==n?0:-1;
    }
    if (op==27) {
        if (n!=4) return -1;
        uint32_t requested=(uint32_t)body[0]|((uint32_t)body[1]<<8)|((uint32_t)body[2]<<16)|((uint32_t)body[3]<<24);
        if (!requested || requested>FRAGMENT+256) return -1;
        *out=malloc(requested);
        if (!*out) return -1;
        for (;;) {
            if (wait_io(POLLIN)) return -1;
            ssize_t got=recv(connection,*out,requested,0);
            if (got<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
            if (got<0) return -1;
            *size=(uint32_t)got;return 0;
        }
    }
    return -1;
}
