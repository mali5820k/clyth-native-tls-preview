// SPDX-FileCopyrightText: 2022 Muhammad H. Ali (mali5820k)
// SPDX-License-Identifier: MIT
// Test-only independent peer, using only public OpenSSL API.
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct observation { unsigned tickets, requested, replies; };

static void message(int writing, int version, int type, const void *buf,
                    size_t len, SSL *ssl, void *ctx) {
    (void)ssl;
    (void)version;
    if (type != SSL3_RT_HANDSHAKE || len < 4) return;
    const unsigned char *b = buf;
    struct observation *o = ctx;
    if (writing && b[0] == SSL3_MT_NEWSESSION_TICKET) ++o->tickets;
    if (len == 5 && b[0] == SSL3_MT_KEY_UPDATE) {
        if (writing && b[4] == 1) ++o->requested;
        if (!writing && b[4] == 0) ++o->replies;
    }
}
// Fixed public cookie in a private test process. OpenSSL authenticates its
// stateless retry state independently. This callback is test-only.
static int cookie_make(SSL *ssl, unsigned char *cookie, size_t *length) {
    (void)ssl;
    memcpy(cookie,"clyth-cookie-test",17); *length=17; return 1;
}
static int cookie_check(SSL *ssl, const unsigned char *cookie, size_t length) {
    (void)ssl;
    return length==17 && memcmp(cookie,"clyth-cookie-test",17)==0;
}
static int exchange(SSL *ssl) {
    unsigned char buf[8];
    size_t n;
    if (SSL_accept(ssl) != 1 || !SSL_read_ex(ssl,buf,sizeof(buf),&n)
            || n != 3 || memcmp(buf,"A\0Z",3) != 0) return 0;
    for (unsigned char i = 1; i <= 3; ++i) {
        unsigned char data[2] = {i,0};
        if (!SSL_key_update(ssl,SSL_KEY_UPDATE_REQUESTED) || SSL_do_handshake(ssl)!=1
                || !SSL_write_ex(ssl,data,sizeof(data),&n) || n!=2
                || !SSL_read_ex(ssl,buf,sizeof(buf),&n) || n!=2 || memcmp(buf,data,n)) return 0;
    }
    int shutdown=SSL_shutdown(ssl);
    if (shutdown==0) shutdown=SSL_shutdown(ssl);
    return shutdown==1;
}
int main(int argc, char **argv) {
    if (argc!=4) return 2;
    alarm(20);
    struct observation obs = {0};
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx,TLS1_3_VERSION)
             || !SSL_CTX_set_max_proto_version(ctx,TLS1_3_VERSION)
             || !SSL_CTX_set_ciphersuites(ctx,argv[1]) || !SSL_CTX_set1_groups_list(ctx,argv[2])
             || !SSL_CTX_set_num_tickets(ctx,2)
             || !SSL_CTX_use_certificate_chain_file(ctx,"leaf.pem")
             || !SSL_CTX_use_PrivateKey_file(ctx,"leaf.key",SSL_FILETYPE_PEM)) return 3;
    SSL_CTX_set_msg_callback(ctx,message);
    SSL_CTX_set_msg_callback_arg(ctx,&obs);
    SSL_CTX_set_stateless_cookie_generate_cb(ctx,cookie_make);
    SSL_CTX_set_stateless_cookie_verify_cb(ctx,cookie_check);
    SSL *ssl=SSL_new(ctx);
    if (!ssl) return 4;
    SSL_set_bio(ssl,BIO_new_fd(STDIN_FILENO,BIO_NOCLOSE),BIO_new_fd(STDOUT_FILENO,BIO_NOCLOSE));
    int ok=1;
    if (!strcmp(argv[3],"cookie")) {
        SSL_set_accept_state(ssl);
        ok=SSL_stateless(ssl)==0 && SSL_stateless(ssl)==1;
    }
    if (ok) ok=exchange(ssl);
    if (!ok) ERR_print_errors_fp(stderr);
    fprintf(stderr,"%s %u %u %u\n",SSL_get_cipher_name(ssl),obs.tickets,obs.requested,obs.replies);
    SSL_free(ssl); SSL_CTX_free(ctx);
    return ok && obs.tickets==2 && obs.requested==3 && obs.replies==3 ? 0 : 1;
}
