// Redirect TCP connects to app.band.ai (marker IP 127.0.0.2 via getaddrinfo
// hook) through local CONNECT relay 127.0.0.1:18062. The jamd daemon's
// WebSocket client ignores proxy env and direct egress is MITM-intercepted.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>

static int (*real_connect)(int, const struct sockaddr*, socklen_t);
static int (*real_gai)(const char*, const char*, const struct addrinfo*, struct addrinfo**);

int getaddrinfo(const char* node, const char* service,
                const struct addrinfo* hints, struct addrinfo** res) {
    if (!real_gai) real_gai = dlsym(RTLD_NEXT, "getaddrinfo");
    if (node && strstr(node, "band.ai")) {
        // Resolve marker instead; connect() hook turns it into relay CONNECT.
        return real_gai("127.0.0.2", service, hints, res);
    }
    return real_gai(node, service, hints, res);
}

int connect(int fd, const struct sockaddr* addr, socklen_t len) {
    if (!real_connect) real_connect = dlsym(RTLD_NEXT, "connect");
    if (addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in* sin = (const struct sockaddr_in*)addr;
        if (sin->sin_addr.s_addr == htonl(0x7f000002)) {
            int port = ntohs(sin->sin_port);
            struct sockaddr_in relay = {0};
            relay.sin_family = AF_INET;
            relay.sin_port = htons(18062);
            relay.sin_addr.s_addr = htonl(0x7f000001);
            int flags = fcntl(fd, F_GETFL, 0);
            fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
            if (real_connect(fd, (struct sockaddr*)&relay, sizeof(relay)) != 0)
                return -1;
            char req[256];
            int n = snprintf(req, sizeof(req),
                "CONNECT app.band.ai:%d HTTP/1.1\r\nHost: app.band.ai:%d\r\n\r\n",
                port, port);
            if (send(fd, req, n, 0) != n) return -1;
            char buf[1024]; int total = 0;
            while (total < (int)sizeof(buf) - 1) {
                int r = recv(fd, buf + total, sizeof(buf) - 1 - total, 0);
                if (r <= 0) return -1;
                total += r; buf[total] = 0;
                if (strstr(buf, "\r\n\r\n")) break;
            }
            if (!strstr(buf, " 200")) return -1;
            fcntl(fd, F_SETFL, flags);
            return 0;
        }
    }
    return real_connect(fd, addr, len);
}
