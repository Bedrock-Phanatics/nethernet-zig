#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdlib.h>
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#endif
#include <string.h>

struct address {
    unsigned char bytes[16];
    unsigned char family;
};

static void append(struct address *out, unsigned *count, const struct sockaddr *sa) {
    if (!sa) return;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *ip = (const struct sockaddr_in *)sa;
        memcpy(out[*count].bytes, &ip->sin_addr, 4);
        out[(*count)++].family = 4;
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *ip = (const struct sockaddr_in6 *)sa;
        if (ip->sin6_scope_id) return;
        memcpy(out[*count].bytes, &ip->sin6_addr, 16);
        out[(*count)++].family = 6;
    }
}

unsigned nethernet_interfaces(struct address *out, unsigned capacity) {
    unsigned n = 0;
#ifdef _WIN32
    ULONG len = 0;
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, NULL, &len) != ERROR_BUFFER_OVERFLOW) return 0;
    IP_ADAPTER_ADDRESSES *list = malloc(len);
    if (!list) return 0;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, NULL, list, &len) == NO_ERROR) {
        for (IP_ADAPTER_ADDRESSES *a = list; a && n < capacity; a = a->Next) {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
            for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u && n < capacity; u = u->Next) {
                if (u->DadState == IpDadStatePreferred) append(out, &n, u->Address.lpSockaddr);
            }
        }
    }
    free(list);
#else
    struct ifaddrs *list;
    if (getifaddrs(&list)) return 0;
    for (struct ifaddrs *a = list; a && n < capacity; a = a->ifa_next) {
        if ((a->ifa_flags & (IFF_UP | IFF_LOOPBACK)) == IFF_UP) append(out, &n, a->ifa_addr);
    }
    freeifaddrs(list);
#endif
    return n;
}
