#include "cpcap.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static void set_error(char *errbuf, size_t errbuf_size, const char *msg) {
    if (errbuf && errbuf_size > 0) {
        snprintf(errbuf, errbuf_size, "%s", msg ? msg : "unknown error");
    }
}

pcap_t *ice_pcap_open_live(
    const char *device,
    bool rfmon,
    bool promiscuous,
    int32_t snaplen,
    int32_t buffer_bytes,
    int32_t desired_datalink,
    const char *bpf_filter,
    char *errbuf,
    size_t errbuf_size
) {
    if (!device || device[0] == '\0') {
        set_error(errbuf, errbuf_size, "Empty interface name");
        return NULL;
    }

    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_err[0] = '\0';

    pcap_t *handle = pcap_create(device, pcap_err);
    if (!handle) {
        set_error(errbuf, errbuf_size, pcap_err);
        return NULL;
    }

    if (rfmon) {
        int rfmon_res = pcap_set_rfmon(handle, 1);
        if (rfmon_res != 0) {
            snprintf(errbuf, errbuf_size, "Monitor mode not supported on %s: %s", device, pcap_statustostr(rfmon_res));
            pcap_close(handle);
            return NULL;
        }
    }

    pcap_set_promisc(handle, promiscuous ? 1 : 0);
    pcap_set_immediate_mode(handle, 1);
    pcap_set_snaplen(handle, snaplen > 0 ? snaplen : 65535);
    pcap_set_buffer_size(handle, buffer_bytes > 0 ? buffer_bytes : (8 << 20));
    // Only for a read that waits, and none does.
    pcap_set_timeout(handle, 250);

    int act = pcap_activate(handle);
    if (act < 0) {
        snprintf(errbuf, errbuf_size, "Cannot activate capture on %s: %s (%s)", device, pcap_statustostr(act), pcap_geterr(handle));
        pcap_close(handle);
        return NULL;
    }

    if (desired_datalink >= 0) {
        int dlt_res = pcap_set_datalink(handle, desired_datalink);
        if (dlt_res != 0) {
            snprintf(errbuf, errbuf_size, "Link type %d unavailable on %s: %s", desired_datalink, device, pcap_geterr(handle));
            pcap_close(handle);
            return NULL;
        }
    }

    if (bpf_filter && bpf_filter[0] != '\0') {
        struct bpf_program prog;
        if (pcap_compile(handle, &prog, bpf_filter, 1, PCAP_NETMASK_UNKNOWN) != 0) {
            snprintf(errbuf, errbuf_size, "Invalid BPF filter: %s", pcap_geterr(handle));
            pcap_close(handle);
            return NULL;
        }
        if (pcap_setfilter(handle, &prog) != 0) {
            snprintf(errbuf, errbuf_size, "Failed to install BPF filter: %s", pcap_geterr(handle));
            pcap_freecode(&prog);
            pcap_close(handle);
            return NULL;
        }
        pcap_freecode(&prog);
    }

    // A read that waits would have to come back every now and then to see whether it should stop.
    if (pcap_setnonblock(handle, 1, pcap_err) != 0) {
        snprintf(errbuf, errbuf_size, "Cannot read from %s: %s", device, pcap_err);
        pcap_close(handle);
        return NULL;
    }

    return handle;
}

int ice_pcap_descriptor(pcap_t *handle) {
    return handle ? pcap_get_selectable_fd(handle) : -1;
}

int ice_pcap_next_packet(
    pcap_t *handle,
    ice_pcap_packet_t *out_packet,
    char *errbuf,
    size_t errbuf_size
) {
    if (!handle || !out_packet) {
        set_error(errbuf, errbuf_size, "Invalid arguments");
        return -1;
    }

    struct pcap_pkthdr *header = NULL;
    const u_char *data = NULL;
    int res = pcap_next_ex(handle, &header, &data);
    if (res == 1 && header && data) {
        out_packet->timestamp = (double)header->ts.tv_sec + ((double)header->ts.tv_usec / 1e6);
        out_packet->wire_length = header->len;
        out_packet->captured_length = header->caplen;
        out_packet->data = (const uint8_t *)data;
        return 1;
    }
    if (res == 0) {
        return 0;
    }
    if (res == PCAP_ERROR_BREAK || res == PCAP_ERROR_NOT_ACTIVATED) {
        return -2;
    }
    set_error(errbuf, errbuf_size, pcap_geterr(handle));
    return -1;
}

void ice_pcap_last_error(pcap_t *handle, char *errbuf, size_t errbuf_size) {
    set_error(errbuf, errbuf_size, handle ? pcap_geterr(handle) : NULL);
}

int32_t ice_pcap_datalink(pcap_t *handle) {
    if (!handle) {
        return -1;
    }
    return (int32_t)pcap_datalink(handle);
}

bool ice_pcap_get_stats(pcap_t *handle, ice_pcap_stats_t *out_stats) {
    if (!handle || !out_stats) {
        return false;
    }
    struct pcap_stat st;
    if (pcap_stats(handle, &st) != 0) {
        return false;
    }
    out_stats->received = (uint64_t)st.ps_recv;
    out_stats->dropped = (uint64_t)st.ps_drop;
    out_stats->if_dropped = (uint64_t)st.ps_ifdrop;
    return true;
}

void ice_pcap_break(pcap_t *handle) {
    if (handle) {
        pcap_breakloop(handle);
    }
}

void ice_pcap_close(pcap_t *handle) {
    if (handle) {
        pcap_close(handle);
    }
}

bool ice_pcap_validate_bpf(
    int32_t linktype,
    int32_t snaplen,
    const char *bpf_filter,
    char *errbuf,
    size_t errbuf_size
) {
    if (!bpf_filter || bpf_filter[0] == '\0') {
        return true;
    }
    pcap_t *dead = pcap_open_dead(linktype, snaplen > 0 ? snaplen : 65535);
    if (!dead) {
        set_error(errbuf, errbuf_size, "pcap_open_dead failed");
        return false;
    }
    struct bpf_program prog;
    int rc = pcap_compile(dead, &prog, bpf_filter, 1, PCAP_NETMASK_UNKNOWN);
    if (rc != 0) {
        set_error(errbuf, errbuf_size, pcap_geterr(dead));
        pcap_close(dead);
        return false;
    }
    pcap_freecode(&prog);
    pcap_close(dead);
    return true;
}

bool ice_pcap_list_interfaces(
    ice_pcap_if_callback callback,
    void *context,
    char *errbuf,
    size_t errbuf_size
) {
    if (!callback) {
        return false;
    }
    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_err[0] = '\0';
    pcap_if_t *alldevs = NULL;
    if (pcap_findalldevs(&alldevs, pcap_err) != 0) {
        set_error(errbuf, errbuf_size, pcap_err);
        return false;
    }

    for (pcap_if_t *dev = alldevs; dev != NULL; dev = dev->next) {
        char addrs[512];
        addrs[0] = '\0';
        size_t pos = 0;

        for (pcap_addr_t *a = dev->addresses; a != NULL; a = a->next) {
            if (!a->addr) {
                continue;
            }
            char ipbuf[INET6_ADDRSTRLEN];
            ipbuf[0] = '\0';
            if (a->addr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)a->addr;
                inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
            } else if (a->addr->sa_family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)a->addr;
                inet_ntop(AF_INET6, &sin6->sin6_addr, ipbuf, sizeof(ipbuf));
            }
            if (ipbuf[0] != '\0') {
                int written = snprintf(addrs + pos, sizeof(addrs) - pos, "%s%s", pos > 0 ? "," : "", ipbuf);
                if (written > 0 && (size_t)written < sizeof(addrs) - pos) {
                    pos += (size_t)written;
                }
            }
        }

        callback(dev->name ? dev->name : "", dev->description ? dev->description : "", dev->flags, addrs, context);
    }

    pcap_freealldevs(alldevs);
    return true;
}
