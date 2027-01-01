#ifndef ICE_CPCAP_H
#define ICE_CPCAP_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <pcap/pcap.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ice_pcap_packet {
    double timestamp;
    uint32_t wire_length;
    uint32_t captured_length;
    const uint8_t *data;
} ice_pcap_packet_t;

typedef struct ice_pcap_stats {
    uint64_t received;
    uint64_t dropped;
    uint64_t if_dropped;
} ice_pcap_stats_t;

/// Opens a live libpcap handle with full configuration (rfmon, promisc, immediate, snaplen, buffer, optional datalink & BPF filter).
/// Reading from it never waits. Wait for `ice_pcap_descriptor` to have something instead.
/// Returns NULL on failure and writes a human-readable message into `errbuf`.
pcap_t *ice_pcap_open_live(
    const char *device,
    bool rfmon,
    bool promiscuous,
    int32_t snaplen,
    int32_t buffer_bytes,
    int32_t desired_datalink, // -1 to keep default
    const char *bpf_filter,   // NULL or empty for no filter
    char *errbuf,
    size_t errbuf_size
);

/// Reads the next packet.
/// Returns: 1 = packet available in `out_packet`, 0 = none right now, -1 = error, -2 = breakloop / EOF.
int ice_pcap_next_packet(
    pcap_t *handle,
    ice_pcap_packet_t *out_packet,
    char *errbuf,
    size_t errbuf_size
);

/// What went wrong last with this handle.
void ice_pcap_last_error(pcap_t *handle, char *errbuf, size_t errbuf_size);

/// What can be read from once there are packets.
int ice_pcap_descriptor(pcap_t *handle);

/// Returns the active link-layer header type (DLT_*).
int32_t ice_pcap_datalink(pcap_t *handle);

/// Fetches kernel BPF capture statistics. Returns true on success.
bool ice_pcap_get_stats(pcap_t *handle, ice_pcap_stats_t *out_stats);

/// Makes the next `ice_pcap_next_packet` return -2. May come from another thread.
void ice_pcap_break(pcap_t *handle);

/// Closes the libpcap handle.
void ice_pcap_close(pcap_t *handle);

/// Validates a BPF filter expression against a given link type (DLT_*) without opening a live device.
/// Returns true if valid; otherwise writes the compiler error to `errbuf`.
bool ice_pcap_validate_bpf(
    int32_t linktype,
    int32_t snaplen,
    const char *bpf_filter,
    char *errbuf,
    size_t errbuf_size
);

typedef void (*ice_pcap_if_callback)(
    const char *name,
    const char *description,
    uint32_t flags,
    const char *addresses_csv,
    void *context
);

/// Enumerates network interfaces visible to libpcap.
bool ice_pcap_list_interfaces(
    ice_pcap_if_callback callback,
    void *context,
    char *errbuf,
    size_t errbuf_size
);

#ifdef __cplusplus
}
#endif

#endif // ICE_CPCAP_H
