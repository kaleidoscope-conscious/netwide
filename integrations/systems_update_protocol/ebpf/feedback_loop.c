// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>

#define MAX_PAYLOAD 1500
#define RINGBUF_SIZE (1 << 24)  // 16 MB

// Event from kernel → userspace (packet match)
struct packet_event {
    __u32 rule_id;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u32 seq;
    __u32 ack;
    __u32 payload_len;
    __u8 payload[MAX_PAYLOAD];   // actual packet data
};

// Response from userspace → kernel (modified packet)
struct modify_response {
    __u32 flow_id;
    __u8 action;                 // 0=keep, 1=replace, 2=drop
    __u8 new_payload[MAX_PAYLOAD];
    __u32 new_len;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE);
} pending_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_SIZE);
} response_ring SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct modify_response);
} pending_mods SEC(".maps");

SEC("xdp")
int xdp_feedback(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != __constant_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;
    if (ip->protocol != IPPROTO_TCP) return XDP_PASS;

    struct tcphdr *tcp = (void *)(ip + 1);
    if ((void *)(tcp + 1) > data_end) return XDP_PASS;

    __u32 tcp_hdr_len = tcp->doff * 4;
    if (tcp_hdr_len < sizeof(struct tcphdr)) return XDP_PASS;
    
    void *payload_start = (void *)tcp + tcp_hdr_len;
    if (payload_start > data_end) return XDP_PASS;

    __u32 flow_id = (ip->saddr ^ ip->daddr ^ tcp->source ^ tcp->dest) & 0xFFFF;

    // Check if we have a pending modification for this flow
    struct modify_response *resp = bpf_map_lookup_elem(&pending_mods, &flow_id);
    if (resp) {
        if (resp->action == 2) {
            // Drop action
            return XDP_DROP;
        }

        if (resp->action == 1) {
            // Direct In-Kernel Packet Payload Rewriting
            __u32 new_len = resp->new_len;
            if (new_len > MAX_PAYLOAD) new_len = MAX_PAYLOAD;

            // Verify packet bounds before writing
            if (payload_start + new_len <= data_end) {
                for (int i = 0; i < 256; i++) {
                    if ((__u32)i >= new_len) break;
                    if (payload_start + i + 1 > data_end) break;
                    *((__u8 *)(payload_start + i)) = resp->new_payload[i];
                }

                // Update IP total length
                ip->tot_len = bpf_htons(sizeof(struct iphdr) + tcp_hdr_len + new_len);

                // Recalculate IP Checksum
                ip->check = 0;
                __u32 csum = 0;
                __u16 *ip_words = (__u16 *)ip;
                #pragma unroll
                for (int i = 0; i < (int)(sizeof(struct iphdr) / 2); i++) {
                    csum += ip_words[i];
                }
                while (csum >> 16) {
                    csum = (csum & 0xFFFF) + (csum >> 16);
                }
                ip->check = ~csum;

                return XDP_TX;
            }
        }

        return XDP_PASS;
    }

    // Securely calculate payload length
    __u32 payload_len = (__u32)(data_end - payload_start);
    if (payload_len > MAX_PAYLOAD) payload_len = MAX_PAYLOAD;

    // Send packet event to userspace ring buffer
    struct packet_event *e = bpf_ringbuf_reserve(&pending_events, sizeof(*e), 0);
    if (!e) return XDP_PASS;

    e->rule_id = 0;
    e->src_ip = ip->saddr;
    e->dst_ip = ip->daddr;
    e->src_port = tcp->source;
    e->dst_port = tcp->dest;
    e->seq = bpf_ntohl(tcp->seq);
    e->ack = bpf_ntohl(tcp->ack_seq);
    e->payload_len = payload_len;
    
    bpf_probe_read_kernel(e->payload, payload_len & (MAX_PAYLOAD - 1), payload_start);
    bpf_ringbuf_submit(e, 0);

    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
