/* SPDX-License-Identifier: ANCL-1.0
 * Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
 * Academic use only · no commercial use · see LICENSE
 * AI-assisted development: Claude (Anthropic)
 *
 * sfc_ingress.p4 — SFC ingress router (d2)
 *
 * Responsibilities:
 *   1. Classify incoming traffic (src subnet + IP protocol → chain_id)
 *   2. Encapsulate the SFC header (chain_id, service_idx, qos, flags)
 *   3. Steer flows onto the correct path:
 *        BYPASS / BESTEFFORT → port 2 (direct to d4)
 *        CONTROLLED / CRITICAL → port 3 (via d3 firewall)
 *   4. Count packets per chain (P4 register, readable by controller)
 *   5. Route return traffic (subnet 2 → subnet 1) without SFC
 *
 * Port map:
 *   port 1 — d1 (subnet 1 access switch)
 *   port 2 — d4 (SFC egress, direct / best-effort path)
 *   port 3 — d3 (SFC firewall, controlled / critical path)
 */

#include <core.p4>
#include <v1model.p4>
#include "headers.p4"

const bit<9> PORT_D1 = 1;
const bit<9> PORT_D4 = 2;
const bit<9> PORT_D3 = 3;

// ── Structures ────────────────────────────────────────────────────────────────

struct metadata {
    bit<8>    chain_id;      // resolved by classify table
    bit<8>    service_idx;   // initial position in the chain
    bit<4>    qos;           // QoS class (copied into SFC header)
    bit<1>    auth_flag;     // set by auth_manager plugin via auth_table
    macAddr_t next_hop_mac;  // resolved by path_select or return_route
}

struct headers {
    ethernet_t ethernet;
    sfc_t      sfc;          // invalid on ingress; set valid by encap logic
    ipv4_t     ipv4;
}

// ── Parser ────────────────────────────────────────────────────────────────────
//
// d2 receives only plain Ethernet+IPv4 on all ports:
//   • port 1 (from d1): forward traffic, no SFC yet
//   • port 2 (from d4): return traffic, d4 already stripped any SFC

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t std_meta) {

    state start { transition parse_ethernet; }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.type) {
            TYPE_IPV4 : parse_ipv4;
            default   : accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }
}

// ── Checksum verification ─────────────────────────────────────────────────────

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

// ── Ingress ───────────────────────────────────────────────────────────────────

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t std_meta) {

    // Per-chain packet counter.  Indexed by chain_id (0 = BYPASS … 3 = CRITICAL).
    // The chain_monitor controller plugin reads these registers periodically and
    // can trigger chain reconfiguration when a threshold is exceeded.
    register<bit<32>>(4) chain_pkt_count;

    action drop() { mark_to_drop(std_meta); }

    // ── Classification ────────────────────────────────────────────────────────
    // Assigns every forward-direction packet to a service chain.
    // Key: source subnet (LPM) + IP protocol (exact) so the controller can
    // install rules like "TCP from subnet 1 → CONTROLLED" without needing
    // individual per-host entries.
    // Default: BESTEFFORT — unauthenticated or unmatched traffic still gets
    // some service rather than being silently dropped.
    action set_chain(bit<8> chain_id, bit<8> service_idx, bit<4> qos) {
        meta.chain_id    = chain_id;
        meta.service_idx = service_idx;
        meta.qos         = qos;
    }

    table classify {
        key = {
            hdr.ipv4.srcAddr  : lpm;
            hdr.ipv4.protocol : exact;
        }
        actions   = { set_chain; NoAction; }
        size      = 32;
        default_action = set_chain(CHAIN_BESTEFFORT, 1, QOS_BESTEFFORT);
    }

    // ── Path selection ────────────────────────────────────────────────────────
    // Maps chain_id → egress port + next-hop MAC.
    // This is the runtime reconfiguration point: the chain_monitor plugin
    // can change these entries (e.g., redirect chain 2 to the direct path
    // when d3 is overloaded) without touching classification rules.
    action set_egress(bit<9> port, macAddr_t next_hop_mac) {
        std_meta.egress_spec = port;
        meta.next_hop_mac    = next_hop_mac;
    }

    table path_select {
        key            = { meta.chain_id : exact; }
        actions        = { set_egress; drop; }
        size           = 4;
        default_action = drop;
    }

    // ── Return-traffic routing ────────────────────────────────────────────────
    // Used only when the packet arrives from d4 (port 2): subnet 2 → subnet 1.
    // Return traffic is never SFC-encapsulated — no chain processing needed.
    action route_back(bit<9> port, macAddr_t next_hop_mac) {
        std_meta.egress_spec = port;
        meta.next_hop_mac    = next_hop_mac;
    }

    table return_route {
        key            = { hdr.ipv4.dstAddr : lpm; }
        actions        = { route_back; drop; }
        size           = 16;
        default_action = drop;
    }

    // ── MAC rewrite ───────────────────────────────────────────────────────────
    // Sets src MAC from the egress port's own address, and dst MAC from
    // meta.next_hop_mac (filled by path_select or return_route).
    action rewrite_macs(macAddr_t src_mac) {
        hdr.ethernet.srcAddr = src_mac;
        hdr.ethernet.dstAddr = meta.next_hop_mac;
    }

    table mac_rewrite {
        key            = { std_meta.egress_spec : exact; }
        actions        = { rewrite_macs; drop; }
        size           = 8;
        default_action = drop;
    }

    apply {
        if (!hdr.ipv4.isValid()) { drop(); return; }

        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
        if (hdr.ipv4.ttl == 0) { drop(); return; }

        if (std_meta.ingress_port == PORT_D1) {
            // ── forward direction (subnet 1 → subnet 2) ───────────────────

            classify.apply();

            // Increment per-chain counter (register index = chain_id)
            bit<32> cnt;
            chain_pkt_count.read(cnt, (bit<32>)meta.chain_id);
            chain_pkt_count.write((bit<32>)meta.chain_id, cnt + 1);

            // SFC encapsulation — skipped only for BYPASS traffic
            if (meta.chain_id != CHAIN_BYPASS) {
                hdr.sfc.setValid();
                hdr.sfc.chain_id    = meta.chain_id;
                hdr.sfc.service_idx = meta.service_idx;
                hdr.sfc.qos         = meta.qos;
                hdr.sfc.auth        = meta.auth_flag;
                hdr.sfc.fw_passed   = 0;
                hdr.sfc.reserved    = 0;
                // Save the original EtherType so d4 can restore it on decap
                hdr.sfc.next_proto  = TYPE_IPV4;
                hdr.ethernet.type   = TYPE_SFC;
            }

            path_select.apply();

        } else {
            // ── return direction (subnet 2 → subnet 1, via port 2 from d4) ─
            return_route.apply();
        }

        mac_rewrite.apply();
    }
}

// ── Egress ────────────────────────────────────────────────────────────────────

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t std_meta) {
    apply { }
}

// ── Checksum computation ──────────────────────────────────────────────────────

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,  hdr.ipv4.ihl,      hdr.ipv4.diffserv,
              hdr.ipv4.totalLen, hdr.ipv4.identification,
              hdr.ipv4.flags,    hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,      hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,  hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

// ── Deparser ──────────────────────────────────────────────────────────────────

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.sfc);     // emitted only if setValid() was called
        packet.emit(hdr.ipv4);
    }
}

// ── Switch ────────────────────────────────────────────────────────────────────

V1Switch(
    MyParser(),
    MyVerifyChecksum(),
    MyIngress(),
    MyEgress(),
    MyComputeChecksum(),
    MyDeparser()
) main;
