/* SPDX-License-Identifier: ANCL-1.0
 * Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
 * Academic use only · no commercial use · see LICENSE
 * AI-assisted development: Claude (Anthropic)
 *
 * sfc_egress.p4 — SFC egress switch (d4)
 *
 * Responsibilities:
 *   1. Parse incoming packets — may carry an SFC header (from d2 or d3)
 *      or be plain IPv4 (return traffic from hosts to subnet 1)
 *   2. Remove the SFC header and restore the original EtherType
 *   3. Deliver to the correct host (subnet 2) or route back to d2 (subnet 1)
 *   4. Rewrite Ethernet MACs for each egress port
 *
 * Port map:
 *   port 1 — d2 (direct / best-effort path)
 *   port 2 — d3 (firewall path, active once sfc_firewall.p4 is deployed)
 *   port 3 — h4  (10.0.2.4)
 *   port 4 — h5  (10.0.2.5)
 *   port 5 — h6  (10.0.2.6)
 */

#include <core.p4>
#include <v1model.p4>
#include "headers.p4"

// ── Structures ────────────────────────────────────────────────────────────────

struct metadata {
    macAddr_t next_hop_mac;
}

struct headers {
    ethernet_t ethernet;
    sfc_t      sfc;      // valid when arriving from d2/d3; stripped before delivery
    ipv4_t     ipv4;
}

// ── Parser ────────────────────────────────────────────────────────────────────
//
// Two cases on the upstream ports (1, 2):
//   • ethernet.type == TYPE_SFC  — SFC-encapsulated packet from d2 or d3
//   • ethernet.type == TYPE_IPV4 — return path or BYPASS traffic (no SFC)
//
// On the host ports (3-5), packets always arrive as plain IPv4 (hosts send
// standard IP frames toward their gateway).

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t std_meta) {

    state start { transition parse_ethernet; }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.type) {
            TYPE_SFC  : parse_sfc;
            TYPE_IPV4 : parse_ipv4;
            default   : accept;
        }
    }

    state parse_sfc {
        packet.extract(hdr.sfc);
        transition select(hdr.sfc.next_proto) {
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

    action drop() { mark_to_drop(std_meta); }

    // ── Forwarding table ──────────────────────────────────────────────────────
    // LPM on IPv4 destination:
    //   subnet 2 hosts → ports 3-5 (direct delivery)
    //   subnet 1       → port 1    (return routing via d2)
    action do_forward(bit<9> port, macAddr_t next_hop_mac) {
        std_meta.egress_spec = port;
        meta.next_hop_mac    = next_hop_mac;
    }

    table forward {
        key            = { hdr.ipv4.dstAddr : lpm; }
        actions        = { do_forward; drop; }
        size           = 16;
        default_action = drop;
    }

    // ── MAC rewrite ───────────────────────────────────────────────────────────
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

        // SFC decapsulation — d4 is always the chain egress.
        // Restore the original EtherType saved in next_proto so that the
        // delivered frame looks exactly like a normal Ethernet+IPv4 frame
        // to the receiving host.
        if (hdr.sfc.isValid()) {
            hdr.ethernet.type = hdr.sfc.next_proto;
            hdr.sfc.setInvalid();
        }

        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
        if (hdr.ipv4.ttl == 0) { drop(); return; }

        forward.apply();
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
        packet.emit(hdr.sfc);     // setInvalid() was called — not emitted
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
