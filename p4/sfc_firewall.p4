/* SPDX-License-Identifier: ANCL-1.0
 * Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
 * Academic use only · no commercial use · see LICENSE
 * AI-assisted development: Claude (Anthropic)
 *
 * sfc_firewall.p4 — SFC firewall node (d3)
 *
 * Responsibilities:
 *   1. Receive SFC-encapsulated packets from d2 (port 1)
 *   2. Apply a two-level firewall:
 *        Level 1 — ACL whitelist (exact match, controller-managed)
 *        Level 2 — Bloom-filter stateful inspection (two hash functions,
 *                  two register arrays; no false negatives on known flows)
 *   3. Unknown flows are forwarded to the cNF (port 3) for deep inspection
 *   4. Packets returning from the cNF with fw_passed=1 are added to the
 *      bloom filter and forwarded to d4
 *   5. Packets rejected by the cNF (fw_passed=0) are dropped
 *   6. Decrement SFC service_idx on the path to d4 (d3 is a service node)
 *
 * Port map:
 *   port 1 — d2  (firewall-path ingress)
 *   port 2 — d4  (firewall-path egress)
 *   port 3 — cNF (Docker container for stateful deep inspection)
 *
 * Bloom filter:
 *   Flow key: (IPv4 srcAddr, dstAddr, protocol)
 *   Size:     4096 entries per array (two arrays → crc32 and crc16 indices)
 *   Entries are 8-bit in bmv2 for portability (only values 0/1 are written).
 *   False-positive rate ≈ (1 − e^(−kn/m))^k ≈ 0.02 at 1000 flows (k=2, m=4096).
 *   False positives cause a flow to bypass the cNF — acceptable for demo;
 *   the whitelist prevents known-good flows from ever reaching the bloom check.
 *
 * Security note:
 *   The fw_passed flag in incoming packets from d2 is always reset to 0.
 *   Only the cNF (via port 3) can set it to 1; d2 / hosts cannot bypass
 *   the firewall by pre-setting the flag.
 */

#include <core.p4>
#include <v1model.p4>
#include "headers.p4"

const bit<9> PORT_D2  = 1;
const bit<9> PORT_D4  = 2;
const bit<9> PORT_CNF = 3;

// Fixed next-hop MACs (topology constants — these ports never change)
// d4 port-2 MAC: cc:00:00:00:04:02  (firewall-path port on d4)
// cNF MAC:       aa:00:00:00:03:01
const macAddr_t MAC_D4_PORT2 = 48w0xcc0000000402;
const macAddr_t MAC_CNF      = 48w0xaa0000000301;

// ── Structures ────────────────────────────────────────────────────────────────

struct metadata {
    macAddr_t next_hop_mac;
    bit<32>   bloom_h1;    // crc32 index into bloom filter array 1
    bit<32>   bloom_h2;    // crc16 index into bloom filter array 2
}

struct headers {
    ethernet_t ethernet;
    sfc_t      sfc;
    ipv4_t     ipv4;
}

// ── Parser ────────────────────────────────────────────────────────────────────
//
// All packets at d3 are SFC-encapsulated (from d2 or returning from cNF).
// A non-SFC frame is an error; the default 'accept' lets the ingress drop it.

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t std_meta) {

    state start { transition parse_ethernet; }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.type) {
            TYPE_SFC  : parse_sfc;
            default   : accept;         // non-SFC dropped in ingress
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

    // ── Bloom filter registers ────────────────────────────────────────────────
    // Two independent arrays indexed by different hash functions.
    // A flow is "known" iff both bits are 1 (standard 2-hash bloom filter).
    // 8-bit entries used instead of bit<1> for bmv2 portability.
    register<bit<8>>(4096) bloom1;
    register<bit<8>>(4096) bloom2;

    action drop() { mark_to_drop(std_meta); }

    // ── ACL whitelist ─────────────────────────────────────────────────────────
    // Exact match on the 3-tuple (srcIP, dstIP, protocol).
    // Entries are installed by the firewall_manager controller plugin.
    // A hit bypasses the bloom filter entirely — whitelisted flows pay zero
    // per-packet cost beyond this single table lookup.
    // The whitelist can be modified at runtime without restarting the network
    // (the controller calls WriteTableEntry / DeleteTableEntry via P4Runtime).
    table acl_whitelist {
        key = {
            hdr.ipv4.srcAddr  : exact;
            hdr.ipv4.dstAddr  : exact;
            hdr.ipv4.protocol : exact;
        }
        actions        = { NoAction; }
        size           = 256;
        default_action = NoAction;
    }

    // ── MAC rewrite ───────────────────────────────────────────────────────────
    action rewrite_macs(macAddr_t src_mac) {
        hdr.ethernet.srcAddr = src_mac;
        hdr.ethernet.dstAddr = meta.next_hop_mac;
    }

    table mac_rewrite {
        key            = { std_meta.egress_spec : exact; }
        actions        = { rewrite_macs; drop; }
        size           = 4;
        default_action = drop;
    }

    apply {
        // Drop anything that is not a valid SFC+IPv4 frame
        if (!hdr.sfc.isValid() || !hdr.ipv4.isValid()) { drop(); return; }

        // Compute bloom filter indices once; reused on both read and write paths.
        // Flow key = (srcAddr, dstAddr, protocol) — bidirectional flows get
        // separate entries (intentional: each direction is checked independently).
        hash(meta.bloom_h1, HashAlgorithm.crc32, (bit<32>)0,
             { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, hdr.ipv4.protocol },
             (bit<32>)4096);
        hash(meta.bloom_h2, HashAlgorithm.crc16, (bit<32>)0,
             { hdr.ipv4.srcAddr, hdr.ipv4.dstAddr, hdr.ipv4.protocol },
             (bit<32>)4096);

        // Initialized to false; set to true on any approved path.
        // A drop() + return earlier in the apply guarantees this is always
        // assigned before use — the explicit init silences the P4 compiler.
        bool send_to_d4 = false;

        if (std_meta.ingress_port == PORT_D2) {
            // ── incoming from d2 — apply firewall ─────────────────────────

            // Never trust fw_passed from the upstream direction.
            // A host that pre-sets fw_passed=1 would otherwise bypass both checks.
            hdr.sfc.fw_passed = 0;

            if (acl_whitelist.apply().hit) {
                // Level 1 hit: whitelisted flow — allow immediately
                hdr.sfc.fw_passed = 1;
                send_to_d4 = true;

            } else {
                // Level 2: bloom filter check
                bit<8> b1;
                bit<8> b2;
                bloom1.read(b1, meta.bloom_h1);
                bloom2.read(b2, meta.bloom_h2);

                if (b1 == 1 && b2 == 1) {
                    // Known flow — allow (possible false positive, acceptable)
                    hdr.sfc.fw_passed = 1;
                    send_to_d4 = true;
                } else {
                    // Unknown flow — forward to cNF for stateful deep inspection.
                    // service_idx is NOT decremented here: d3's NF work is not
                    // done until the cNF clears the flow and the packet returns.
                    std_meta.egress_spec = PORT_CNF;
                    meta.next_hop_mac    = MAC_CNF;
                }
            }

        } else if (std_meta.ingress_port == PORT_CNF) {
            // ── returning from cNF ────────────────────────────────────────
            // The cNF sets fw_passed=1 to approve, 0 to reject.
            // No other port can set this flag (see PORT_D2 branch above).
            if (hdr.sfc.fw_passed == 1) {
                // Write both bloom filter positions to admit this flow next time
                bloom1.write(meta.bloom_h1, 1);
                bloom2.write(meta.bloom_h2, 1);
                send_to_d4 = true;
            } else {
                drop();
                return;
            }

        } else {
            drop();
            return;
        }

        if (send_to_d4) {
            // d3 has done its NF work — decrement service index before handing off
            hdr.sfc.service_idx  = hdr.sfc.service_idx - 1;
            std_meta.egress_spec = PORT_D4;
            meta.next_hop_mac    = MAC_D4_PORT2;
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
// IPv4 header is not modified at d3 (no TTL decrement — d3 is not an L3 router).
// No checksum update needed.

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}

// ── Deparser ──────────────────────────────────────────────────────────────────

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.sfc);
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
