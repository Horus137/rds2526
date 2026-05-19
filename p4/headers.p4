/* SPDX-License-Identifier: ANCL-1.0
 * Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
 * Academic use only · no commercial use · see LICENSE
 * AI-assisted development: Claude (Anthropic)
 */

// TYPEDEFs

typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;

// CONSTs

const bit<16> TYPE_IPV4 = 0x800;

// EtherType 0x88B5 is the IEEE 802 "Local Experimental EtherType 1" — reserved
// for exactly this kind of academic/experimental in-network protocol.  Using it
// avoids clashing with any deployed standard while remaining distinguishable from
// the lab's own CPU-clone EtherType (0x1234).
const bit<16> TYPE_SFC  = 0x88B5;

// chain_id values — which service chain a packet belongs to.
// 0 (BYPASS) lets unauthenticated or internal-only packets skip SFC entirely;
// 1-3 map to increasing levels of treatment (more NFs, stricter policy).
const bit<8> CHAIN_BYPASS     = 0;
const bit<8> CHAIN_BESTEFFORT = 1;
const bit<8> CHAIN_CONTROLLED = 2;
const bit<8> CHAIN_CRITICAL   = 3;

// qos field values — carried inside the SFC header so every downstream NF
// can make scheduling/path decisions without re-inspecting the IP header.
const bit<4> QOS_BESTEFFORT  = 0;
const bit<4> QOS_CONTROLLED  = 4;  // bit 2 set
const bit<4> QOS_CRITICAL    = 8;  // bit 3 set

// HEADERs

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   type;
}

// SFC header — inserted at chain ingress (d2), removed at chain egress (d4).
//
// Wire layout (6 bytes = 48 bits):
//
//  0               1               2               3
//  0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7 0 1 2 3 4 5 6 7
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// |   chain_id    |  service_idx  |    qos    |A|F|r|  next_proto  |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+---+---+---+-+-+-+-+-+-+-+-+-+-+
// |  next_proto (cont)            |
// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//
// chain_id    (8)  — which service chain (BYPASS / BESTEFFORT / CONTROLLED / CRITICAL)
// service_idx (8)  — position in the chain; starts high, decremented by each NF.
//                    Inspired by NSH Service Index (RFC 8300 §2.2).  When it
//                    reaches 0 the egress node knows this is the last hop and
//                    removes the header.
// qos         (4)  — QoS class; redundant with chain_id but lets NFs make
//                    scheduling decisions with a single-field read.
// auth        (1)  — set by the controller after successful host authentication;
//                    prevents re-authentication on every packet.
// fw_passed   (1)  — set by d3 firewall after a flow clears stateful inspection;
//                    lets d4 skip re-inspection on subsequent packets of same flow.
// reserved    (2)  — must be zero; reserved for future flags (e.g., OAM bit).
// next_proto  (16) — EtherType of the encapsulated payload (0x0800 = IPv4).
//                    Needed so the egress node can restore the correct EtherType
//                    after removing the SFC header without inspecting the payload.
header sfc_t {
    bit<8>  chain_id;
    bit<8>  service_idx;
    bit<4>  qos;
    bit<1>  auth;
    bit<1>  fw_passed;
    bit<2>  reserved;
    bit<16> next_proto;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}