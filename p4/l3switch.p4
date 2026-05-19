/* SPDX-License-Identifier: ANCL-1.0
 * Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
 * Academic use only · no commercial use · see LICENSE
 * AI-assisted development: Claude (Anthropic)
 */

#include <core.p4>
#include <v1model.p4>
#include "headers.p4"

// STRUCTURES ***********************************************************************

struct metadata {
    macAddr_t nextHopMac;
}

struct headers {
    ethernet_t ether;
    ipv4_t ipv4;
}

// PARSER ***************************************************************************

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ether);
        transition select(hdr.ether.type) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition accept;
    }

}

// CHECKSUM VERIFICATION *************************************************************

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply { }
}


// INGRESS ***************************************************************************

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t std_meta) {

    action drop() {
        mark_to_drop(std_meta);
    }

    action forward(bit<9>  egressPort, macAddr_t nextHopMac) {
        std_meta.egress_spec = egressPort;
        meta.nextHopMac = nextHopMac;
        hdr.ipv4.ttl = hdr.ipv4.ttl - 1;
    }

    table ipv4Lpm{
        key = {hdr.ipv4.dstAddr : lpm;}
        actions = {
            forward;
            drop;
        }
        size = 256;
        default_action = drop;
    }

    action rewriteMacs(macAddr_t srcMac) {
        hdr.ether.srcAddr = srcMac;
        hdr.ether.dstAddr = meta.nextHopMac;
    }

    table internalMacLookup{
        key = {std_meta.egress_spec: exact;}
        actions = { 
            rewriteMacs;
            drop;
        }
        size = 256;
        default_action = drop;
    }
     
    apply {
        if(hdr.ipv4.isValid()){
            if(ipv4Lpm.apply().hit){
                internalMacLookup.apply();
            }
        } else {
            drop();
        }
    }
}

// EGRESS **********************************************************************************

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t std_meta) {
    
    apply { }
}

// CHECKSUM COMPUTATION ********************************************************************

control MyComputeChecksum(inout headers hdr, inout metadata meta) {
    /* The IPv4 Header was changed, it needs new checksum*/
    apply { 
        update_checksum(
	        hdr.ipv4.isValid(),
            { hdr.ipv4.version,
	          hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16); }
}

// DEPARSER ********************************************************************************

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ether);
        packet.emit(hdr.ipv4);
    }
}

// SWITCH **********************************************************************************

V1Switch(
MyParser(),
MyVerifyChecksum(),
MyIngress(),
MyEgress(),
MyComputeChecksum(),
MyDeparser()
) main;