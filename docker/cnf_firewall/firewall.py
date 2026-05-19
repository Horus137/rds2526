#!/usr/bin/env python3
"""
firewall.py — cNF stateful firewall for the SFC pipeline.

Attached to d3 port 3 via a veth pair.
P4Host renames the default interface to "eth0" inside the namespace.
Pass a different interface name as argv[1] to override (e.g. in Docker).

Packet flow:
  d3 → eth0  : SFC-encapsulated frame  (fw_passed = 0)
  eth0 → d3  : same frame, fw_passed = 1 (if allowed) or dropped

SFC header layout (5 bytes, starting at Ethernet byte 14):
  byte 14 : chain_id
  byte 15 : service_idx
  byte 16 : [ qos(7:4) | auth(3) | fw_passed(2) | reserved(1:0) ]
  byte 17 : next_proto high byte
  byte 18 : next_proto low byte

After the SFC header, IPv4 starts at byte 19.

Stateful policy:
  - NEW flows  → logged and ALLOWED (bloom filter in d3 will learn them)
  - KNOWN flows → already cleared by bloom filter, never reaches cNF
  - Expired flows (> TIMEOUT seconds idle) are removed from the state table
"""

import socket
import struct
import time
import logging
import sys

logging.basicConfig(
    level=logging.INFO,
    format='[cNF] %(asctime)s %(message)s',
    datefmt='%H:%M:%S',
    stream=sys.stdout,
)
log = logging.getLogger()

# ── Constants ─────────────────────────────────────────────────────────────────

# P4Host (p4_mininet.py) renames the default interface to "eth0".
# Pass a different name as argv[1] if running outside Mininet (e.g. Docker).
IFACE         = sys.argv[1] if len(sys.argv) > 1 else "eth0"
SFC_ETHERTYPE = 0x88B5
OWN_MAC       = bytes.fromhex("aa0000000301")   # aa:00:00:00:03:01
ETH_P_ALL     = 0x0003

CONNECTION_TIMEOUT = 60   # seconds before an idle flow is removed

# ── Parsing ───────────────────────────────────────────────────────────────────

def parse_sfc(data):
    """Return (chain_id, service_idx, qos, auth, fw_passed, next_proto)."""
    b = 14
    chain_id    = data[b]
    service_idx = data[b + 1]
    byte2       = data[b + 2]
    qos         = (byte2 >> 4) & 0x0F
    auth        = (byte2 >> 3) & 0x01
    fw_passed   = (byte2 >> 2) & 0x01
    next_proto  = struct.unpack('!H', data[b + 3: b + 5])[0]
    return chain_id, service_idx, qos, auth, fw_passed, next_proto


def parse_ipv4(data, offset=19):
    """Return (src_ip, dst_ip, protocol, src_port, dst_port)."""
    ihl      = (data[offset] & 0x0F) * 4
    protocol = data[offset + 9]
    src_ip   = socket.inet_ntoa(data[offset + 12: offset + 16])
    dst_ip   = socket.inet_ntoa(data[offset + 16: offset + 20])
    src_port = dst_port = 0
    l4 = offset + ihl
    if protocol in (6, 17) and len(data) >= l4 + 4:
        src_port = struct.unpack('!H', data[l4:     l4 + 2])[0]
        dst_port = struct.unpack('!H', data[l4 + 2: l4 + 4])[0]
    return src_ip, dst_ip, protocol, src_port, dst_port

# ── Packet manipulation ───────────────────────────────────────────────────────

def set_fw_passed(data, value=1):
    """Set fw_passed bit (bit 2 of byte 16)."""
    buf = bytearray(data)
    if value:
        buf[16] = buf[16] | 0x04
    else:
        buf[16] = buf[16] & 0xFB
    return bytes(buf)


def swap_macs(data):
    """Swap Ethernet src/dst so the reply goes back to d3."""
    buf = bytearray(data)
    tmp      = bytes(buf[0:6])
    buf[0:6] = buf[6:12]
    buf[6:12] = tmp
    return bytes(buf)

# ── Stateful inspection ───────────────────────────────────────────────────────

# flow_key → Unix timestamp of last packet
_state: dict = {}


def inspect(src_ip, dst_ip, protocol, src_port, dst_port) -> bool:
    """
    Stateful firewall decision.

    Current policy: allow all new flows, track state, expire idle entries.
    To block a flow, return False here; d3 will drop the packet.
    """
    now  = time.time()

    # Remove expired entries
    expired = [k for k, t in _state.items() if now - t > CONNECTION_TIMEOUT]
    for k in expired:
        del _state[k]

    flow = (src_ip, dst_ip, protocol, src_port, dst_port)
    is_new = flow not in _state
    _state[flow] = now

    proto = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(protocol, f'proto={protocol}')
    if is_new:
        log.info("NEW  %s  %s:%d → %s:%d  ALLOW",
                 proto, src_ip, src_port, dst_ip, dst_port)
    else:
        log.debug("KNOWN %s %s:%d → %s:%d",
                  proto, src_ip, src_port, dst_ip, dst_port)

    return True   # change to False to block specific flows

# ── Main loop ─────────────────────────────────────────────────────────────────

def main():
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                         socket.htons(ETH_P_ALL))
    sock.bind((IFACE, 0))
    log.info("listening on %s  (SFC EtherType 0x%04x)", IFACE, SFC_ETHERTYPE)

    while True:
        data, _ = sock.recvfrom(65535)

        # Ignore frames we sent (src MAC = our own MAC)
        if data[6:12] == OWN_MAC:
            continue

        # Only handle SFC frames
        if struct.unpack('!H', data[12:14])[0] != SFC_ETHERTYPE:
            continue

        # Need at least: 14 eth + 5 sfc + 20 ipv4 = 39 bytes
        if len(data) < 39:
            continue

        chain_id, service_idx, qos, auth, fw_passed, next_proto = parse_sfc(data)

        try:
            src_ip, dst_ip, protocol, src_port, dst_port = parse_ipv4(data)
        except Exception as e:
            log.warning("IPv4 parse error: %s", e)
            continue

        log.debug("chain=%d idx=%d qos=%d  %s:%d→%s:%d",
                  chain_id, service_idx, qos,
                  src_ip, src_port, dst_ip, dst_port)

        if inspect(src_ip, dst_ip, protocol, src_port, dst_port):
            reply = set_fw_passed(data, value=1)
            reply = swap_macs(reply)
            sock.send(reply)
        # else: drop — send nothing, d3 never forwards the packet


if __name__ == '__main__':
    main()
