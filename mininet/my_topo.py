#!/usr/bin/env python3
# SPDX-License-Identifier: ANCL-1.0
# Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
# Academic use only · no commercial use · see LICENSE
# AI-assisted development: Claude (Anthropic)

from mininet.net import Mininet
from mininet.topo import Topo
from mininet.log import setLogLevel, info
from mininet.cli import CLI
from mininet.link import TCLink

from p4_mininet import P4Host
from p4runtime_switch import P4RuntimeSwitch

import argparse
import os
from time import sleep

# Absolute path to the cNF firewall script (docker/cnf_firewall/firewall.py)
_REPO_ROOT  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CNF_SCRIPT  = os.path.join(_REPO_ROOT, 'docker', 'cnf_firewall', 'firewall.py')

def host_mac(net, n):
    return f"aa:00:00:00:{net:02x}:{n:02x}"

def host_ip(net, dev, mask):
    return f"10.0.{net}.{dev}/{mask}"

def device_mac(id, port):
    return f"cc:00:00:00:{id:02x}:{port:02x}"


# ─────────────────────────────────────────────────────────────────────────────
#  Topology overview
#
#  [Subnet 1: 10.0.1.0/24]              [Subnet 2: 10.0.2.0/24]
#   h1  h2  h3                            h4  h5  h6
#     \  |  /                               \  |  /
#      d1 (L2 access)                    d4 (SFC egress + L2)
#       |                               /            \
#      d2 (SFC ingress + L3)──────────(port2, 2ms,1%)  \
#       |                                        (port2, 3ms)
#      (port3, 3ms)                              /
#       d3 (SFC firewall)────────────────────────
#        |
#       cnf (cNF — Docker container via veth)
#
#  Two alternative paths from subnet 1 to subnet 2:
#    Chain BESTEFFORT  : d1 → d2 → d4          (2 ms, 1 % loss)
#    Chain CONTROLLED/
#          CRITICAL   : d1 → d2 → d3 → d4      (6 ms, 0 % loss)
#
#  The deliberate loss on the direct path makes best-effort traffic
#  measurably inferior, which lets us demonstrate QoS differentiation in
#  tests without needing real congestion.
# ─────────────────────────────────────────────────────────────────────────────

class MyTopo(Topo):
    def __init__(self,
                sw_path,
                thrift_port,
                grpc_port,
                **opts):

        super().__init__(**opts)

        # ── devices ───────────────────────────────────────────────────────────
        # d1: L2 access switch for subnet 1.  Self-learning; no SFC awareness.
        d1 = self.addSwitch("d1", sw_path=sw_path,
                            thrift_port=thrift_port,
                            grpc_port=grpc_port,
                            device_id=1, cpu_port=510)

        # d2: SFC ingress router.  Classifies traffic, encapsulates SFC header,
        # marks QoS, and steers flows onto one of two paths.  Also handles L3
        # forwarding between the two subnets.
        d2 = self.addSwitch("d2", sw_path=sw_path,
                            thrift_port=thrift_port+1,
                            grpc_port=grpc_port+1,
                            device_id=2, cpu_port=510)

        # d3: SFC firewall.  Runs bloom-filter stateful inspection and the ACL
        # whitelist.  Has a dedicated port (3) for the cNF so unknown flows can
        # be forwarded to the container for deep inspection.
        d3 = self.addSwitch("d3", sw_path=sw_path,
                            thrift_port=thrift_port+2,
                            grpc_port=grpc_port+2,
                            device_id=3, cpu_port=510)

        # d4: SFC egress switch for subnet 2.  Removes the SFC header and
        # delivers packets to hosts.  Also handles return traffic (subnet 2 →
        # subnet 1) as a plain L3 router — no SFC on the return path.
        d4 = self.addSwitch("d4", sw_path=sw_path,
                            thrift_port=thrift_port+3,
                            grpc_port=grpc_port+3,
                            device_id=4, cpu_port=510)

        # ── hosts subnet 1: 10.0.1.0/24 ──────────────────────────────────────
        h1 = self.addHost("h1", ip=host_ip(1, 1, 24), mac=host_mac(1, 1))
        h2 = self.addHost("h2", ip=host_ip(1, 2, 24), mac=host_mac(1, 2))
        h3 = self.addHost("h3", ip=host_ip(1, 3, 24), mac=host_mac(1, 3))

        # ── hosts subnet 2: 10.0.2.0/24 ──────────────────────────────────────
        h4 = self.addHost("h4", ip=host_ip(2, 4, 24), mac=host_mac(2, 4))
        h5 = self.addHost("h5", ip=host_ip(2, 5, 24), mac=host_mac(2, 5))
        h6 = self.addHost("h6", ip=host_ip(2, 6, 24), mac=host_mac(2, 6))

        # ── cNF (Docker container network function) ───────────────────────────
        # During development this is a plain Mininet host running a Python
        # firewall script.  At demo time, replace this host with an actual
        # Docker container attached via a veth pair to d3 port 3.
        # IP 10.0.3.1/24 is a dedicated management subnet; the cNF itself
        # operates at L2 via raw sockets and does not need IP routing.
        cnf = self.addHost("cnf", ip="10.0.3.1/24", mac="aa:00:00:00:03:01")

        # ── access links: hosts → d1 ──────────────────────────────────────────
        self.addLink(h1, d1, port2=1, addr2=device_mac(1, 1))
        self.addLink(h2, d1, port2=2, addr2=device_mac(1, 2))
        self.addLink(h3, d1, port2=3, addr2=device_mac(1, 3))

        # ── access links: hosts → d4 ──────────────────────────────────────────
        # Ports 3-5 are host-facing; ports 1-2 are uplinks (direct and firewall).
        self.addLink(h4, d4, port2=3, addr2=device_mac(4, 3))
        self.addLink(h5, d4, port2=4, addr2=device_mac(4, 4))
        self.addLink(h6, d4, port2=5, addr2=device_mac(4, 5))

        # ── cNF link: cnf → d3 port 3 ────────────────────────────────────────
        self.addLink(cnf, d3, port2=3, addr2=device_mac(3, 3))

        # ── backbone ──────────────────────────────────────────────────────────

        # d1 (port 4) ↔ d2 (port 1): subnet 1 access uplink
        self.addLink(d1, d2,
                     port1=4, port2=1,
                     addr1=device_mac(1, 4), addr2=device_mac(2, 1),
                     delay='5ms')

        # d2 (port 2) ↔ d4 (port 1): DIRECT / best-effort path.
        # 2 ms + 1 % loss: faster hop count but unreliable — fits best-effort
        # semantics and makes path quality differences measurable in tests.
        self.addLink(d2, d4,
                     port1=2, port2=1,
                     addr1=device_mac(2, 2), addr2=device_mac(4, 1),
                     delay='2ms', loss=1)

        # d2 (port 3) ↔ d3 (port 1): FIREWALL path ingress.
        # No loss; controlled/critical traffic must not be dropped en route.
        self.addLink(d2, d3,
                     port1=3, port2=1,
                     addr1=device_mac(2, 3), addr2=device_mac(3, 1),
                     delay='3ms')

        # d3 (port 2) ↔ d4 (port 2): FIREWALL path egress.
        self.addLink(d3, d4,
                     port1=2, port2=2,
                     addr1=device_mac(3, 2), addr2=device_mac(4, 2),
                     delay='3ms')


def main():
    parser = argparse.ArgumentParser(description='SFC topology')
    parser.add_argument('--behavioral-exe',
                        help='Path to behavioral executable',
                        type=str, action="store", default='simple_switch_grpc')
    parser.add_argument('--thrift-port',
                        help='Thrift server base port',
                        type=int, action="store", default=9090)
    parser.add_argument('--grpc-port',
                        help='gRPC server base port',
                        type=int, action="store", default=50051)
    args = parser.parse_args()

    topo = MyTopo(args.behavioral_exe, args.thrift_port, args.grpc_port)

    net = Mininet(topo=topo,
                  host=P4Host,
                  switch=P4RuntimeSwitch,
                  controller=None,
                  link=TCLink)

    net.start()
    sleep(1)

    # ── subnet 1 gateway config ───────────────────────────────────────────────
    # Gateway IP  10.0.1.254 resolves to d2 port 1 MAC.
    # d2 is the L3 ingress router; its port 1 MAC (cc:00:00:00:02:01) is the
    # MAC that d1 will see as the destination when forwarding toward d2.
    GW1_IP  = "10.0.1.254"
    GW1_MAC = device_mac(2, 1)   # cc:00:00:00:02:01

    for h in ("h1", "h2", "h3"):
        host = net.get(h)
        host.cmd(f"ip route replace default via {GW1_IP}")
        host.cmd(f"arp -s {GW1_IP} {GW1_MAC}")

    # ── subnet 2 gateway config ───────────────────────────────────────────────
    # Gateway IP  10.0.2.254 resolves to d4 port 1 MAC.
    # d4 is the SFC egress and also the L3 router for return traffic
    # (subnet 2 → subnet 1).  Port 1 (cc:00:00:00:04:01) is its upstream
    # interface toward d2, so it naturally acts as the "router MAC" that
    # hosts use as their default gateway.  d4's P4 program will recognise
    # packets whose dst MAC = device_mac(4,1) as needing L3 routing.
    GW2_IP  = "10.0.2.254"
    GW2_MAC = device_mac(4, 1)   # cc:00:00:00:04:01

    for h in ("h4", "h5", "h6"):
        host = net.get(h)
        host.cmd(f"ip route replace default via {GW2_IP}")
        host.cmd(f"arp -s {GW2_IP} {GW2_MAC}")

    # ── cNF firewall ─────────────────────────────────────────────────────────
    # The cNF host is a Linux network namespace (equivalent to a container).
    # We start the Python firewall script inside it; for the actual Docker demo,
    # build the image and run:
    #   docker build -t cnf_firewall docker/cnf_firewall/
    #   docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW \
    #              --network=none cnf_firewall
    # then move the cnf-eth0 veth into the container's namespace.
    cnf = net.get("cnf")
    cnf.cmd(f"python3 {CNF_SCRIPT} > /tmp/cnf.log 2>&1 &")
    print("cNF firewall started  (logs → /tmp/cnf.log)")
    print("Ready !")

    CLI(net)
    net.stop()


if __name__ == '__main__':
    setLogLevel('info')
    main()
