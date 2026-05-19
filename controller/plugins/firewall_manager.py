#!/usr/bin/env python3
# SPDX-License-Identifier: ANCL-1.0
# Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
# Academic use only · no commercial use · see LICENSE
# AI-assisted development: Claude (Anthropic)
"""
firewall_manager.py — Runtime ACL whitelist management and host authentication.

Responsibilities:
  1. ACL whitelist on d3:
       whitelist_add()    — installs a NoAction entry in d3's acl_whitelist table
       whitelist_remove() — deletes an entry from d3's acl_whitelist table
       Both can be called at runtime without restarting the network, satisfying
       the "firewall whitelist modifiable at runtime" requirement.

  2. Host authentication (simplified):
       Subscribes to MAC_LEARNED events from self_learning.
       When a new host is seen on d1 for the first time, a timer fires after
       AUTH_DELAY seconds and:
         a. Installs ICMP whitelist entries for that host in d3's acl_whitelist
            (bypasses the bloom-filter check for future ICMP flows from that host)
         b. Emits FLOW_AUTHENTICATED so other plugins can react

       This models the "unauthenticated traffic passes through firewall inspection;
       after successful authentication, whitelist rules are installed" contract from
       the enunciado.  The actual credential check is a no-op here; a real
       implementation would validate a pre-shared key from the packet payload.
"""

import threading

import grpc

from plugin_base import PluginBase

AUTH_DELAY = 5   # seconds after first sight before "authenticating" a host

# Protocols to whitelist per authenticated host (src→dst pairs)
# ICMP (1) is whitelisted; TCP/UDP still go through the bloom filter.
_WHITELIST_PROTOCOLS = [1]   # ICMP

# Subnet 2 destinations
_SUBNET2_HOSTS = ['10.0.2.4', '10.0.2.5', '10.0.2.6']


class FirewallManager(PluginBase):

    def info(self):
        return {
            'name':        'firewall_manager',
            'description': 'Runtime ACL whitelist and host authentication for d3.',
        }

    def startup(self, ctrl, build_dir, config_dir):
        self._ctrl          = ctrl
        self._authenticated = set()   # host IPs already processed

        ctrl.subscribe(PluginBase.MAC_LEARNED,
                       self.on_mac_learned,
                       self.info()['name'])
        self.logger.info("started — AUTH_DELAY=%ds", AUTH_DELAY)

    # ── MAC_LEARNED handler ───────────────────────────────────────────────────

    def on_mac_learned(self, event):
        """
        Called when self_learning sees a new source MAC on d1.
        Infers the host IP from the Mininet MAC convention
        (aa:00:00:00:<net>:<dev> → 10.0.<net>.<dev>) and schedules auth.
        """
        mac  = event['mac']     # e.g. 'aa:00:00:00:01:01'
        port = event['port']

        parts = mac.split(':')
        # Only process subnet-1 hosts (net byte = 01, port 1-3 on d1)
        if parts[0] != 'aa' or parts[3] != '00':
            return
        net = int(parts[4], 16)
        dev = int(parts[5], 16)
        if net != 1 or port not in (1, 2, 3):
            return

        host_ip = f'10.0.{net}.{dev}'
        if host_ip in self._authenticated:
            return

        self.logger.info("new host %s (MAC %s port %d) — auth in %ds",
                         host_ip, mac, port, AUTH_DELAY)
        t = threading.Timer(AUTH_DELAY, self._authenticate, args=[host_ip])
        t.daemon = True
        t.start()

    # ── Authentication ────────────────────────────────────────────────────────

    def _authenticate(self, host_ip):
        """
        Simulate successful authentication: install whitelist entries for
        this host's ICMP flows so they bypass the bloom-filter on d3.
        """
        if host_ip in self._authenticated:
            return
        self._authenticated.add(host_ip)

        for dst_ip in _SUBNET2_HOSTS:
            for proto in _WHITELIST_PROTOCOLS:
                self.whitelist_add(host_ip, dst_ip, proto)

        self.logger.info("host %s authenticated — whitelist installed", host_ip)
        self._ctrl.emit(PluginBase.FLOW_AUTHENTICATED, {'host_ip': host_ip})

    # ── Public whitelist API ──────────────────────────────────────────────────

    def whitelist_add(self, src_ip, dst_ip, protocol):
        """
        Install a NoAction entry in d3's acl_whitelist for (src, dst, proto).
        Matching flows bypass the bloom filter entirely.
        Can be called at any time without restarting the network.
        """
        try:
            self._ctrl.install_table_entry(
                device_name  = 'd3',
                table_name   = 'MyIngress.acl_whitelist',
                match_fields = {
                    'hdr.ipv4.srcAddr':  src_ip,
                    'hdr.ipv4.dstAddr':  dst_ip,
                    'hdr.ipv4.protocol': protocol,
                },
                action_name  = 'NoAction',
            )
            self.logger.info("whitelist ADD  %s → %s  proto=%d", src_ip, dst_ip, protocol)
        except grpc.RpcError as e:
            if e.code() == grpc.StatusCode.ALREADY_EXISTS:
                pass   # idempotent: already whitelisted
            else:
                self.logger.error("whitelist_add failed: %s", e.details())

    def whitelist_remove(self, src_ip, dst_ip, protocol):
        """
        Remove a whitelist entry from d3's acl_whitelist.
        The flow will be subject to bloom-filter inspection again.
        Can be called at any time without restarting the network.
        """
        try:
            self._ctrl.delete_table_entry(
                device_name  = 'd3',
                table_name   = 'MyIngress.acl_whitelist',
                match_fields = {
                    'hdr.ipv4.srcAddr':  src_ip,
                    'hdr.ipv4.dstAddr':  dst_ip,
                    'hdr.ipv4.protocol': protocol,
                },
            )
            self.logger.info("whitelist DEL  %s → %s  proto=%d", src_ip, dst_ip, protocol)
        except grpc.RpcError as e:
            self.logger.error("whitelist_remove failed: %s", e.details())


plugin = FirewallManager
