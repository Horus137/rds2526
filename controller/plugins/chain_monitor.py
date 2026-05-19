#!/usr/bin/env python3
# SPDX-License-Identifier: ANCL-1.0
# Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
# Academic use only · no commercial use · see LICENSE
# AI-assisted development: Claude (Anthropic)
"""
chain_monitor.py — Runtime chain reconfiguration via P4 register polling.

Reads the MyIngress.chain_pkt_count register array from d2 every
POLL_INTERVAL seconds.  Applies two independent reconfiguration policies:

  1. Traffic-based (reactive):
       If a chain accumulates more than HIGH_WATERMARK packets in one
       polling interval, its path_select entry is flipped to the alternate
       (direct) path to relieve firewall pressure.
       When traffic drops below LOW_WATERMARK, the normal path is restored.

  2. Time-based (scheduled):
       Every SCHEDULE_INTERVAL seconds the controlled/critical chains are
       toggled between normal (via d3 firewall) and alternate (direct to d4)
       paths — provided no traffic trigger is already active.  This satisfies
       the "time-based policy" dynamic-behaviour requirement.

Both policies modify d2's path_select table at runtime without restarting.
"""

import threading
import time

import grpc

from plugin_base import PluginBase

# ── Tuning constants ──────────────────────────────────────────────────────────

POLL_INTERVAL     = 10   # seconds between register reads
HIGH_WATERMARK    = 100  # pkts/interval → redirect to alternate path
LOW_WATERMARK     = 20   # pkts/interval → restore normal path
SCHEDULE_INTERVAL = 60   # seconds between time-based toggles

# ── Path definitions ──────────────────────────────────────────────────────────
# For each reconfigurable chain_id:
#   'normal'    → the default path (via d3 firewall)
#   'alternate' → the bypass path  (direct to d4)

CHAIN_PATHS = {
    2: {  # CONTROLLED
        'normal':    {'port': 3, 'next_hop_mac': 'cc:00:00:00:03:01'},
        'alternate': {'port': 2, 'next_hop_mac': 'cc:00:00:00:04:01'},
    },
    3: {  # CRITICAL
        'normal':    {'port': 3, 'next_hop_mac': 'cc:00:00:00:03:01'},
        'alternate': {'port': 2, 'next_hop_mac': 'cc:00:00:00:04:01'},
    },
}


class ChainMonitor(PluginBase):

    def info(self):
        return {
            'name':        'chain_monitor',
            'description': 'Polls d2 counters and reconfigures chain paths at runtime.',
        }

    def startup(self, ctrl, build_dir, config_dir):
        self._ctrl              = ctrl
        self._prev_counts       = [0, 0, 0, 0]   # indexed by chain_id (0-3)
        self._overloaded        = set()            # chain_ids under traffic trigger
        self._schedule_alt      = False            # current time-based toggle state
        self._last_toggle       = time.time()

        threading.Thread(target=self._poll_loop, daemon=True).start()
        self.logger.info("started  poll=%ds  schedule=%ds", POLL_INTERVAL, SCHEDULE_INTERVAL)

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _read_counter(self, chain_id):
        try:
            return self._ctrl.read_register('d2', 'MyIngress.chain_pkt_count', chain_id)
        except Exception as e:
            self.logger.warning("register read chain %d failed: %s", chain_id, e)
            return self._prev_counts[chain_id]

    def _apply_path(self, chain_id, path_key):
        """Install the 'normal' or 'alternate' path_select entry for chain_id."""
        params = CHAIN_PATHS[chain_id][path_key]
        try:
            self._ctrl.modify_table_entry(
                device_name  = 'd2',
                table_name   = 'MyIngress.path_select',
                match_fields = {'meta.chain_id': chain_id},
                action_name  = 'MyIngress.set_egress',
                action_params = params,
            )
            self.logger.info("chain %d → %s  (port %d)", chain_id, path_key, params['port'])
            self._ctrl.emit(PluginBase.CHAIN_RECONFIGURED, {
                'chain_id': chain_id,
                'path':     path_key,
                'port':     params['port'],
            })
        except grpc.RpcError as e:
            self.logger.error("path_select modify failed chain %d: %s", chain_id, e.details())

    # ── Main polling loop ─────────────────────────────────────────────────────

    def _poll_loop(self):
        while True:
            time.sleep(POLL_INTERVAL)

            # ── 1. Traffic-based reconfiguration ─────────────────────────────
            for chain_id in CHAIN_PATHS:
                cur   = self._read_counter(chain_id)
                delta = cur - self._prev_counts[chain_id]
                self._prev_counts[chain_id] = cur

                if delta > HIGH_WATERMARK and chain_id not in self._overloaded:
                    self.logger.info(
                        "chain %d overloaded (%d pkts/interval) — redirecting to alternate",
                        chain_id, delta)
                    self._apply_path(chain_id, 'alternate')
                    self._overloaded.add(chain_id)

                elif delta < LOW_WATERMARK and chain_id in self._overloaded:
                    self.logger.info(
                        "chain %d recovered (%d pkts/interval) — restoring normal path",
                        chain_id, delta)
                    self._apply_path(chain_id, 'normal')
                    self._overloaded.discard(chain_id)

            # ── 2. Time-based schedule ────────────────────────────────────────
            now = time.time()
            if now - self._last_toggle >= SCHEDULE_INTERVAL:
                self._last_toggle  = now
                self._schedule_alt = not self._schedule_alt
                path_key = 'alternate' if self._schedule_alt else 'normal'
                for chain_id in CHAIN_PATHS:
                    if chain_id in self._overloaded:
                        continue  # traffic trigger has priority
                    self.logger.info("scheduled toggle: chain %d → %s", chain_id, path_key)
                    self._apply_path(chain_id, path_key)


plugin = ChainMonitor
