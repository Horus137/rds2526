#!/usr/bin/env python3
# SPDX-License-Identifier: ANCL-1.0
# Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
# Academic use only · no commercial use · see LICENSE
# AI-assisted development: Claude (Anthropic)
"""
static_rule.py — Lab 2 class exercise plugin.

Reads one YAML config file per device and installs all rules via the Controller.
The homework challenge is to write static_topo.py using the same Plugin interface
but deriving rules from a topology description instead of explicit rule lists.
"""

import os

import grpc
import yaml

from plugin_base import PluginBase


class StaticRule(PluginBase):

    def info(self):
        return {
            'name': 'static_rule',
            'description': 'Installs forwarding rules read from per-device YAML files.'
        }

    def startup(self, ctrl, build_dir, config_dir):
        self._ctrl = ctrl
        self._rules = {}   # device_name -> config dict, for re-install on STATE_RESET

        config_files = sorted([
            f for f in os.listdir(config_dir)
            if f.endswith('.yaml') and f not in {'topo.yaml', 'd1.yaml'}
        ])

        for config_file in config_files:
            with open(os.path.join(config_dir, config_file)) as f:
                config = yaml.safe_load(f)

            device_name = config['device']
            self._rules[device_name] = config
            try:
                ctrl.connect(
                    name=device_name,
                    grpc_addr=config['grpc_addr'],
                    device_id=config['device_id'],
                    p4info_path=os.path.join(build_dir, config['p4info']),
                    json_path=os.path.join(build_dir, config['json'])
                )
                ctrl.push_pipeline(device_name)

                for group in config.get('multicast_groups', []):
                    ctrl.install_multicast_group(
                        device_name,
                        group['multicast_group_id'],
                        group['replicas']
                    )

                for entry in config.get('table_entries', []):
                    ctrl.install_table_entry(
                        device_name=device_name,
                        table_name=entry['table'],
                        match_fields=entry.get('match'),
                        action_name=entry['action'],
                        action_params=entry.get('params')
                    )

            except grpc.RpcError as e:
                self.logger.error("gRPC error on %s: %s %s",
                                  device_name, e.code(), e.details())

        ctrl.subscribe(PluginBase.STATE_RESET, self.on_state_reset, self.info()['name'])

    def on_state_reset(self, event):
        """All tables on a device were wiped — reinstall every static rule for it."""
        device_name = event['device']
        if device_name not in self._rules:
            return
        self.logger.info("state reset on %s — reinstalling static rules", device_name)
        config = self._rules[device_name]
        try:
            for entry in config.get('table_entries', []):
                self._ctrl.install_table_entry(
                    device_name=device_name,
                    table_name=entry['table'],
                    match_fields=entry.get('match'),
                    action_name=entry['action'],
                    action_params=entry.get('params')
                )
        except grpc.RpcError as e:
            self.logger.error("reinstall failed on %s: %s", device_name, e.details())


plugin = StaticRule
