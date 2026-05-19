#!/bin/bash
# SPDX-License-Identifier: ANCL-1.0
# Copyright (c) 2026  jfpereira <d12267@di.uminho.pt> — di.uminho.pt
# Academic use only · no commercial use · see LICENSE
# AI-assisted development: Claude (Anthropic)
set -e

mkdir -p logs

# ── 1. Compile P4 programs ────────────────────────────────────────────────────
echo "Compiling P4 programs..."
p4c-bm2-ss --std p4-16 p4/l2switch.p4    -o build/l2switch.json    --p4runtime-files build/l2switch.p4info.txt
p4c-bm2-ss --std p4-16 p4/l3switch.p4    -o build/l3switch.json    --p4runtime-files build/l3switch.p4info.txt
p4c-bm2-ss --std p4-16 p4/sfc_ingress.p4 -o build/sfc_ingress.json --p4runtime-files build/sfc_ingress.p4info.txt
p4c-bm2-ss --std p4-16 p4/sfc_egress.p4    -o build/sfc_egress.json    --p4runtime-files build/sfc_egress.p4info.txt
p4c-bm2-ss --std p4-16 p4/sfc_firewall.p4 -o build/sfc_firewall.json  --p4runtime-files build/sfc_firewall.p4info.txt
echo "Compilation done."

# ── 2. Launch Mininet in a new terminal ───────────────────────────────────────
if ! command -v xfce4-terminal >/dev/null 2>&1; then
    echo "Error: xfce4-terminal not found. Install it with: sudo apt-get install xfce4-terminal"
    exit 1
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)

echo "Starting Mininet in a new terminal..."
setsid xfce4-terminal --title "Mininet" -e "bash -c 'cd ${SCRIPT_DIR} && sudo python3 mininet/my_topo.py; sudo mn -c; exec bash'" &

# ── 3. Wait for all three switch gRPC ports to be ready ──────────────────────
wait_for_port() {
    local port=$1
    until nc -z 127.0.0.1 "$port" 2>/dev/null; do
        sleep 0.5
    done
}

echo "Waiting for switches to start..."
wait_for_port 50051 && echo "  d1 ready (port 50051)"
wait_for_port 50052 && echo "  d2 ready (port 50052)"
wait_for_port 50053 && echo "  d3 ready (port 50053)"
wait_for_port 50054 && echo "  d4 ready (port 50054)"

# ── 4. Launch the controller ──────────────────────────────────────────────────
echo "Starting controller..."
setsid xfce4-terminal --title "Controller" -e "bash -c 'cd ${SCRIPT_DIR} && python3 controller/run_controller.py --buildDir build --plugins static_rule self_learning chain_monitor firewall_manager; exec bash'" &
