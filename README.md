[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-22041afd0340ce965d47ae6ef1cefeee28c7c493a6346c4f15d667ab976d596c.svg)](https://classroom.github.com/a/qRYhzPXt)
# Lab 3: Self-Learning L2 Switch with P4Runtime

## 1. Network Topology

```
h1 \              / h4
h2 - d1 - d2 - d3 - h5
h3 /              \ h6
```

| Device | Role | Program | gRPC | Thrift |
|--------|------|---------|------|--------|
| d1 | L2 switch — network 10.0.1.x | l2switch.p4 | :50051 | :9090 |
| d2 | L3 router — connects both networks | l3switch.p4 | :50052 | :9091 |
| d3 | L2 switch — network 10.0.2.x | l2switch.p4 | :50053 | :9092 |

| Host | IP | MAC |
|------|----|-----|
| h1 | 10.0.1.1/24 | aa:00:00:00:01:01 |
| h2 | 10.0.1.2/24 | aa:00:00:00:01:02 |
| h3 | 10.0.1.3/24 | aa:00:00:00:01:03 |
| h4 | 10.0.2.4/24 | aa:00:00:00:02:04 |
| h5 | 10.0.2.5/24 | aa:00:00:00:02:05 |
| h6 | 10.0.2.6/24 | aa:00:00:00:02:06 |

---

## 2. The L2 Switch: Two Tables, One Pass

Every frame that enters d1 or d3 hits two tables in sequence.

**`sMacLookup` (key = source MAC)** answers: "Have I seen this sender before?"
- Miss (default) → `clone_to_cpu`: a copy of the packet goes to the controller so it can learn the new MAC.
- Hit → `NoAction`: this source is already known; no clone needed.

**`dMacLookup` (key = destination MAC)** answers: "Where do I send this frame?"
- Miss → `mcast_grp = 1`: flood via the broadcast multicast group.
- Hit → `forward(port)`: deliver directly to the learned port.

```p4
apply {
    if (hdr.eth.isValid()) {
        sMacLookup.apply();                  // clone if source unknown
        if (!dMacLookup.apply().hit) {
            std_meta.mcast_grp = 1;          // flood if destination unknown
        }
    }
}
```

The two tables are independent: a source can be known (no clone) while the destination is still unknown (still floods), and vice versa.

---

## 3. How the Clone Reaches the Controller

**In ingress**, `clone_to_cpu` saves the ingress port in metadata and requests a clone:

```p4
action clone_to_cpu() {
    meta.ingress_port = std_meta.ingress_port;
    clone_preserving_field_list(CloneType.I2E, 100, 0);
}
```

`100` is the clone session ID (installed by the controller on startup). `field_list 0` tells BMv2 to preserve `meta.ingress_port` into the clone.

**In egress**, `instance_type == 1` identifies the clone. The egress block builds the `cpu_t` header and truncates the packet to 22 bytes:

```p4
if (std_meta.instance_type == 1) {
    hdr.cpu.setValid();
    hdr.cpu.srcAddr      = hdr.eth.srcAddr;
    hdr.cpu.ingress_port = (bit<16>)meta.ingress_port;
    hdr.eth.type         = L2_LEARN_ETHER_TYPE;  // 0x1234
    truncate((bit<32>)22);   // 14 (eth) + 8 (cpu) bytes
}
```

**Resulting packet layout (22 bytes):**

```
bytes  0– 5   ethernet.dstAddr
bytes  6–11   ethernet.srcAddr
bytes 12–13   ethernet.etherType  → 0x1234  (marks this as a CPU packet)
bytes 14–19   cpu.srcAddr         ← MAC to learn
bytes 20–21   cpu.ingress_port    ← big-endian port number
```

This is exactly what `self_learning.py` reads in `on_packet_in`.

---

## 4. The Controller: Agnostic Transport Layer

`controller.py` knows nothing about MACs, table names, or any specific P4 program. It provides three primitives that plugins call:

- `ctrl.connect(...)` / `ctrl.push_pipeline(...)` — open a gRPC session and upload the compiled P4 program.
- `ctrl.install_table_entry(device, table_name, match_fields, action_name, params)` — write one forwarding rule.
- `ctrl.subscribe(event, callback, plugin_name)` / `ctrl.emit(event, payload)` — event bus between plugins and the data plane.

**Threading model:**

```
Read thread (1/device) ──► _event_queue ──► Main thread (dispatcher)
                                                    │
                                         Plugin thread (1/plugin) ──► callbacks
```

The `_write_lock` serialises all gRPC writes, so plugin callbacks running in their own threads can safely call `install_table_entry`.

**subscribe and emit:**

```python
# Inside startup() — register interest in CPU packets only
ctrl.subscribe(
    PluginBase.PACKET_IN,
    self.on_packet_in,
    self.info()['name'],
    filter=lambda e: e['packet'].payload[12:14] == b'\x12\x34'
)

# Inside a callback — publish to other plugins
ctrl.emit(PluginBase.MAC_LEARNED, {
    'device': device_name, 'mac': src_mac, 'port': ingress_port
})
```

The optional `filter` runs in the main dispatcher thread — it is a cheap boolean check that avoids waking the plugin thread for every packet.

---

## 5. The self_learning Plugin: Plugin ↔ P4 Co-design

`self_learning.py` is where P4 knowledge lives on the Python side. The controller does not know table names or CPU packet formats — the plugin does.

**`startup()` does four things:**

1. Connects to d1 and d3 and pushes the l2switch pipeline.
2. Installs multicast group 1 on each device (all 4 ports) — needed for flooding unknown destinations.
3. Installs clone session 100 → CPU port 510 — needed for `clone_to_cpu` to work.
4. Subscribes to `PACKET_IN` with an EtherType filter so only CPU packets (0x1234) reach the callback.

**`on_packet_in` extracts the two fields from the cpu_t layout:**

```python
src_mac      = ':'.join(f'{b:02x}' for b in payload[14:20])
ingress_port = int.from_bytes(payload[20:22], 'big')
```

**Then installs two rules** (suppress future clones + enable direct delivery):

```python
ctrl.install_table_entry(
    device_name=device_name,
    table_name='MyIngress.sMacLookup',
    match_fields={'hdr.eth.srcAddr': src_mac},
    action_name='NoAction'
)
ctrl.install_table_entry(
    device_name=device_name,
    table_name='MyIngress.dMacLookup',
    match_fields={'hdr.eth.dstAddr': src_mac},
    action_name='MyIngress.forward',
    action_params={'egress_port': ingress_port}
)
```

The controller passes table names and values as strings and never interprets them. All P4-specific knowledge stays in the plugin.

---

## 6. Homework: Self-Healing After Table Wipe

**The problem:** `self_learning._learned` is a Python set that lives in memory. If someone clears the switch tables from the Thrift CLI, the switch state is reset but the controller never notices — it thinks every MAC is still learned, so it never reinstalls the rules. Traffic floods forever.

**What is provided:**

`table_surveyor.py` is a plugin that polls all device tables every 10 seconds, diffs the snapshot, and emits:
- `STATE_RESET` — all entries on a device were wiped at once.
- `ENTRY_REMOVED` — a single entry disappeared.
- `ENTRY_ADDED` — a single entry appeared that was not there before.

`plugin_base.py` already defines these event constants and no-op handler stubs for them.

---

### Task A — modify `self_learning.py`

**1.** In `startup()`, subscribe to the two new events:

```python
ctrl.subscribe(PluginBase.STATE_RESET,   self.on_state_reset,   self.info()['name'])
ctrl.subscribe(PluginBase.ENTRY_REMOVED, self.on_entry_removed, self.info()['name'])
```

**2.** Implement the handlers:

```python
def on_state_reset(self, event):
    # all tables wiped on event['device'] — clear your learned MACs for it

def on_entry_removed(self, event):
    # event['match_key'] is bytes — decode to MAC string, remove from _learned
```

**3.** In `on_packet_in`, wrap the two `install_table_entry` calls in a try/except and handle `grpc.StatusCode.ALREADY_EXISTS` (re-cache without logging an error).

---

### Task B — modify `static_rule.py`

**1.** At the start of `startup()`, store a reference to `ctrl` and initialise a rules dict:

```python
self._ctrl  = ctrl
self._rules = {}
```

After loading each device config, save it:

```python
self._rules[device_name] = config
```

**2.** Subscribe to `STATE_RESET` and implement `on_state_reset` to loop over
`self._rules[device_name]['table_entries']` and reinstall them via `ctrl.install_table_entry`.

---

### Task C (advanced) — handle device reboot

A full device reboot loses not only the table entries but also the P4 pipeline itself.
Emit a new `DEVICE_RECONNECTED` event and coordinate a re-push of the pipeline followed by re-installation of multicast groups, clone sessions, and table entries.

---

## 7. Running and Testing

**Launch everything:**

```bash
bash run_sim.sh
```

**Run the controller manually** (Mininet must already be running):

```bash
python3 controller/run_controller.py --plugins static_rule self_learning table_surveyor
```

**Verify unicast is working:**

```
mininet> h1 ping h4
```

**Test self-healing (homework test):**

```bash
# Connect to d1's Thrift CLI in a separate terminal
simple_switch_CLI --thrift-port 9090
> table_clear MyIngress.sMacLookup
> table_clear MyIngress.dMacLookup
```

Wait up to 10 seconds (`SURVEY_INTERVAL`). Controller logs should show:

```
[table_surveyor] STATE_RESET detected on d1
[self_learning]  state reset on d1 — cleared N learned MACs
```

Then `h1 ping h4` should recover without restarting the controller.

**Inspect switch table state:**

```bash
simple_switch_CLI --thrift-port 9090   # d1
> table_dump MyIngress.sMacLookup
> table_dump MyIngress.dMacLookup
> mc_dump
```

**Inspect gRPC messages:**

```bash
cat logs/d1-p4runtime-request.txt
```

**Monitor live switch activity:**

```bash
sudo ./tools/nanomsg_client.py --thrift-port 9090
```
