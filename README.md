> **AI-Generated Disclaimer**
>
> This project was AI-generated using Mistral Vibe with the Mistral 5 Flash model.
> Expect a poorly-explored design space and little to no maintenance in this project.
> It's released solely for public benefit, under a permissive license.

# Godot 4 SceneMultiplayer + ENet Wireshark Dissector

## Overview

A Wireshark Lua plugin for parsing Godot 4's SceneMultiplayer protocol over
ENet. This dissector decodes ENet control headers and SceneMultiplayer payload
commands including RPC calls, object spawning, state synchronization, and
Godot Variant data.

The protocol implementation was reverse-engineered from the Godot 4.8 source
code and verified with a mock test suite of 57 hand-crafted packets.

## Scope

**Currently implemented:**

- **Transport**: `ENetMultiplayerPeer` only — parses ENet protocol headers
  and commands. Other `MultiplayerPeer` implementations (WebSocket,
  WebRTC, etc.) are not supported.
- **Target version**: Godot 4.8 (protocol verified against the `4.8` branch).
  Other 4.x versions may work but are untested.
- **SceneMultiplayer commands**: All 8 network commands — `REMOTE_CALL`
  (RPC), `SIMPLIFY_PATH`, `CONFIRM_PATH`, `RAW`, `SPAWN`, `DESPAWN`, `SYNC`
  (full and delta), `SYS` (AUTH, ADD_PEER, DEL_PEER, RELAY).
- **Variants**: All types except full OBJECT encoding. OBJECT variants
  encoded as ID (the multiplayer default) display the ObjectID; full object
  encodings are shown as opaque placeholders with determined size.
  CALLABLE is not serializable by Godot and appears as a 4-byte placeholder.

**Not implemented:**

- Compressed ENet packet payloads (detected and flagged, not decoded)
- Fragment reassembly across ENet SEND_FRAGMENT commands
- Full OBJECT variant content parsing (class properties, scripts)
- MultiplayerPeer implementations other than ENetMultiplayerPeer

### What It Parses

**ENet Protocol Layer**
- Protocol Header: Peer Slot (12 bits — the receiver-assigned ENet slot
  index, not user-visible in the engine), Session ID (2 bits), Compression
  flag (bit 14), Sent-Time-present flag (bit 15) — all packed in the first
  big-endian uint16. The sentTime uint16 follows only when the
  sent-time-present flag is set, so the header is 2 bytes without it and
  4 bytes with it (verified against Godot 4.8 `thirdparty/enet/protocol.c`)
- Peer ID cache: the Godot multiplayer peer ID (`get_unique_id()`) is
  recovered passively from the CONNECT/VERIFY_CONNECT handshake (CONNECT
  `data` field carries the client peer ID; the server is always peer ID 1)
  and shown as "Peer ID" in the tree and info column. Captures that miss
  the handshake show no peer ID — only the "Peer Slot" in the tree.
- Info column: src→dst Godot peer IDs when known from the handshake
  (`Peer:<src>→<dst>`, `?` for an unknown side), ENet command count, and
  for SYNC packets the number of synced properties (`Props:N`)
- Command Headers: Command type, Channel ID, Reliable Sequence Number
- All ENet command types: ACKNOWLEDGE, CONNECT, VERIFY_CONNECT, DISCONNECT,
  PING, SEND_RELIABLE, SEND_UNRELIABLE, SEND_FRAGMENT, SEND_UNSEQUENCED,
  BANDWIDTH_LIMIT, THROTTLE_CONFIGURE, SEND_UNRELIABLE_FRAGMENT
- Command flags: Acknowledge request, Unsequenced flag

**SceneMultiplayer Layer**
- `REMOTE_CALL` (RPC): Node ID (8/16/32-bit compression), Method ID, argument
  count, decoded Variant arguments, path-based (uncached) node references
- `SIMPLIFY_PATH`: RPC methods MD5, cache ID, node path
- `CONFIRM_PATH`: Cache ID, checksum validity
- `RAW`: Raw byte payload
- `SPAWN`: Scene ID, spawner path ID, net ID, sync IDs, node name, custom
  spawn args, initial state variants
- `DESPAWN`: Net ID
- `SYNC`: Full state sync and delta sync with per-property indexes
- `SYS`: AUTH, ADD_PEER, DEL_PEER, RELAY (with nested packet parsing)

**Godot Variant Decoding**

Supports all Variant types except OBJECT (out of scope):

| Category | Types |
|----------|-------|
| Atomic | NIL, BOOL, INT (8/16/32/64-bit compression), FLOAT, STRING, STRING_NAME |
| Math | VECTOR2, VECTOR2I, RECT2, RECT2I, VECTOR3, VECTOR3I, TRANSFORM2D, VECTOR4, VECTOR4I, PLANE, QUATERNION, AABB, BASIS, TRANSFORM3D, PROJECTION |
| Misc | COLOR, NODE_PATH (full format), RID, SIGNAL |
| Containers | DICTIONARY, ARRAY (typed and untyped, recursive) |
| Packed Arrays | BYTE, INT32, INT64, FLOAT32, FLOAT64, STRING, VECTOR2, VECTOR3, COLOR, VECTOR4 |
| Object | OBJECT as ID (ObjectID displayed); full objects shown as opaque with size |

> **Note**: OBJECT variants encoded as ID (the multiplayer default) display
> the ObjectID. Full object encodings are size-determined but contents are
> not parsed (opaque placeholder). CALLABLE is not serializable by Godot
> (4-byte placeholder only).

## Installation

1. Copy **both** dissector files to your Wireshark plugins directory:
   - `godot_enet_dissector.lua`
   - `godot_variant.lua`

2. Plugin directory locations:

   | OS | Path |
   |----|------|
   | Linux | `~/.local/lib/wireshark/plugins/` |
   | macOS | `~/.local/lib/wireshark/plugins/` |
   | Windows | `%APPDATA%\Wireshark\plugins\` |

   You can also find the correct folder via **Help → About Wireshark → Folders**
   (look for "Personal Lua Plugins").

3. Restart Wireshark.

4. Verify installation: capture some Godot multiplayer traffic (or open an
   existing capture) and check that the packets are detected as `GodotENet`.

## Usage

Godot has **no default port** — each project chooses its own. The dissector
uses a **heuristic** to auto-detect ENet traffic on any UDP port, so in most
cases no configuration is needed.

If the heuristic doesn't catch your traffic (or you see false positives),
you can explicitly configure ports in two ways:

- **Preferences**: Go to **Edit → Preferences → Protocols → GodotENet** and
  set the UDP ports field (comma-separated, e.g. `7000,8080,9000`).
- **Decode As…**: Right-click a packet → **Decode As…** → select `GodotENet`
  for the relevant UDP port.

### Display Filter Examples

```
# Show all Godot ENet traffic
godot_enet

# Filter by SceneMultiplayer command type
godot_scene.command == 0  # RPC calls
godot_scene.command == 4  # Spawn
godot_scene.command == 5  # Despawn
godot_scene.command == 6  # Sync
godot_scene.command == 7  # System commands

# Filter by ENet command type
godot_enet.command == 6   # SEND_RELIABLE
godot_enet.command == 2   # CONNECT
godot_enet.command == 5   # PING

# Filter by Variant type in arguments
godot_variant.type == 2   # INT
godot_variant.type == 4   # STRING
godot_variant.type == 9   # VECTOR3

# Filter by ENet peer slot (receiver-assigned index)
godot_enet.peer_slot == 1

# Filter by Godot multiplayer peer ID (server is always 1)
godot_enet.peer_id == 1

# Find RPCs targeting a specific node
godot_scene.rpc.node_id == 5

# Find spawn events for a specific node name
godot_scene.spawn.name contains "Player"
```

### Running the Tests

The repository includes a mock test suite that runs the dissector without
Wireshark. Requires Python 3 with `lupa` (`pip install lupa`):

```bash
python3 run_tests.py
```

Expected output: `RESULTS: 57 passed, 0 failed`

## Files

| File | Description |
|------|-------------|
| `godot_enet_dissector.lua` | Main dissector: ENet + SceneMultiplayer parsing |
| `godot_variant.lua` | Godot Variant decoding module |
| `run_tests.py` | Mock test runner (57 tests) |
| `test_mock_wireshark.lua` | Mock Wireshark Lua API for testing |

## Protocol Reference

Built by reverse-engineering the Godot 4.8 source code (branch `4.8`):

- **ENet protocol**: `thirdparty/enet/enet/protocol.h`
- **SceneMultiplayer**: `modules/multiplayer/scene_multiplayer.{h,cpp}`
- **RPC interface**: `modules/multiplayer/scene_rpc_interface.{h,cpp}`
- **Replication**: `modules/multiplayer/scene_replication_interface.{h,cpp}`
- **Cache interface**: `modules/multiplayer/scene_cache_interface.{h,cpp}`
- **Variant encoding**: `core/io/marshalls.{h,cpp}`, `scene/main/multiplayer_api.cpp`

## Limitations

- **Compressed ENet packets** cannot be dissected (payload is compressed);
  they are flagged as compressed but not decoded. The auto-detection
  heuristic skips compressed packets (their payload cannot be validated) —
  configure the port in Preferences or use Decode As… to have them flagged
- **Fragmented packets** show fragment headers but payloads are not
  reassembled across fragments
- **Full OBJECT variants** are size-determined (so subsequent variants parse
  correctly) but their contents are shown as opaque placeholders; only
  ID-encoded objects display the ObjectID
- **CALLABLE variants** are not serializable by Godot — they appear as 4-byte
  placeholders with no meaningful data
- **64-bit INT/RID/ObjectID values** may lose precision beyond 2^53 (Lua
  number limit)
- The heuristic dissector may occasionally match non-Godot traffic; if you
  see false positives, disable it and configure specific ports instead
