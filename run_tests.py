#!/usr/bin/env python3
"""Mock test runner for the Godot ENet Wireshark dissector.

Crafts test packets byte-by-byte based on the Godot 4.8 source code
and runs them through the dissector using a mocked Wireshark API.
"""

import struct
import sys
import lupa

import os
LUA_DIR = os.path.dirname(os.path.abspath(__file__))

# ============================================================
# Packet builders (based on Godot 4.8 source code structures)
# ============================================================

def be16(val):
    """Big-endian uint16 (ENet uses network byte order)."""
    return struct.pack(">H", val)

def be32(val):
    """Big-endian uint32."""
    return struct.pack(">I", val)

def le16(val):
    """Little-endian uint16 (Godot marshalls use LE)."""
    return struct.pack("<H", val)

def le32(val):
    """Little-endian uint32."""
    return struct.pack("<I", val)

def le64(val):
    """Little-endian uint64."""
    return struct.pack("<Q", val)

def le_float(val):
    """Little-endian float32."""
    return struct.pack("<f", val)

def godot_string(s):
    """Godot marshalled string: uint32 LE length + UTF-8 bytes + padding to 4."""
    data = s.encode("utf-8")
    length = len(data)
    pad = (4 - (length % 4)) % 4
    return le32(length) + data + b"\x00" * pad

def cstring(s):
    """Null-terminated C string."""
    return s.encode("utf-8") + b"\x00"

# ---- Variant encoders (from core/io/marshalls.cpp + scene/main/multiplayer_api.cpp) ----

VARIANT_TYPES = {
    "NIL": 0, "BOOL": 1, "INT": 2, "FLOAT": 3, "STRING": 4,
    "VECTOR2": 5, "VECTOR2I": 6, "RECT2": 7, "RECT2I": 8,
    "VECTOR3": 9, "VECTOR3I": 10, "TRANSFORM2D": 11,
    "VECTOR4": 12, "VECTOR4I": 13, "PLANE": 14, "QUATERNION": 15,
    "AABB": 16, "BASIS": 17, "TRANSFORM3D": 18, "PROJECTION": 19,
    "COLOR": 20, "STRING_NAME": 21, "NODE_PATH": 22, "RID": 23,
    "OBJECT": 24, "CALLABLE": 25, "SIGNAL": 26, "DICTIONARY": 27,
    "ARRAY": 28, "PACKED_BYTE_ARRAY": 29, "PACKED_INT32_ARRAY": 30,
    "PACKED_INT64_ARRAY": 31, "PACKED_FLOAT32_ARRAY": 32,
    "PACKED_FLOAT64_ARRAY": 33, "PACKED_STRING_ARRAY": 34,
    "PACKED_VECTOR2_ARRAY": 35, "PACKED_VECTOR3_ARRAY": 36,
    "PACKED_COLOR_ARRAY": 37, "PACKED_VECTOR4_ARRAY": 38,
}

def encode_compressed_bool(val):
    """Compressed BOOL: meta byte with type=1, bit7=value."""
    meta = VARIANT_TYPES["BOOL"] | (0x80 if val else 0x00)
    return bytes([meta])

def encode_compressed_int(val):
    """Compressed INT: meta byte (encode_mode | type=2) + LE value."""
    t = VARIANT_TYPES["INT"]
    if -128 <= val <= 127:
        return bytes([0x00 | t]) + struct.pack("<b", val)
    elif -32768 <= val <= 32767:
        return bytes([0x40 | t]) + le16(val & 0xFFFF)
    elif -2147483648 <= val <= 2147483647:
        return bytes([0x80 | t]) + le32(val & 0xFFFFFFFF)
    else:
        return bytes([0xC0 | t]) + le64(val & 0xFFFFFFFFFFFFFFFF)

def encode_full_variant_header(vtype, flags=0):
    """4-byte marshalled variant header: type(1) + unused(1) + flags(2 LE)."""
    return bytes([vtype, 0x00]) + le16(flags)

HEADER_DATA_FLAG_64 = 1 << 0  # bit 16 of uint32 header = bit 0 of flags uint16

def encode_full_bool(val):
    """Full-format BOOL (nested inside DICTIONARY/ARRAY): header + LE32 value.
    Nested variants are always full marshalling format (marshalls.cpp
    decode_variant recurses with full-format decoding)."""
    return encode_full_variant_header(VARIANT_TYPES["BOOL"], 0) + le32(1 if val else 0)

def encode_full_int(val, use_64=False):
    """Full-format INT (nested inside DICTIONARY/ARRAY): header + LE32/LE64."""
    flags = HEADER_DATA_FLAG_64 if use_64 else 0
    header = encode_full_variant_header(VARIANT_TYPES["INT"], flags)
    if use_64:
        return header + struct.pack("<q", val)
    return header + struct.pack("<i", val)

def encode_compressed_float(val, use_64=False):
    """Compressed FLOAT: full marshalled format."""
    t = VARIANT_TYPES["FLOAT"]
    flags = HEADER_DATA_FLAG_64 if use_64 else 0
    header = encode_full_variant_header(t, flags)
    if use_64:
        return header + struct.pack("<d", val)
    return header + le_float(val)

def encode_compressed_string(s):
    """Compressed STRING: full marshalled format."""
    t = VARIANT_TYPES["STRING"]
    header = encode_full_variant_header(t, 0)
    return header + godot_string(s)

def encode_compressed_vector3(x, y, z, use_64=False):
    """Compressed VECTOR3: full marshalled format."""
    t = VARIANT_TYPES["VECTOR3"]
    flags = HEADER_DATA_FLAG_64 if use_64 else 0
    header = encode_full_variant_header(t, flags)
    if use_64:
        return header + struct.pack("<ddd", x, y, z)
    return header + le_float(x) + le_float(y) + le_float(z)

def encode_compressed_vector2i(x, y):
    """Compressed VECTOR2I: full marshalled format (always 32-bit ints)."""
    t = VARIANT_TYPES["VECTOR2I"]
    header = encode_full_variant_header(t, 0)
    return header + le32(x & 0xFFFFFFFF) + le32(y & 0xFFFFFFFF)

def encode_compressed_color(r, g, b, a):
    """Compressed COLOR: full marshalled format (4 floats)."""
    t = VARIANT_TYPES["COLOR"]
    header = encode_full_variant_header(t, 0)
    return header + le_float(r) + le_float(g) + le_float(b) + le_float(a)

def encode_compressed_packed_byte_array(data):
    """Compressed PACKED_BYTE_ARRAY."""
    t = VARIANT_TYPES["PACKED_BYTE_ARRAY"]
    header = encode_full_variant_header(t, 0)
    return header + le32(len(data)) + data

def encode_compressed_dictionary(entries, key_kind=0, value_kind=0, key_type=None, value_type=None):
    """Compressed DICTIONARY (from marshalls.cpp decode_variant).

    entries: list of (key_variant_bytes, value_variant_bytes)
    key_kind/value_kind: 0=NONE, 1=BUILTIN, 2=CLASS_NAME, 3=SCRIPT
    Container type data comes BEFORE the count field.
    """
    t = VARIANT_TYPES["DICTIONARY"]
    # Header flags: bits 0-1 = key_kind, bits 2-3 = value_kind
    flags = (key_kind & 0x03) | ((value_kind & 0x03) << 2)
    header = encode_full_variant_header(t, flags)

    pkt = header

    # Key container type data (variable length)
    if key_kind == 1:
        pkt += le32(key_type if key_type is not None else 0)
    elif key_kind in (2, 3):
        pkt += godot_string(key_type or "")

    # Value container type data (variable length)
    if value_kind == 1:
        pkt += le32(value_type if value_type is not None else 0)
    elif value_kind in (2, 3):
        pkt += godot_string(value_type or "")

    # Count (after container type data)
    pkt += le32(len(entries))

    # Entries
    for k, v in entries:
        pkt += k + v

    return pkt

def encode_compressed_array(elements, elem_kind=0, elem_type=None):
    """Compressed ARRAY (from marshalls.cpp decode_variant).

    Container type data comes BEFORE the count field.
    """
    t = VARIANT_TYPES["ARRAY"]
    flags = elem_kind & 0x03
    header = encode_full_variant_header(t, flags)

    pkt = header

    # Element container type data (variable length)
    if elem_kind == 1:
        pkt += le32(elem_type if elem_type is not None else 0)
    elif elem_kind in (2, 3):
        pkt += godot_string(elem_type or "")

    # Count (after container type data)
    pkt += le32(len(elements))

    # Elements
    for e in elements:
        pkt += e

    return pkt

def encode_compressed_node_path(names, subnames=None, flags=0):
    """Compressed NODE_PATH (new format from marshalls.cpp).

    names: list of path component strings
    subnames: list of subname strings (properties)
    """
    subnames = subnames or []
    t = VARIANT_TYPES["NODE_PATH"]
    header = encode_full_variant_header(t, 0)

    namecount = len(names) | 0x80000000  # high bit = new format flag

    pkt = header
    pkt += le32(namecount)
    pkt += le32(len(subnames))
    pkt += le32(flags)

    for name in names:
        pkt += godot_string(name)
    for subname in subnames:
        pkt += godot_string(subname)

    return pkt

# ---- ENet packet builders (from thirdparty/enet/enet/protocol.h) ----

ENET_CMD = {
    "NONE": 0, "ACKNOWLEDGE": 1, "CONNECT": 2, "VERIFY_CONNECT": 3,
    "DISCONNECT": 4, "PING": 5, "SEND_RELIABLE": 6, "SEND_UNRELIABLE": 7,
    "SEND_FRAGMENT": 8, "SEND_UNSEQUENCED": 9, "BANDWIDTH_LIMIT": 10,
    "THROTTLE_CONFIGURE": 11, "SEND_UNRELIABLE_FRAGMENT": 12,
}

def enet_header(peer_slot, sent_time=0, session=0, compressed=False, has_sent_time=False):
    """Godot 4.x ENet fork packet header (thirdparty/enet/protocol.c):
    first be16 = peerID(12 bits) | session(bits 12-13) | COMPRESSED(bit 14)
    | SENT_TIME(bit 15). The sentTime be16 follows ONLY when SENT_TIME is
    set, so the header is 2 bytes without it, 4 bytes with it. SENT_TIME is
    set whenever the packet carries a command with the ACKNOWLEDGE flag."""
    word = peer_slot & 0x0FFF
    word |= (session & 0x03) << 12
    if compressed:
        word |= 1 << 14
    if has_sent_time:
        word |= 1 << 15
    header = be16(word)
    if has_sent_time:
        header += be16(sent_time & 0xFFFF)
    return header

def enet_cmd_header(cmd, channel_id, reliable_seq, ack=False, unseq=False):
    """ENetProtocolCommandHeader: command(1) + channelID(1) + reliableSeq(2 BE)."""
    cmd_byte = cmd & 0x0F
    if ack:
        cmd_byte |= 0x80
    if unseq:
        cmd_byte |= 0x40
    return bytes([cmd_byte, channel_id]) + be16(reliable_seq)

def build_enet_ping(peer_slot=1, channel=0, seq=1):
    """ENet PING packet (real PINGs carry the ACKNOWLEDGE command flag,
    which sets the header SENT_TIME flag)."""
    return (
        enet_header(peer_slot, sent_time=100, has_sent_time=True)
        + enet_cmd_header(ENET_CMD["PING"], channel, seq, ack=True)
    )

def build_enet_connect(peer_slot=0, outgoing_peer=1, mtu=1400, channels=3, peer_id=0):
    """ENet CONNECT packet (carries the ACKNOWLEDGE command flag).
    peer_id goes in the connect `data` field — Godot puts the multiplayer
    peer ID there (connect_to_host(..., unique_id))."""
    cmd = enet_cmd_header(ENET_CMD["CONNECT"], 0xFF, 0, ack=True)
    body = (
        be16(outgoing_peer)      # outgoingPeerID
        + bytes([0, 0])           # incomingSessionID, outgoingSessionID
        + be32(mtu)               # mtu
        + be32(32768)             # windowSize
        + be32(channels)          # channelCount
        + be32(0)                 # incomingBandwidth
        + be32(0)                 # outgoingBandwidth
        + be32(5000)              # packetThrottleInterval
        + be32(2)                 # packetThrottleAcceleration
        + be32(2)                 # packetThrottleDeceleration
        + be32(0x12345678)        # connectID
        + be32(peer_id)          # data (Godot multiplayer peer ID)
    )
    return enet_header(peer_slot, sent_time=0, has_sent_time=True) + cmd + body

def build_enet_verify_connect(peer_slot=0, server_slot=0, seq=1):
    """ENet VERIFY_CONNECT (server->client). Body outgoingPeerID is the slot
    the server assigned the client (becomes the header peerID of later
    client->server packets). 40-byte body (no data field)."""
    cmd = enet_cmd_header(ENET_CMD["VERIFY_CONNECT"], 0xFF, seq, ack=True)
    body = (
        be16(server_slot)         # outgoingPeerID (server-assigned slot)
        + bytes([0, 0])           # incomingSessionID, outgoingSessionID
        + be32(1392)              # mtu
        + be32(65536)             # windowSize
        + be32(8)                 # channelCount
        + be32(0)                 # incomingBandwidth
        + be32(0)                 # outgoingBandwidth
        + be32(5000)              # packetThrottleInterval
        + be32(2)                 # packetThrottleAcceleration
        + be32(2)                 # packetThrottleDeceleration
        + be32(0xABCDEF)          # connectID
    )
    return enet_header(peer_slot, sent_time=0, has_sent_time=True) + cmd + body

# ---- SceneMultiplayer packet builders (from modules/multiplayer/) ----

SCENE_CMD = {
    "REMOTE_CALL": 0, "SIMPLIFY_PATH": 1, "CONFIRM_PATH": 2, "RAW": 3,
    "SPAWN": 4, "DESPAWN": 5, "SYNC": 6, "SYS": 7,
}

SYS_CMD = {"AUTH": 0, "ADD_PEER": 1, "DEL_PEER": 2, "RELAY": 3}

def build_scene_rpc(node_id, name_id, args, node_compression=0, name_compression=0):
    """SceneMultiplayer RPC packet (NETWORK_COMMAND_REMOTE_CALL).

    node_compression: 0=8bit, 1=16bit, 2=32bit
    name_compression: 0=8bit, 1=16bit
    """
    cmd_byte = SCENE_CMD["REMOTE_CALL"]
    cmd_byte |= (node_compression & 0x03) << 4
    cmd_byte |= (name_compression & 0x01) << 6

    pkt = bytes([cmd_byte])

    # Node ID
    if node_compression == 0:
        pkt += bytes([node_id & 0xFF])
    elif node_compression == 1:
        pkt += le16(node_id)
    else:
        pkt += le32(node_id)

    # Name ID
    if name_compression == 0:
        pkt += bytes([name_id & 0xFF])
    else:
        pkt += le16(name_id)

    # Args
    pkt += bytes([len(args)])
    for arg in args:
        pkt += arg

    return pkt

def build_scene_spawn(scene_id, path_id, net_id, name, sync_ids=None, state_vars=None):
    """SceneMultiplayer SPAWN packet."""
    sync_ids = sync_ids or []
    state_vars = state_vars or []

    name_bytes = name.encode("utf-8") + b"\x00"  # cstring

    pkt = bytes([SCENE_CMD["SPAWN"]])
    pkt += bytes([scene_id])
    pkt += le32(path_id)
    pkt += le32(net_id)
    pkt += le32(len(sync_ids))
    pkt += le32(len(name_bytes))
    for sid in sync_ids:
        pkt += le32(sid)
    pkt += name_bytes
    for var in state_vars:
        pkt += var

    return pkt

def build_scene_despawn(net_id):
    """SceneMultiplayer DESPAWN packet."""
    return bytes([SCENE_CMD["DESPAWN"]]) + le32(net_id)

def build_scene_sync_full(sync_time, entries):
    """SceneMultiplayer SYNC packet (full state).

    entries: list of (net_id, [variant_bytes, ...])
    """
    pkt = bytes([SCENE_CMD["SYNC"]])
    pkt += le16(sync_time)
    for net_id, variants in entries:
        data = b"".join(variants)
        pkt += le32(net_id)
        pkt += le32(len(data))
        pkt += data
    return pkt

def build_scene_sync_delta(entries):
    """SceneMultiplayer SYNC packet (delta).

    entries: list of (net_id, indexes, [variant_bytes, ...])
    """
    cmd_byte = SCENE_CMD["SYNC"] | (1 << 4)  # CMD_FLAG_0_SHIFT = 4
    pkt = bytes([cmd_byte])
    for net_id, indexes, variants in entries:
        data = b"".join(variants)
        pkt += le32(net_id)
        pkt += le64(indexes)
        pkt += le32(len(data))
        pkt += data
    return pkt

def build_scene_sys_add_peer(peer_id):
    """SceneMultiplayer SYS ADD_PEER packet."""
    return bytes([SCENE_CMD["SYS"], SYS_CMD["ADD_PEER"]]) + le32(peer_id)

def build_scene_sys_del_peer(peer_id):
    """SceneMultiplayer SYS DEL_PEER packet."""
    return bytes([SCENE_CMD["SYS"], SYS_CMD["DEL_PEER"]]) + le32(peer_id)

def build_scene_raw(data):
    """SceneMultiplayer RAW packet."""
    return bytes([SCENE_CMD["RAW"]]) + data

def build_scene_rpc_path_based(name_id, args, path, name_compression=0):
    """SceneMultiplayer RPC with path-based (uncached) node reference.

    From scene_rpc_interface.cpp _send_rpc():
    - node_id = 0x80000000 | path_offset (32-bit compression required)
    - path_offset is relative to SceneMultiplayer packet start
    - path is a null-terminated C string appended at path_offset
    """
    cmd_byte = SCENE_CMD["REMOTE_CALL"]
    cmd_byte |= (2 & 0x03) << 4  # 32-bit node compression (required for path-based)
    cmd_byte |= (name_compression & 0x01) << 6

    # Build body after node_id to calculate path offset
    body = b""

    # Name ID
    if name_compression == 0:
        body += bytes([name_id & 0xFF])
    else:
        body += le16(name_id)

    # Args
    body += bytes([len(args)])
    for arg in args:
        body += arg

    # path_offset = 1 (cmd_byte) + 4 (node_id) + len(body)
    path_offset = 1 + 4 + len(body)
    node_id = 0x80000000 | path_offset

    pkt = bytes([cmd_byte])
    pkt += le32(node_id)
    pkt += body
    pkt += path.encode("utf-8") + b"\x00"  # null-terminated C string

    return pkt

def build_scene_simplify_path(md5_str, cache_id, path):
    """SceneMultiplayer SIMPLIFY_PATH packet."""
    md5_bytes = md5_str.encode("utf-8")[:32].ljust(32, b"\x00")
    pkt = bytes([SCENE_CMD["SIMPLIFY_PATH"]])
    pkt += md5_bytes + b"\x00"  # 32 bytes + null terminator
    pkt += le32(cache_id)
    pkt += path.encode("utf-8") + b"\x00"
    return pkt

def build_scene_confirm_path(valid, cache_id):
    """SceneMultiplayer CONFIRM_PATH packet."""
    return bytes([SCENE_CMD["CONFIRM_PATH"], 1 if valid else 0]) + le32(cache_id)

# ---- Full ENet + SceneMultiplayer packet builders ----

def build_enet_send_reliable(peer_slot, channel, seq, scene_payload, ack=True):
    """ENet SEND_RELIABLE wrapping a SceneMultiplayer payload.
    Real SEND_RELIABLE commands always carry the ACKNOWLEDGE flag."""
    cmd = enet_cmd_header(ENET_CMD["SEND_RELIABLE"], channel, seq, ack=ack)
    return (
        enet_header(peer_slot, sent_time=500, has_sent_time=True)
        + cmd
        + be16(len(scene_payload))
        + scene_payload
    )

def build_enet_send_unreliable(peer_slot, channel, seq, unreliable_seq, scene_payload):
    """ENet SEND_UNRELIABLE wrapping a SceneMultiplayer payload.
    Real SEND_UNRELIABLE commands carry no command flags, so the packet
    has no SENT_TIME header flag and uses the 2-byte header."""
    cmd = enet_cmd_header(ENET_CMD["SEND_UNRELIABLE"], channel, seq)
    return (
        enet_header(peer_slot)
        + cmd
        + be16(unreliable_seq)
        + be16(len(scene_payload))
        + scene_payload
    )

# ============================================================
# Test runner
# ============================================================

def lua_bytes(data):
    """Convert Python bytes to a Lua table constructor string."""
    return "{" + ",".join(str(b) for b in data) + "}"

class TestRunner:
    def __init__(self):
        self.lua = lupa.LuaRuntime(unpack_returned_tuples=True)
        self.passed = 0
        self.failed = 0
        self._setup()

    def _setup(self):
        # Load mock Wireshark API
        with open(f"{LUA_DIR}/test_mock_wireshark.lua") as f:
            self.lua.execute(f.read())

        # Set test dir for dofile override
        self.lua.execute(f'__test_dir = "{LUA_DIR}/"')

        # Load variant module first
        with open(f"{LUA_DIR}/godot_variant.lua") as f:
            variant_src = f.read()
        self.lua.execute(variant_src)

        # Load dissector — need to handle the dofile call.
        # The dissector uses debug.getinfo to find its own path, which won't
        # work under lupa. We override dofile to load from the correct path.
        with open(f"{LUA_DIR}/godot_enet_dissector.lua") as f:
            dissector_src = f.read()

        # Replace the debug.getinfo-based path resolution with a direct dofile
        old_load = '''local script_source = debug.getinfo(1, "S").source
local script_path = script_source:sub(1, 1) == "@" and script_source:sub(2) or script_source
local script_dir = script_path:match("(.*[/\\\\])") or ""
local variant = dofile(script_dir .. "godot_variant.lua")'''
        new_load = '''local variant = dofile("godot_variant.lua")'''
        dissector_src = dissector_src.replace(old_load, new_load)

        # Also need to make the dissector function accessible
        dissector_src += '''
-- Export for testing
__dissect = dissect_godot_enet
__heuristic = heuristic_checker
__proto = godot_enet
'''
        self.lua.execute(dissector_src)

    def run_packet(self, name, packet_bytes, validations, info_contains=None,
                    info_not_contains=None, flow=None):
        """Run a packet through the dissector and check validations.

        validations: list of (pattern, expected_value_or_none) tuples.
        pattern is a Lua pattern matched against tree log labels.
        info_contains: optional substring expected in the info column.
        info_not_contains: optional substring that must NOT be in the info column.
        flow: optional (src, src_port, dst, dst_port) tuple; enables the
        peer ID cache lookups for this packet.
        """
        print(f"\n{'='*60}")
        print(f"TEST: {name}")
        print(f"Packet: {packet_bytes.hex()}")
        print(f"{'='*60}")

        self.lua.eval("reset_output()")

        lua_data = lua_bytes(packet_bytes)
        if flow:
            pinfo_call = 'create_pinfo("%s", "%s", %d, %d)' % (flow[0], flow[2], flow[1], flow[3])
        else:
            pinfo_call = "create_pinfo()"
        test_code = f'''
local data = {lua_data}
local tvb = create_tvb(data)
local pinfo = {pinfo_call}
local tree = TreeItem.new("root", 0)
__dissect(tvb, pinfo, tree)
__output.protocol = pinfo.cols.protocol
__output.info = pinfo.cols.info
'''
        try:
            self.lua.execute(test_code)
        except lupa.LuaError as e:
            print(f"  LUA ERROR: {e}")
            self.failed += 1
            return False

        # Print the tree
        self.lua.execute("print_tree_log()")

        # Get output for validation — use Lua to serialize the log as a string
        info = str(self.lua.eval("__output.info"))
        protocol = str(self.lua.eval("__output.protocol"))

        print(f"\n  Protocol: {protocol}")
        print(f"  Info: {info}")

        # Serialize log entries via Lua to avoid lupa table access issues
        log_json = self.lua.eval('''
            (function()
                local parts = {}
                for _, entry in ipairs(__output.tree_log) do
                    local val = entry.value
                    local val_str = ""
                    if val ~= nil then
                        if type(val) == "boolean" then
                            val_str = tostring(val)
                        elseif type(val) == "number" then
                            val_str = tostring(val)
                        else
                            val_str = tostring(val)
                        end
                    end
                    table.insert(parts, entry.depth .. "|" .. entry.label .. "|" .. val_str)
                end
                return table.concat(parts, "\\n")
            end)()
        ''')

        log_entries = []
        if log_json:
            for line in str(log_json).split("\n"):
                if not line.strip():
                    continue
                parts = line.split("|", 2)
                if len(parts) >= 2:
                    depth = int(parts[0]) if parts[0].isdigit() else 0
                    label = parts[1]
                    value = parts[2] if len(parts) > 2 else None
                    log_entries.append((depth, label, value))

        # Run validations — treat patterns as plain substring matches (simpler, more predictable)
        all_passed = True
        for pattern, expected in validations:
            # Unescape common Lua pattern escapes used in test definitions
            search = pattern.replace("\\(", "(").replace("\\)", ")").replace("%%", "%").replace("%-", "-")
            found = False
            for depth, label, value in log_entries:
                if search in label:
                    found = True
                    if expected is not None:
                        val_str = str(value) if value is not None else ""
                        exp = str(expected).replace("%-", "-")
                        if exp in val_str or exp in label:
                            print(f"  PASS: '{search}' -> '{label}'" + (f" = {value}" if value is not None else ""))
                        else:
                            print(f"  FAIL: '{search}' -> '{label}' = {value} (expected containing '{exp}')")
                            all_passed = False
                    else:
                        print(f"  PASS: '{search}' -> '{label}'" + (f" = {value}" if value is not None else ""))
                    break
            if not found:
                print(f"  FAIL: '{search}' -> NOT FOUND in tree")
                all_passed = False

        if info_contains is not None:
            if info_contains in info:
                print(f"  PASS: info column contains '{info_contains}' (info: '{info}')")
            else:
                print(f"  FAIL: info column '{info}' does not contain '{info_contains}'")
                all_passed = False

        if info_not_contains is not None:
            if info_not_contains in info:
                print(f"  FAIL: info column '{info}' unexpectedly contains '{info_not_contains}'")
                all_passed = False
            else:
                print(f"  PASS: info column does not contain '{info_not_contains}' (info: '{info}')")

        if all_passed:
            self.passed += 1
            print(f"\n  RESULT: PASS")
        else:
            self.failed += 1
            print(f"\n  RESULT: FAIL")
        return all_passed

    def summary(self):
        print(f"\n{'='*60}")
        print(f"RESULTS: {self.passed} passed, {self.failed} failed")
        print(f"{'='*60}")
        return self.failed == 0


    def run_heuristic(self, name, packet_bytes, expected):
        """Run a packet through the heuristic checker and check accept/reject."""
        print(f"\n{'='*60}")
        print(f"TEST: {name} (heuristic)")
        print(f"Packet: {packet_bytes.hex()}")
        print(f"{'='*60}")

        self.lua.eval("reset_output()")
        lua_data = lua_bytes(packet_bytes)
        test_code = f'''
local data = {lua_data}
local tvb = create_tvb(data)
local pinfo = create_pinfo()
local tree = TreeItem.new("root", 0)
__output.heuristic_result = __heuristic(tvb, pinfo, tree)
'''
        try:
            self.lua.execute(test_code)
        except lupa.LuaError as e:
            print(f"  LUA ERROR: {e}")
            self.failed += 1
            return False

        result = bool(self.lua.eval("__output.heuristic_result"))
        if result == expected:
            self.passed += 1
            print(f"  RESULT: PASS (heuristic returned {result})")
        else:
            self.failed += 1
            print(f"  RESULT: FAIL (heuristic returned {result}, expected {expected})")
        return result == expected


def main():
    runner = TestRunner()

    # ---- Test 1: ENet PING ----
    ping = build_enet_ping(peer_slot=1, channel=0, seq=42)
    runner.run_packet("ENet PING", ping, [
        ("Godot 4 ENet", None),
        ("Peer Slot", "1"),
        ("Sent Time: 100", None),
        ("Sent Time Present: true", None),
        ("PING", None),
        ("Channel ID", "0"),
        ("Reliable Seq", "42"),
    ])

    # ---- Test 2: ENet CONNECT ----
    connect = build_enet_connect(peer_slot=0, outgoing_peer=1, mtu=1400, channels=3)
    runner.run_packet("ENet CONNECT", connect, [
        ("CONNECT", None),
        ("MTU", "1400"),
        ("Channel Count", "3"),
        ("Outgoing Peer ID", "1"),
    ])

    # ---- Test 3: RPC with INT and STRING args ----
    rpc_payload = build_scene_rpc(
        node_id=5,
        name_id=3,
        args=[
            encode_compressed_int(42),
            encode_compressed_string("hello"),
        ],
        node_compression=0,  # 8-bit
        name_compression=0,  # 8-bit
    )
    rpc_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=1, scene_payload=rpc_payload)
    runner.run_packet("RPC with INT+STRING args", rpc_packet, [
        ("SEND_RELIABLE", None),
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("RPC \\(Remote Call\\)", None),
        ("Node ID: 5", None),
        ("Method/Name ID: 3", None),
        ("Argument Count: 2", None),
        ("Variant: INT", None),
        ("Int Value: 42", None),
        ("Variant: STRING", None),
        ("hello", None),
    ])

    # ---- Test 4: RPC with VECTOR3 and BOOL args ----
    rpc_payload2 = build_scene_rpc(
        node_id=100,
        name_id=7,
        args=[
            encode_compressed_vector3(1.0, 2.0, 3.0),
            encode_compressed_bool(True),
            encode_compressed_bool(False),
        ],
        node_compression=1,  # 16-bit
        name_compression=0,  # 8-bit
    )
    rpc_packet2 = build_enet_send_reliable(peer_slot=2, channel=1, seq=5, scene_payload=rpc_payload2)
    runner.run_packet("RPC with VECTOR3+BOOL args (16-bit node)", rpc_packet2, [
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("Node ID: 100", None),
        ("Method/Name ID: 7", None),
        ("Argument Count: 3", None),
        ("Variant: VECTOR3", None),
        ("Variant: BOOL", None),
    ])

    # ---- Test 5: SPAWN ----
    spawn_payload = build_scene_spawn(
        scene_id=0,
        path_id=10,
        net_id=20,
        name="Player",
        sync_ids=[30, 31],
        state_vars=[
            encode_compressed_vector3(10.0, 20.0, 30.0),
            encode_compressed_int(100),
        ],
    )
    spawn_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=10, scene_payload=spawn_payload)
    runner.run_packet("SPAWN with state", spawn_packet, [
        ("SceneMultiplayer: SPAWN", None),
        ("Scene ID: 0", None),
        ("Spawner Path ID: 10", None),
        ("Net ID: 20", None),
        ("Sync ID Count: 2", None),
        ("Node Name: Player", None),
        ("Initial State", None),
        ("Variant: VECTOR3", None),
        ("Variant: INT", None),
    ])

    # ---- Test 6: DESPAWN ----
    despawn_payload = build_scene_despawn(net_id=20)
    despawn_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=11, scene_payload=despawn_payload)
    runner.run_packet("DESPAWN", despawn_packet, [
        ("SceneMultiplayer: DESPAWN", None),
        ("Net ID: 20", None),
    ])

    # ---- Test 7: SYNC (full) ----
    sync_payload = build_scene_sync_full(
        sync_time=1000,
        entries=[
            (30, [encode_compressed_vector3(1.5, 2.5, 3.5)]),
            (31, [encode_compressed_int(999), encode_compressed_string("sync")]),
        ],
    )
    sync_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=12, scene_payload=sync_payload)
    runner.run_packet("SYNC (full state)", sync_packet, [
        ("SceneMultiplayer: SYNC", None),
        ("SYNC \\(Full\\)", None),
        ("Sync Time: 1000", None),
        ("Net ID: 30", None),
        ("Net ID: 31", None),
        ("Variant: VECTOR3", None),
        ("Variant: INT", None),
        ("Variant: STRING", None),
    ], info_contains="Props:3")

    # ---- Test 8: SYNC (delta) ----
    delta_payload = build_scene_sync_delta(
        entries=[
            (30, 0x0000000000000003, [encode_compressed_float(3.14)]),
        ],
    )
    delta_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=13, scene_payload=delta_payload)
    runner.run_packet("SYNC (delta)", delta_packet, [
        ("SYNC \\(Delta\\)", None),
        ("Is Delta: true", None),
        ("Net ID: 30", None),
        ("Delta Indexes", None),
        ("Variant: FLOAT", None),
    ], info_contains="Props:1")

    # ---- Test 9: SYS ADD_PEER ----
    add_peer_payload = build_scene_sys_add_peer(peer_id=42)
    add_peer_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=14, scene_payload=add_peer_payload)
    runner.run_packet("SYS ADD_PEER", add_peer_packet, [
        ("SceneMultiplayer: SYS", None),
        ("SYS Command: ADD_PEER", None),
        ("Peer ID: 42", None),
    ])

    # ---- Test 10: SYS DEL_PEER ----
    del_peer_payload = build_scene_sys_del_peer(peer_id=42)
    del_peer_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=15, scene_payload=del_peer_payload)
    runner.run_packet("SYS DEL_PEER", del_peer_packet, [
        ("SceneMultiplayer: SYS", None),
        ("SYS Command: DEL_PEER", None),
        ("Peer ID: 42", None),
    ])

    # ---- Test 11: RAW ----
    raw_payload = build_scene_raw(b"\xDE\xAD\xBE\xEF")
    raw_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=16, scene_payload=raw_payload)
    runner.run_packet("RAW data", raw_packet, [
        ("SceneMultiplayer: RAW", None),
        ("RAW Data", None),
    ])

    # ---- Test 12: SIMPLIFY_PATH ----
    simplify_payload = build_scene_simplify_path(
        md5_str="abc123def456",
        cache_id=100,
        path="/root/Player",
    )
    simplify_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=17, scene_payload=simplify_payload)
    runner.run_packet("SIMPLIFY_PATH", simplify_packet, [
        ("SceneMultiplayer: SIMPLIFY_PATH", None),
        ("RPC Methods MD5", None),
        ("Cache ID", "100"),
        ("Node Path", "/root/Player"),
    ])

    # ---- Test 13: CONFIRM_PATH ----
    confirm_payload = build_scene_confirm_path(valid=True, cache_id=100)
    confirm_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=18, scene_payload=confirm_payload)
    runner.run_packet("CONFIRM_PATH", confirm_packet, [
        ("SceneMultiplayer: CONFIRM_PATH", None),
        ("Valid RPC Checksum", None),
        ("Cache ID", "100"),
    ])

    # ---- Test 14: RPC with 32-bit node ID and 16-bit name ID ----
    rpc_payload3 = build_scene_rpc(
        node_id=70000,
        name_id=300,
        args=[encode_compressed_int(-12345)],
        node_compression=2,  # 32-bit
        name_compression=1,  # 16-bit
    )
    rpc_packet3 = build_enet_send_reliable(peer_slot=3, channel=2, seq=20, scene_payload=rpc_payload3)
    runner.run_packet("RPC with 32-bit node + 16-bit name", rpc_packet3, [
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("Node ID Compression: 32%-bit", None),
        ("Name ID Compression: 16%-bit", None),
        ("Node ID: 70000", None),
        ("Method/Name ID: 300", None),
        ("Variant: INT", None),
        ("Int Value: %-12345", None),
    ])

    # ---- Test 15: RPC byte_only mode ----
    cmd_byte = SCENE_CMD["REMOTE_CALL"] | 0x80  # byte_only flag
    byte_only_payload = bytes([cmd_byte, 5, 3]) + b"\x01\x02\x03\x04"
    byte_only_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=21, scene_payload=byte_only_payload)
    runner.run_packet("RPC byte_only mode", byte_only_packet, [
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("Byte Only / No Args", None),
        ("Raw bytes payload", None),
    ])

    # ---- Test 16: SEND_UNRELIABLE ----
    unrel_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_compressed_int(1)],
    )
    unrel_packet = build_enet_send_unreliable(
        peer_slot=1, channel=0, seq=1, unreliable_seq=100,
        scene_payload=unrel_payload,
    )
    runner.run_packet("SEND_UNRELIABLE", unrel_packet, [
        ("SEND_UNRELIABLE", None),
        ("Unreliable Seq", "100"),
        ("SceneMultiplayer: REMOTE_CALL", None),
    ])

    # ---- Test 17: Multiple variants of different types ----
    multi_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_int(0),
            encode_compressed_int(127),
            encode_compressed_int(128),
            encode_compressed_int(32767),
            encode_compressed_int(32768),
            encode_compressed_int(-1),
            encode_compressed_int(-128),
            encode_compressed_int(-129),
            encode_compressed_float(3.14159),
            encode_compressed_string(""),
            encode_compressed_string("A"),
            encode_compressed_string("ABCD"),
            encode_compressed_string("ABCDE"),
            encode_compressed_vector2i(-5, 10),
            encode_compressed_color(1.0, 0.5, 0.0, 1.0),
            encode_compressed_packed_byte_array(b"\x01\x02\x03"),
        ],
    )
    multi_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=22, scene_payload=multi_payload)
    runner.run_packet("Many variant types", multi_packet, [
        ("Argument Count", "16"),
        ("Variant: INT", None),
        ("Variant: FLOAT", None),
        ("Variant: STRING", None),
        ("Variant: VECTOR2I", None),
        ("Variant: COLOR", None),
        ("Variant: PACKED_BYTE_ARRAY", None),
    ])

    # ---- Test 18: Compressed ENet packet (should be detected but not parsed) ----
    compressed_packet = (
        enet_header(peer_slot=1, sent_time=0, compressed=True)
        + b"\x00\x01\x02\x03"
    )
    runner.run_packet("Compressed ENet packet", compressed_packet, [
        ("Compressed: true", None),
        ("COMPRESSED", None),
    ])

    # ---- Test 18b: SEND_UNSEQUENCED with 2-byte header (regression) ----
    # Real Godot traffic: unsequenced/unreliable commands carry no ACKNOWLEDGE
    # flag, so the header SENT_TIME flag is clear and the header is 2 bytes.
    # (Verified against a real capture: field0=0x0000, command byte 0x49.)
    unseq_scene = build_scene_raw(b"\x01\x02\x03\x04")
    unseq_packet = (
        enet_header(0)
        + enet_cmd_header(ENET_CMD["SEND_UNSEQUENCED"], 1, 0, unseq=True)
        + be16(1)                  # unsequencedGroup
        + be16(len(unseq_scene))   # dataLength
        + unseq_scene
    )
    runner.run_packet("SEND_UNSEQUENCED (2-byte header)", unseq_packet, [
        ("SEND_UNSEQUENCED", None),
        ("Unsequenced Group", "1"),
        ("Compressed: false", None),
        ("Sent Time Present: false", None),
        ("SceneMultiplayer: RAW", None),
        ("Peer Slot", "0"),
    ])

    # ---- Test 18c: exact UDP payload from a real Godot 4.8 capture ----
    # A real SEND_UNSEQUENCED packet carrying a SceneMultiplayer SYNC.
    # The old header parsing mislabeled every such packet as "compressed".
    real_frame = bytes.fromhex(
        "00004901000000010017062600010000800c00000005000000000000000000000000"
    )
    runner.run_packet("Real capture frame (SEND_UNSEQUENCED SYNC)", real_frame, [
        ("SEND_UNSEQUENCED", None),
        ("Compressed: false", None),
        ("SceneMultiplayer", None),
    ])

    # ---- Heuristic tests ----
    runner.run_heuristic("Heuristic accepts SEND_UNSEQUENCED (2-byte hdr)", unseq_packet, True)
    runner.run_heuristic("Heuristic accepts PING (4-byte hdr)", ping, True)
    runner.run_heuristic("Heuristic rejects random bytes",
                         bytes.fromhex("01020304050607080910"), False)
    runner.run_heuristic("Heuristic rejects truncated command",
                         bytes.fromhex("00004901000000010017"), False)
    runner.run_heuristic("Heuristic rejects compressed packet", compressed_packet, False)

    # ---- Regression: real capture packets (nested full-format variants) ----
    # Real Godot capture: SYNC (full), state = DICTIONARY{StringName: INT} +
    # NODE_PATH. Variants nested inside DICTIONARY/ARRAY are always full
    # marshalling format (INT = 4-byte header + LE32), NOT compressed meta
    # bytes — marshalls.cpp decode_variant recurses with full-format decoding.
    real_dict_packet = bytes.fromhex(
        "0000490100000001006f06130001000080640000001b0000000300000015000000010000006100000002000000010000"
        "001500000001000000620000000200000002000000150000000100000064000000020000000400000016000000020000"
        "80000000000100000004000000726f6f74040000004d61696e"
    )
    runner.run_packet("Real capture: SYNC dict + NODE_PATH", real_dict_packet, [
        ("Variant: DICTIONARY", None),
        ("Entry Count: 3", None),
        ("String Value: a", None),
        ("Int Value: 1", None),
        ("Int Value: 4", None),
        ("Variant: NODE_PATH", None),
        ("root/Main", None),
    ], info_contains="Props:2")

    # Real Godot capture: SYNC (full), state = single OBJECT encoded as ID
    # (HEADER_DATA_FLAG_OBJECT_AS_ID): 4-byte header + 8-byte ObjectID LE.
    real_obj_packet = bytes.fromhex(
        "00004901000000070017067c00010000800c00000018000100f905007d06000000"
    )
    runner.run_packet("Real capture: SYNC OBJECT as ID", real_obj_packet, [
        ("Variant: OBJECT", None),
        ("Object ID: 27866957305", None),
    ], info_contains="Props:1")

    # ---- Peer ID cache: handshake correlation across flows ----
    # The dissector caches (flow, ENet header peer slot) -> Godot peer ID from
    # the CONNECT/VERIFY_CONNECT handshake, then shows the peer ID in the
    # info column. The ENet slot index appears only in the tree ("Peer Slot").
    PEER_ID = 1225797939  # client peer ID from real capture frame 92
    flow_a = ("10.0.0.2", 35123, "10.0.0.1", 6999)  # client -> server
    flow_b = ("10.0.0.1", 6999, "10.0.0.2", 35123)  # server -> client

    # 1. Client CONNECT on flow A: header peerID 0xFFF (unconnected), connect
    #    data = PEER_ID, body outgoingPeerID = 0 (client's slot for the server).
    connect_pkt = build_enet_connect(peer_slot=0xFFF, outgoing_peer=0, peer_id=PEER_ID)
    runner.run_packet("Peer ID cache: client CONNECT", connect_pkt, [
        ("CONNECT", None),
        ("Connect Data", None),
        (f"Peer ID: {PEER_ID}", None),
    ], info_contains=f"Peer:{PEER_ID}→1", flow=flow_a)

    # 2. Server VERIFY_CONNECT on flow B: body outgoingPeerID = 5 (the slot
    #    the server assigned the client); header peerID 0 (client's slot for
    #    the server). Completes the mapping in both directions.
    verify_pkt = build_enet_verify_connect(peer_slot=0, server_slot=5)
    runner.run_packet("Peer ID cache: server VERIFY_CONNECT", verify_pkt, [
        ("VERIFY_CONNECT", None),
    ], info_contains=f"Peer:1→{PEER_ID}", flow=flow_b)

    # 3. Client data packet on flow A with the server-assigned slot (5) in
    #    the header: info column shows the cached peer ID.
    client_data = build_enet_send_reliable(peer_slot=5, channel=0, seq=1,
                                           scene_payload=build_scene_raw(b"\x01"))
    runner.run_packet("Peer ID cache: client data shows peer ID", client_data, [
        ("SEND_RELIABLE", None),
        (f"Peer ID: {PEER_ID}", None),
    ], info_contains=f"Peer:{PEER_ID}→1", flow=flow_a)

    # 4. Server data packet on flow B with the client-assigned slot (0):
    #    labelled with the server peer ID (1, hardcoded by Godot).
    server_data = build_enet_send_reliable(peer_slot=0, channel=0, seq=2,
                                           scene_payload=build_scene_raw(b"\x02"))
    runner.run_packet("Peer ID cache: server data shows server peer ID", server_data, [
        ("SEND_RELIABLE", None),
    ], info_contains=f"Peer:1→{PEER_ID}", flow=flow_b)

    # 5. Unknown flow (no handshake seen): no peer ID in the info column;
    #    the slot index still appears in the tree as "Peer Slot".
    unknown_data = build_enet_send_reliable(peer_slot=7, channel=0, seq=3,
                                            scene_payload=build_scene_raw(b"\x03"))
    runner.run_packet("Peer ID cache: unknown flow shows no peer ID", unknown_data, [
        ("SEND_RELIABLE", None),
        ("Peer Slot: 7", None),
    ], info_contains="Cmds:1", info_not_contains="Peer:",
       flow=("10.9.9.9", 1111, "10.8.8.8", 2222))

    # 6. Known flow but unknown slot (e.g. client data captured before the
    #    VERIFY_CONNECT arrived): src shows "?", dst is known (the server).
    unknown_slot_data = build_enet_send_reliable(peer_slot=9, channel=0, seq=4,
                                                 scene_payload=build_scene_raw(b"\x04"))
    runner.run_packet("Peer ID cache: known flow, unknown slot", unknown_slot_data, [
        ("SEND_RELIABLE", None),
        ("Peer Slot: 9", None),
    ], info_contains="Peer:?→1", flow=flow_a)

    # ---- Test 19: DICTIONARY variant (untyped) ----
    dict_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_dictionary([
                (encode_compressed_string("key1"), encode_full_int(100)),
                (encode_compressed_string("key2"), encode_compressed_string("value2")),
            ]),
        ],
    )
    dict_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=30, scene_payload=dict_payload)
    runner.run_packet("DICTIONARY variant (untyped)", dict_packet, [
        ("Variant: DICTIONARY", None),
        ("Entry Count: 2", None),
        ("Key[0]", None),
        ("Value[0]", None),
        ("key1", None),
        ("key2", None),
        ("Int Value: 100", None),
    ])

    # ---- Test 20: DICTIONARY variant (typed, BUILTIN key+value) ----
    typed_dict_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_dictionary(
                [(encode_compressed_string("a"), encode_full_int(1))],
                key_kind=1, value_kind=1,
                key_type=VARIANT_TYPES["STRING"],
                value_type=VARIANT_TYPES["INT"],
            ),
        ],
    )
    typed_dict_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=31, scene_payload=typed_dict_payload)
    runner.run_packet("DICTIONARY variant (typed)", typed_dict_packet, [
        ("Variant: DICTIONARY", None),
        ("Entry Count: 1", None),
        ("Int Value: 1", None),
    ])

    # ---- Test 21: ARRAY variant (untyped) ----
    array_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_array([
                encode_full_int(10),
                encode_full_int(20),
                encode_full_int(30),
            ]),
        ],
    )
    array_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=32, scene_payload=array_payload)
    runner.run_packet("ARRAY variant (untyped)", array_packet, [
        ("Variant: ARRAY", None),
        ("Element Count: 3", None),
        ("Elem[0]", None),
        ("Elem[1]", None),
        ("Elem[2]", None),
        ("Int Value: 30", None),
    ])

    # ---- Test 22: ARRAY variant (typed, BUILTIN) ----
    typed_array_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_array(
                [encode_full_int(42), encode_full_int(99)],
                elem_kind=1,
                elem_type=VARIANT_TYPES["INT"],
            ),
        ],
    )
    typed_array_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=33, scene_payload=typed_array_payload)
    runner.run_packet("ARRAY variant (typed)", typed_array_packet, [
        ("Variant: ARRAY", None),
        ("Element Count: 2", None),
        ("Int Value: 99", None),
    ])

    # ---- Test 23: NODE_PATH variant ----
    node_path_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_node_path(
                names=["root", "Player", "Sprite2D"],
                subnames=["position"],
            ),
        ],
    )
    node_path_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=34, scene_payload=node_path_payload)
    runner.run_packet("NODE_PATH variant", node_path_packet, [
        ("Variant: NODE_PATH", None),
        ("root/Player/Sprite2D:position", None),
    ])

    # ---- Test 24: NODE_PATH variant (names only, no subnames) ----
    node_path_payload2 = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_node_path(names=["root", "UI", "Label"]),
        ],
    )
    node_path_packet2 = build_enet_send_reliable(peer_slot=1, channel=0, seq=35, scene_payload=node_path_payload2)
    runner.run_packet("NODE_PATH variant (no subnames)", node_path_packet2, [
        ("Variant: NODE_PATH", None),
        ("root/UI/Label", None),
    ])

    # ---- Test 25: Path-based RPC (uncached node reference) ----
    path_rpc_payload = build_scene_rpc_path_based(
        name_id=5,
        args=[encode_compressed_int(42), encode_compressed_string("hello")],
        path="/root/Game/Player",
        name_compression=0,
    )
    path_rpc_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=36, scene_payload=path_rpc_payload)
    runner.run_packet("Path-based RPC (uncached node)", path_rpc_packet, [
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("Node Path (not cached): true", None),
        ("Node Path: /root/Game/Player", None),
        ("Method/Name ID: 5", None),
        ("Variant: INT", None),
        ("Variant: STRING", None),
    ])

    # ---- Test 26: Nested ARRAY inside DICTIONARY ----
    nested_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_dictionary([
                (encode_compressed_string("items"),
                 encode_compressed_array([
                     encode_full_int(1),
                     encode_full_int(2),
                 ])),
            ]),
        ],
    )
    nested_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=37, scene_payload=nested_payload)
    runner.run_packet("Nested ARRAY in DICTIONARY", nested_packet, [
        ("Variant: DICTIONARY", None),
        ("Variant: ARRAY", None),
        ("items", None),
        ("Int Value: 2", None),
    ])

        # ---- Test 27: Empty packed byte array (count=0) ----
    empty_packed_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_compressed_packed_byte_array(b""),
            encode_compressed_int(42),  # subsequent arg must still parse
        ],
    )
    empty_packed_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=40, scene_payload=empty_packed_payload)
    runner.run_packet("Empty packed array + subsequent arg", empty_packed_packet, [
        ("Variant: PACKED_BYTE_ARRAY", None),
        ("[0 bytes]", None),
        ("Variant: INT", None),
        ("Int Value: 42", None),
    ])

    # ---- Test 28: PACKED_STRING_ARRAY ----
    def encode_packed_string_array(strings):
        t = VARIANT_TYPES["PACKED_STRING_ARRAY"]
        header = encode_full_variant_header(t, 0)
        pkt = header + le32(len(strings))
        for s in strings:
            pkt += godot_string(s)
        return pkt

    packed_str_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_packed_string_array(["alpha", "beta", "gamma"])],
    )
    packed_str_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=41, scene_payload=packed_str_payload)
    runner.run_packet("PACKED_STRING_ARRAY", packed_str_packet, [
        ("Variant: PACKED_STRING_ARRAY", None),
        ("alpha", None),
        ("beta", None),
        ("gamma", None),
    ])

    # ---- Test 29: PACKED_VECTOR3_ARRAY ----
    def encode_packed_vector3_array(vectors):
        t = VARIANT_TYPES["PACKED_VECTOR3_ARRAY"]
        header = encode_full_variant_header(t, 0)
        pkt = header + le32(len(vectors))
        for x, y, z in vectors:
            pkt += le_float(x) + le_float(y) + le_float(z)
        return pkt

    packed_vec_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_packed_vector3_array([(1.0, 2.0, 3.0), (4.0, 5.0, 6.0)])],
    )
    packed_vec_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=42, scene_payload=packed_vec_payload)
    runner.run_packet("PACKED_VECTOR3_ARRAY", packed_vec_packet, [
        ("Variant: PACKED_VECTOR3_ARRAY", None),
        ("[2 vec3]", None),
    ])

    # ---- Test 30: Multiple ENet commands in one UDP packet ----
    # First command: SEND_RELIABLE with RPC payload
    # Second command: PING
    # The SceneMultiplayer parser must NOT read into the PING command.
    rpc_payload_multi = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_compressed_int(7)],
    )
    cmd1 = (
        enet_cmd_header(ENET_CMD["SEND_RELIABLE"], 0, 1, ack=True)
        + be16(len(rpc_payload_multi))
        + rpc_payload_multi
    )
    cmd2 = enet_cmd_header(ENET_CMD["PING"], 0, 2, ack=True)
    multi_cmd_packet = enet_header(1, sent_time=100, has_sent_time=True) + cmd1 + cmd2
    runner.run_packet("Multiple ENet commands in one packet", multi_cmd_packet, [
        ("SEND_RELIABLE", None),
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("Int Value: 7", None),
        ("PING", None),
        ("Reliable Seq: 2", None),
    ])

    # ---- Test 31: SYS RELAY with nested RPC ----
    inner_rpc = build_scene_rpc(
        node_id=5, name_id=2,
        args=[encode_compressed_string("relayed")],
    )
    relay_payload = (
        bytes([SCENE_CMD["SYS"], SYS_CMD["RELAY"]])
        + le32(99)  # target peer
        + inner_rpc
    )
    relay_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=43, scene_payload=relay_payload)
    runner.run_packet("SYS RELAY with nested RPC", relay_packet, [
        ("SceneMultiplayer: SYS", None),
        ("SYS Command: RELAY", None),
        ("Peer ID: 99", None),
        ("Relayed Packet", None),
        ("SceneMultiplayer: REMOTE_CALL", None),
        ("relayed", None),
    ])

    # ---- Test 32: SPAWN with custom arg (scene_id=255) ----
    def build_scene_spawn_custom(path_id, net_id, name, custom_arg):
        name_bytes = name.encode("utf-8") + b"\x00"
        pkt = bytes([SCENE_CMD["SPAWN"]])
        pkt += bytes([255])  # INVALID_ID = custom spawn
        pkt += le32(path_id)
        pkt += le32(net_id)
        pkt += le32(0)  # sync_count
        pkt += le32(len(name_bytes))
        pkt += name_bytes
        pkt += le32(len(custom_arg))
        pkt += custom_arg
        return pkt

    custom_spawn_payload = build_scene_spawn_custom(
        path_id=10, net_id=50, name="CustomNode",
        custom_arg=encode_compressed_string("spawn_data"),
    )
    custom_spawn_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=44, scene_payload=custom_spawn_payload)
    runner.run_packet("SPAWN with custom arg", custom_spawn_packet, [
        ("SceneMultiplayer: SPAWN", None),
        ("Scene ID: 255", None),
        ("Node Name: CustomNode", None),
        ("Custom Spawn Arg", None),
        ("spawn_data", None),
    ])

    # ---- Test 33: ENet ACKNOWLEDGE ----
    ack_packet = (
        enet_header(1)  # ACKNOWLEDGE commands carry no flags: 2-byte header
        + enet_cmd_header(ENET_CMD["ACKNOWLEDGE"], 0, 5)
        + be16(3)   # receivedReliableSequenceNumber
        + be16(150) # receivedSentTime
    )
    runner.run_packet("ENet ACKNOWLEDGE", ack_packet, [
        ("ACKNOWLEDGE", None),
        ("Received Reliable Seq: 3", None),
        ("Received Sent Time: 150", None),
    ])

    # ---- Test 34: ENet DISCONNECT ----
    disc_packet = (
        enet_header(1, sent_time=0, has_sent_time=True)
        + enet_cmd_header(ENET_CMD["DISCONNECT"], 0, 0, ack=True)
        + be32(0xDEADBEEF)
    )
    runner.run_packet("ENet DISCONNECT", disc_packet, [
        ("DISCONNECT", None),
        ("Disconnect Data", None),
    ])

    # ---- Test 35: ENet BANDWIDTH_LIMIT ----
    bw_packet = (
        enet_header(1, sent_time=0, has_sent_time=True)
        + enet_cmd_header(ENET_CMD["BANDWIDTH_LIMIT"], 0, 0, ack=True)
        + be32(56000)  # incomingBandwidth
        + be32(64000)  # outgoingBandwidth
    )
    runner.run_packet("ENet BANDWIDTH_LIMIT", bw_packet, [
        ("BANDWIDTH_LIMIT", None),
        ("Incoming Bandwidth: 56000", None),
        ("Outgoing Bandwidth: 64000", None),
    ])

    # ---- Test 36: RPC with NIL variant ----
    def encode_compressed_nil():
        t = VARIANT_TYPES["NIL"]
        return encode_full_variant_header(t, 0)

    nil_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_compressed_nil(), encode_compressed_int(1)],
    )
    nil_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=45, scene_payload=nil_payload)
    runner.run_packet("NIL variant", nil_packet, [
        ("Variant: NIL", None),
        ("nil", None),
        ("Variant: INT", None),
    ])

    # ---- Test 37: OBJECT encoded as ID ----
    def encode_object_as_id(obj_id):
        """OBJECT variant encoded as ID (HEADER_DATA_FLAG_OBJECT_AS_ID set).

        In the compressed format, this is: meta byte (type=24) + 3 bytes header
        rest (with flag bit 0 set in the flags uint16) + 8-byte ObjectID.
        """
        t = VARIANT_TYPES["OBJECT"]
        # Header flags: bit 0 = OBJECT_AS_ID (same bit as HEADER_DATA_FLAG_64)
        header = encode_full_variant_header(t, 0x0001)
        return header + le64(obj_id)

    obj_id_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            encode_object_as_id(0x12345678),
            encode_compressed_int(42),  # must still parse after object
        ],
    )
    obj_id_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=50, scene_payload=obj_id_payload)
    runner.run_packet("OBJECT as ID + subsequent arg", obj_id_packet, [
        ("Variant: OBJECT", None),
        ("Object ID", "305419896"),  # 0x12345678
        ("Variant: INT", None),
        ("Int Value: 42", None),
    ])

    # ---- Test 38: OBJECT as ID (null) ----
    null_obj_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_object_as_id(0)],
    )
    null_obj_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=51, scene_payload=null_obj_payload)
    runner.run_packet("OBJECT as ID (null)", null_obj_packet, [
        ("Variant: OBJECT", None),
        ("null", None),
    ])

    # ---- Test 39: Full OBJECT (opaque, size-determined) ----
    def encode_full_object(class_name, properties):
        """Full OBJECT variant (HEADER_DATA_FLAG_OBJECT_AS_ID clear).

        Format: 4-byte header + class name string + property count +
        (property name string + property value variant) * count.
        Property values use the FULL marshalling format.
        """
        t = VARIANT_TYPES["OBJECT"]
        header = encode_full_variant_header(t, 0)  # flag clear = full object
        pkt = header
        pkt += godot_string(class_name)
        if class_name:
            pkt += le32(len(properties))
            for name, value in properties:
                pkt += godot_string(name)
                pkt += value  # value is already in full format
        return pkt

    def encode_full_variant_int(val):
        """INT in full marshalling format (4-byte header + 4-byte data)."""
        t = VARIANT_TYPES["INT"]
        header = encode_full_variant_header(t, 0)
        return header + le32(val & 0xFFFFFFFF)

    def encode_full_variant_string(s):
        """STRING in full marshalling format."""
        t = VARIANT_TYPES["STRING"]
        header = encode_full_variant_header(t, 0)
        return header + godot_string(s)

    full_obj = encode_full_object("Node2D", [
        ("position", encode_full_variant_string("(100, 200)")),
        ("health", encode_full_variant_int(100)),
    ])
    full_obj_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[
            full_obj,
            encode_compressed_int(99),  # must still parse after full object
        ],
    )
    full_obj_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=52, scene_payload=full_obj_payload)
    runner.run_packet("Full OBJECT (opaque) + subsequent arg", full_obj_packet, [
        ("Variant: OBJECT", None),
        ("full object", None),
        ("opaque", None),
        ("Variant: INT", None),
        ("Int Value: 99", None),
    ])

    # ---- Test 40: Full OBJECT with null class name ----
    null_full_obj = encode_full_object("", [])
    null_full_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[null_full_obj, encode_compressed_int(7)],
    )
    null_full_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=53, scene_payload=null_full_payload)
    runner.run_packet("Full OBJECT (null class) + subsequent arg", null_full_packet, [
        ("Variant: OBJECT", None),
        ("Variant: INT", None),
        ("Int Value: 7", None),
    ])

    # ---- Test 41: CALLABLE variant ----
    def encode_callable():
        """CALLABLE: just the 4-byte header, no data (not serializable)."""
        t = VARIANT_TYPES["CALLABLE"]
        return encode_full_variant_header(t, 0)

    callable_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_callable(), encode_compressed_int(5)],
    )
    callable_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=54, scene_payload=callable_payload)
    runner.run_packet("CALLABLE + subsequent arg", callable_packet, [
        ("Variant: CALLABLE", None),
        ("not serializable", None),
        ("Variant: INT", None),
        ("Int Value: 5", None),
    ])

    # ---- Test 42: SIGNAL variant ----
    def encode_signal(name, obj_id):
        """SIGNAL: 4-byte header + name string + 8-byte ObjectID."""
        t = VARIANT_TYPES["SIGNAL"]
        header = encode_full_variant_header(t, 0)
        return header + godot_string(name) + le64(obj_id)

    signal_payload = build_scene_rpc(
        node_id=1, name_id=1,
        args=[encode_signal("pressed", 0xABCDEF), encode_compressed_int(3)],
    )
    signal_packet = build_enet_send_reliable(peer_slot=1, channel=0, seq=55, scene_payload=signal_payload)
    runner.run_packet("SIGNAL + subsequent arg", signal_packet, [
        ("Variant: SIGNAL", None),
        ("pressed", None),
        ("Variant: INT", None),
        ("Int Value: 3", None),
    ])

    return runner.summary()


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
