-- Godot 4 SceneMultiplayer + ENet Protocol Dissector for Wireshark
-- Parses ENet control headers and Godot SceneMultiplayer payload commands.
-- Godot Object variants are out of scope for parsing.
--
-- Installation:
--   Copy BOTH godot_enet_dissector.lua AND godot_variant.lua to your Wireshark
--   plugins directory:
--     Linux:   ~/.local/lib/wireshark/plugins/
--     macOS:   ~/.local/lib/wireshark/plugins/
--     Windows: %APPDATA%\Wireshark\plugins\
--
-- The dissector uses a heuristic to auto-detect Godot ENet traffic on any
-- UDP port. You can also configure specific ports via Preferences >
-- Protocols > GodotENet, or use Analyze > Decode As... for individual ports.
-- Godot has no default port — the port is chosen by each project.

local godot_enet = Proto("GodotENet", "Godot 4 ENet + SceneMultiplayer")

-- Load the variant module from the same directory as this script.
-- Wireshark's working directory is NOT the plugin directory, so a bare
-- dofile("godot_variant.lua") would fail. Resolve via debug.getinfo.
local script_source = debug.getinfo(1, "S").source
local script_path = script_source:sub(1, 1) == "@" and script_source:sub(2) or script_source
local script_dir = script_path:match("(.*[/\\])") or ""
local variant = dofile(script_dir .. "godot_variant.lua")

-- ENet Protocol Command types
local enet_commands = {
    [0]  = "NONE",
    [1]  = "ACKNOWLEDGE",
    [2]  = "CONNECT",
    [3]  = "VERIFY_CONNECT",
    [4]  = "DISCONNECT",
    [5]  = "PING",
    [6]  = "SEND_RELIABLE",
    [7]  = "SEND_UNRELIABLE",
    [8]  = "SEND_FRAGMENT",
    [9]  = "SEND_UNSEQUENCED",
    [10] = "BANDWIDTH_LIMIT",
    [11] = "THROTTLE_CONFIGURE",
    [12] = "SEND_UNRELIABLE_FRAGMENT",
}

-- Godot SceneMultiplayer Network Commands (low 3 bits of first payload byte)
local scene_commands = {
    [0] = "REMOTE_CALL",
    [1] = "SIMPLIFY_PATH",
    [2] = "CONFIRM_PATH",
    [3] = "RAW",
    [4] = "SPAWN",
    [5] = "DESPAWN",
    [6] = "SYNC",
    [7] = "SYS",
}

-- Godot SceneMultiplayer SYS sub-commands
local sys_commands = {
    [0] = "AUTH",
    [1] = "ADD_PEER",
    [2] = "DEL_PEER",
    [3] = "RELAY",
}

-- Protocol fields - ENet
-- ENet header peerID: the slot index the RECEIVER assigned the sender (ENet's
-- outgoingPeerID). Not user-visible in the engine — shown as "Peer Slot".
-- The Godot multiplayer peer ID (MultiplayerAPI.get_unique_id()) is a
-- different ID space, carried in CONNECT data / SYS commands — shown as
-- "Peer ID".
local f_enet_peer_slot = ProtoField.uint16("godot_enet.peer_slot", "Peer Slot", base.DEC)
local f_enet_peer_id = ProtoField.uint32("godot_enet.peer_id", "Peer ID", base.DEC)
local f_enet_sent_time = ProtoField.uint16("godot_enet.sent_time", "Sent Time", base.DEC)
local f_enet_header_flags = ProtoField.uint16("godot_enet.header_flags", "Header Flags", base.HEX)
local f_enet_session = ProtoField.uint16("godot_enet.session", "Session", base.DEC)
local f_enet_compressed = ProtoField.bool("godot_enet.compressed", "Compressed")
local f_enet_sent_time_flag = ProtoField.bool("godot_enet.sent_time_present", "Sent Time Present")
local f_enet_command = ProtoField.uint8("godot_enet.command", "Command", base.DEC, enet_commands)
local f_enet_command_raw = ProtoField.uint8("godot_enet.command_raw", "Command (raw)", base.HEX)
local f_enet_channel = ProtoField.uint8("godot_enet.channel_id", "Channel ID", base.DEC)
local f_enet_reliable_seq = ProtoField.uint16("godot_enet.reliable_seq", "Reliable Seq", base.DEC)
local f_enet_flag_ack = ProtoField.bool("godot_enet.flag_ack", "Flag: Acknowledge")
local f_enet_flag_unseq = ProtoField.bool("godot_enet.flag_unseq", "Flag: Unsequenced")
local f_enet_ack_recv_seq = ProtoField.uint16("godot_enet.ack_recv_seq", "Received Reliable Seq", base.DEC)
local f_enet_ack_recv_time = ProtoField.uint16("godot_enet.ack_recv_time", "Received Sent Time", base.DEC)
local f_enet_connect_out_peer = ProtoField.uint16("godot_enet.connect_out_peer", "Outgoing Peer ID", base.DEC)
local f_enet_connect_in_session = ProtoField.uint8("godot_enet.connect_in_session", "Incoming Session ID", base.DEC)
local f_enet_connect_out_session = ProtoField.uint8("godot_enet.connect_out_session", "Outgoing Session ID", base.DEC)
local f_enet_connect_mtu = ProtoField.uint32("godot_enet.connect_mtu", "MTU", base.DEC)
local f_enet_connect_window = ProtoField.uint32("godot_enet.connect_window", "Window Size", base.DEC)
local f_enet_connect_channels = ProtoField.uint32("godot_enet.connect_channels", "Channel Count", base.DEC)
local f_enet_connect_in_bw = ProtoField.uint32("godot_enet.connect_in_bw", "Incoming Bandwidth", base.DEC)
local f_enet_connect_out_bw = ProtoField.uint32("godot_enet.connect_out_bw", "Outgoing Bandwidth", base.DEC)
local f_enet_connect_throttle_interval = ProtoField.uint32("godot_enet.connect_throttle_interval", "Throttle Interval", base.DEC)
local f_enet_connect_throttle_accel = ProtoField.uint32("godot_enet.connect_throttle_accel", "Throttle Acceleration", base.DEC)
local f_enet_connect_throttle_decel = ProtoField.uint32("godot_enet.connect_throttle_decel", "Throttle Deceleration", base.DEC)
local f_enet_connect_id = ProtoField.uint32("godot_enet.connect_id", "Connect ID", base.DEC)
local f_enet_connect_data = ProtoField.uint32("godot_enet.connect_data", "Connect Data", base.DEC)
local f_enet_disconnect_data = ProtoField.uint32("godot_enet.disconnect_data", "Disconnect Data", base.DEC)
local f_enet_send_data_len = ProtoField.uint16("godot_enet.send_data_len", "Data Length", base.DEC)
local f_enet_send_unrel_seq = ProtoField.uint16("godot_enet.send_unrel_seq", "Unreliable Seq", base.DEC)
local f_enet_send_unseq_group = ProtoField.uint16("godot_enet.send_unseq_group", "Unsequenced Group", base.DEC)
local f_enet_frag_start_seq = ProtoField.uint16("godot_enet.frag_start_seq", "Start Sequence Number", base.DEC)
local f_enet_frag_count = ProtoField.uint32("godot_enet.frag_count", "Fragment Count", base.DEC)
local f_enet_frag_number = ProtoField.uint32("godot_enet.frag_number", "Fragment Number", base.DEC)
local f_enet_frag_total_len = ProtoField.uint32("godot_enet.frag_total_len", "Total Length", base.DEC)
local f_enet_frag_offset = ProtoField.uint32("godot_enet.frag_offset", "Fragment Offset", base.DEC)
local f_enet_bw_in = ProtoField.uint32("godot_enet.bw_in", "Incoming Bandwidth", base.DEC)
local f_enet_bw_out = ProtoField.uint32("godot_enet.bw_out", "Outgoing Bandwidth", base.DEC)
local f_enet_throttle_interval = ProtoField.uint32("godot_enet.throttle_interval", "Throttle Interval", base.DEC)
local f_enet_throttle_accel = ProtoField.uint32("godot_enet.throttle_accel", "Throttle Acceleration", base.DEC)
local f_enet_throttle_decel = ProtoField.uint32("godot_enet.throttle_decel", "Throttle Deceleration", base.DEC)
local f_enet_payload = ProtoField.bytes("godot_enet.payload", "Payload")

-- Protocol fields - SceneMultiplayer
local f_scene_cmd = ProtoField.uint8("godot_scene.command", "Command", base.DEC, scene_commands)
local f_scene_cmd_raw = ProtoField.uint8("godot_scene.command_raw", "Command Byte", base.HEX)
local f_scene_flag0 = ProtoField.bool("godot_scene.flag0", "Flag 0 (bit 4)")
local f_scene_flag1 = ProtoField.bool("godot_scene.flag1", "Flag 1 (bit 5)")
local f_scene_flag2 = ProtoField.bool("godot_scene.flag2", "Flag 2 (bit 6)")
local f_scene_flag3 = ProtoField.bool("godot_scene.flag3", "Flag 3 (bit 7)")
local f_scene_sys_cmd = ProtoField.uint8("godot_scene.sys_command", "SYS Command", base.DEC, sys_commands)
local f_scene_sys_peer = ProtoField.uint32("godot_scene.sys_peer", "Peer ID", base.DEC)
local f_scene_raw_data = ProtoField.bytes("godot_scene.raw_data", "Raw Data")

-- Protocol fields - RPC
local f_rpc_node_compression = ProtoField.uint8("godot_scene.rpc.node_compression", "Node ID Compression", base.DEC, {
    [0] = "8-bit", [1] = "16-bit", [2] = "32-bit"
})
local f_rpc_name_compression = ProtoField.uint8("godot_scene.rpc.name_compression", "Name ID Compression", base.DEC, {
    [0] = "8-bit", [1] = "16-bit"
})
local f_rpc_byte_only = ProtoField.bool("godot_scene.rpc.byte_only", "Byte Only / No Args")
local f_rpc_node_id = ProtoField.uint32("godot_scene.rpc.node_id", "Node ID", base.DEC)
local f_rpc_node_path_flag = ProtoField.bool("godot_scene.rpc.node_path_flag", "Node Path (not cached)")
local f_rpc_node_path_offset = ProtoField.uint32("godot_scene.rpc.node_path_offset", "Path Offset", base.DEC)
local f_rpc_node_path = ProtoField.string("godot_scene.rpc.node_path", "Node Path")
local f_rpc_name_id = ProtoField.uint16("godot_scene.rpc.name_id", "Method/Name ID", base.DEC)
local f_rpc_arg_count = ProtoField.uint8("godot_scene.rpc.arg_count", "Argument Count", base.DEC)

-- Protocol fields - Cache (SIMPLIFY_PATH / CONFIRM_PATH)
local f_cache_md5 = ProtoField.string("godot_scene.cache.md5", "RPC Methods MD5")
local f_cache_id = ProtoField.uint32("godot_scene.cache.id", "Cache ID", base.DEC)
local f_cache_path = ProtoField.string("godot_scene.cache.path", "Node Path")
local f_cache_valid = ProtoField.bool("godot_scene.cache.valid", "Valid RPC Checksum")

-- Protocol fields - SPAWN
local f_spawn_scene_id = ProtoField.uint8("godot_scene.spawn.scene_id", "Scene ID", base.DEC)
local f_spawn_path_id = ProtoField.uint32("godot_scene.spawn.path_id", "Spawner Path ID", base.DEC)
local f_spawn_net_id = ProtoField.uint32("godot_scene.spawn.net_id", "Net ID", base.DEC)
local f_spawn_sync_count = ProtoField.uint32("godot_scene.spawn.sync_count", "Sync ID Count", base.DEC)
local f_spawn_sync_id = ProtoField.uint32("godot_scene.spawn.sync_id", "Sync ID", base.DEC)
local f_spawn_name_len = ProtoField.uint32("godot_scene.spawn.name_len", "Name Length", base.DEC)
local f_spawn_name = ProtoField.string("godot_scene.spawn.name", "Node Name")
local f_spawn_arg_size = ProtoField.uint32("godot_scene.spawn.arg_size", "Custom Arg Size", base.DEC)

-- Protocol fields - DESPAWN
local f_despawn_net_id = ProtoField.uint32("godot_scene.despawn.net_id", "Net ID", base.DEC)

-- Protocol fields - SYNC
local f_sync_is_delta = ProtoField.bool("godot_scene.sync.is_delta", "Is Delta")
local f_sync_time = ProtoField.uint16("godot_scene.sync.time", "Sync Time", base.DEC)
local f_sync_net_id = ProtoField.uint32("godot_scene.sync.net_id", "Net ID", base.DEC)
local f_sync_data_size = ProtoField.uint32("godot_scene.sync.data_size", "Data Size", base.DEC)
local f_sync_indexes = ProtoField.string("godot_scene.sync.indexes", "Delta Indexes")

-- Variant fields
local f_variant_type = ProtoField.uint8("godot_variant.type", "Type", base.DEC, variant.types)
local f_variant_meta = ProtoField.uint8("godot_variant.meta", "Meta Byte", base.HEX)
local f_variant_encode_mode = ProtoField.uint8("godot_variant.encode_mode", "Encoding Mode", base.DEC, {
    [0] = "8-bit", [1] = "16-bit", [2] = "32-bit", [3] = "64-bit"
})
local f_variant_bool = ProtoField.bool("godot_variant.bool", "Bool Value")
local f_variant_int = ProtoField.int64("godot_variant.int", "Int Value", base.DEC)
local f_variant_float = ProtoField.double("godot_variant.float", "Float Value")
local f_variant_string = ProtoField.string("godot_variant.string", "String Value")
local f_variant_string_len = ProtoField.uint32("godot_variant.string_len", "String Length", base.DEC)
local f_variant_bytes = ProtoField.bytes("godot_variant.bytes", "Raw Bytes")
local f_variant_vec2 = ProtoField.string("godot_variant.vec2", "Vector2")
local f_variant_vec2i = ProtoField.string("godot_variant.vec2i", "Vector2i")
local f_variant_vec3 = ProtoField.string("godot_variant.vec3", "Vector3")
local f_variant_vec3i = ProtoField.string("godot_variant.vec3i", "Vector3i")
local f_variant_vec4 = ProtoField.string("godot_variant.vec4", "Vector4")
local f_variant_vec4i = ProtoField.string("godot_variant.vec4i", "Vector4i")
local f_variant_rect2 = ProtoField.string("godot_variant.rect2", "Rect2")
local f_variant_rect2i = ProtoField.string("godot_variant.rect2i", "Rect2i")
local f_variant_color = ProtoField.string("godot_variant.color", "Color")
local f_variant_quaternion = ProtoField.string("godot_variant.quaternion", "Quaternion")
local f_variant_plane = ProtoField.string("godot_variant.plane", "Plane")
local f_variant_aabb = ProtoField.string("godot_variant.aabb", "AABB")
local f_variant_basis = ProtoField.string("godot_variant.basis", "Basis")
local f_variant_transform2d = ProtoField.string("godot_variant.transform2d", "Transform2D")
local f_variant_transform3d = ProtoField.string("godot_variant.transform3d", "Transform3D")
local f_variant_projection = ProtoField.string("godot_variant.projection", "Projection")
local f_variant_node_path = ProtoField.string("godot_variant.node_path", "NodePath")
local f_variant_rid = ProtoField.uint64("godot_variant.rid", "RID", base.DEC)
local f_variant_array_count = ProtoField.uint32("godot_variant.array_count", "Element Count", base.DEC)
local f_variant_dict_count = ProtoField.uint32("godot_variant.dict_count", "Entry Count", base.DEC)
local f_variant_object_skip = ProtoField.string("godot_variant.object_skip", "Object (skipped)")
local f_variant_object_id = ProtoField.uint64("godot_variant.object_id", "Object ID", base.DEC)
local f_variant_unknown = ProtoField.bytes("godot_variant.unknown", "Unknown Data")

-- Set variant module fields
variant.fields = {
    type = f_variant_type,
    meta = f_variant_meta,
    encode_mode = f_variant_encode_mode,
    bool = f_variant_bool,
    int = f_variant_int,
    float = f_variant_float,
    string = f_variant_string,
    string_len = f_variant_string_len,
    bytes = f_variant_bytes,
    vec2 = f_variant_vec2,
    vec2i = f_variant_vec2i,
    vec3 = f_variant_vec3,
    vec3i = f_variant_vec3i,
    vec4 = f_variant_vec4,
    vec4i = f_variant_vec4i,
    rect2 = f_variant_rect2,
    rect2i = f_variant_rect2i,
    color = f_variant_color,
    quaternion = f_variant_quaternion,
    plane = f_variant_plane,
    aabb = f_variant_aabb,
    basis = f_variant_basis,
    transform2d = f_variant_transform2d,
    transform3d = f_variant_transform3d,
    projection = f_variant_projection,
    node_path = f_variant_node_path,
    rid = f_variant_rid,
    array_count = f_variant_array_count,
    dict_count = f_variant_dict_count,
    object_skip = f_variant_object_skip,
    object_id = f_variant_object_id,
    unknown = f_variant_unknown,
}

godot_enet.fields = {
    f_enet_peer_slot, f_enet_peer_id, f_enet_sent_time, f_enet_header_flags, f_enet_session, f_enet_compressed,
    f_enet_sent_time_flag,
    f_enet_command, f_enet_command_raw, f_enet_channel, f_enet_reliable_seq,
    f_enet_flag_ack, f_enet_flag_unseq,
    f_enet_ack_recv_seq, f_enet_ack_recv_time,
    f_enet_connect_out_peer, f_enet_connect_in_session, f_enet_connect_out_session,
    f_enet_connect_mtu, f_enet_connect_window, f_enet_connect_channels,
    f_enet_connect_in_bw, f_enet_connect_out_bw,
    f_enet_connect_throttle_interval, f_enet_connect_throttle_accel, f_enet_connect_throttle_decel,
    f_enet_connect_id, f_enet_connect_data,
    f_enet_disconnect_data,
    f_enet_send_data_len, f_enet_send_unrel_seq, f_enet_send_unseq_group,
    f_enet_frag_start_seq, f_enet_frag_count, f_enet_frag_number, f_enet_frag_total_len, f_enet_frag_offset,
    f_enet_bw_in, f_enet_bw_out,
    f_enet_throttle_interval, f_enet_throttle_accel, f_enet_throttle_decel,
    f_enet_payload,
    f_scene_cmd, f_scene_cmd_raw, f_scene_flag0, f_scene_flag1, f_scene_flag2, f_scene_flag3,
    f_scene_sys_cmd, f_scene_sys_peer, f_scene_raw_data,
    f_rpc_node_compression, f_rpc_name_compression, f_rpc_byte_only,
    f_rpc_node_id, f_rpc_node_path_flag, f_rpc_node_path_offset, f_rpc_node_path,
    f_rpc_name_id, f_rpc_arg_count,
    f_cache_md5, f_cache_id, f_cache_path, f_cache_valid,
    f_spawn_scene_id, f_spawn_path_id, f_spawn_net_id, f_spawn_sync_count, f_spawn_sync_id,
    f_spawn_name_len, f_spawn_name, f_spawn_arg_size,
    f_despawn_net_id,
    f_sync_is_delta, f_sync_time, f_sync_net_id, f_sync_data_size, f_sync_indexes,
    f_variant_type, f_variant_meta, f_variant_encode_mode, f_variant_bool, f_variant_int,
    f_variant_float, f_variant_string, f_variant_string_len, f_variant_bytes,
    f_variant_vec2, f_variant_vec2i, f_variant_vec3, f_variant_vec3i, f_variant_vec4, f_variant_vec4i,
    f_variant_rect2, f_variant_rect2i, f_variant_color, f_variant_quaternion, f_variant_plane,
    f_variant_aabb, f_variant_basis, f_variant_transform2d, f_variant_transform3d, f_variant_projection,
    f_variant_node_path, f_variant_rid, f_variant_array_count, f_variant_dict_count,
    f_variant_object_skip, f_variant_object_id, f_variant_unknown,
}

-- Helper: read little-endian uint16
local function read_le16(buf, offset)
    local b0 = buf(offset, 1):uint()
    local b1 = buf(offset + 1, 1):uint()
    return b0 + b1 * 256
end

-- Helper: read little-endian uint32
local function read_le32(buf, offset)
    local b0 = buf(offset, 1):uint()
    local b1 = buf(offset + 1, 1):uint()
    local b2 = buf(offset + 2, 1):uint()
    local b3 = buf(offset + 3, 1):uint()
    return b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
end

-- Helper: read big-endian uint16 (ENet uses network byte order)
local function read_be16(buf, offset)
    return buf(offset, 2):uint()
end

-- Helper: read big-endian uint32
local function read_be32(buf, offset)
    return buf(offset, 4):uint()
end

-- Parse SceneMultiplayer RPC packet (NETWORK_COMMAND_REMOTE_CALL = 0)
local function parse_rpc(buf, offset, tree, cmd_byte)
    local scene_start = offset  -- SceneMultiplayer packet start (for path-based node refs)
    local rpc_tree = tree:add(godot_enet, buf(offset, 0), "RPC (Remote Call)")

    -- Command byte layout (from scene_rpc_interface.cpp):
    --   bits 0-2: command type (NETWORK_COMMAND_REMOTE_CALL = 0)
    --   bits 4-5: node_id_compression (0=8bit, 1=16bit, 2=32bit)
    --   bit  6:   name_id_compression (0=8bit, 1=16bit)
    --   bit  7:   byte_only_or_no_args
    local node_compression = math.floor((cmd_byte % 64) / 16)  -- bits 4-5
    local name_compression = math.floor((cmd_byte % 128) / 64)  -- bit 6
    local byte_only = (cmd_byte >= 128)  -- bit 7

    rpc_tree:add(f_rpc_node_compression, buf(offset, 1), node_compression)
    rpc_tree:add(f_rpc_name_compression, buf(offset, 1), name_compression)
    rpc_tree:add(f_rpc_byte_only, buf(offset, 1), byte_only)
    offset = offset + 1

    -- Node ID
    local node_id = 0
    local node_id_size = 0
    if node_compression == 0 then
        node_id = buf(offset, 1):uint()
        node_id_size = 1
    elseif node_compression == 1 then
        node_id = read_le16(buf, offset)
        node_id_size = 2
    else
        node_id = read_le32(buf, offset)
        node_id_size = 4
    end

    local is_path_based = (node_id >= 0x80000000) and (node_compression == 2)
    if is_path_based then
        local path_offset = node_id - 0x80000000
        rpc_tree:add(f_rpc_node_path_flag, buf(offset, node_id_size), true)
        rpc_tree:add(f_rpc_node_path_offset, buf(offset, node_id_size), path_offset)
        rpc_tree:add(f_rpc_node_id, buf(offset, node_id_size), node_id)
        offset = offset + node_id_size

        local name_id = 0
        local name_id_size = 0
        if name_compression == 0 then
            name_id = buf(offset, 1):uint()
            name_id_size = 1
        else
            name_id = read_le16(buf, offset)
            name_id_size = 2
        end
        rpc_tree:add(f_rpc_name_id, buf(offset, name_id_size), name_id)
        offset = offset + name_id_size

        if not byte_only and offset < buf:len() then
            local argc = buf(offset, 1):uint()
            rpc_tree:add(f_rpc_arg_count, buf(offset, 1), argc)
            offset = offset + 1
            offset = variant.decode_multiple(buf, offset, argc, rpc_tree, godot_enet)
        end

        -- path_offset is relative to the SceneMultiplayer packet start,
        -- not the ENet buffer start. The path is a null-terminated C string.
        local abs_path_offset = scene_start + path_offset
        if abs_path_offset < buf:len() then
            local path_chars = {}
            local i = abs_path_offset
            while i < buf:len() do
                local b = buf(i, 1):uint()
                if b == 0 then break end
                table.insert(path_chars, string.char(b))
                i = i + 1
            end
            local path_str = table.concat(path_chars)
            rpc_tree:add(f_rpc_node_path, buf(abs_path_offset, i - abs_path_offset), path_str)
            rpc_tree:append_text(" | Path: " .. path_str)
        end
    else
        rpc_tree:add(f_rpc_node_id, buf(offset, node_id_size), node_id)
        offset = offset + node_id_size

        local name_id = 0
        local name_id_size = 0
        if name_compression == 0 then
            name_id = buf(offset, 1):uint()
            name_id_size = 1
        else
            name_id = read_le16(buf, offset)
            name_id_size = 2
        end
        rpc_tree:add(f_rpc_name_id, buf(offset, name_id_size), name_id)
        offset = offset + name_id_size

        rpc_tree:append_text(string.format(" | Node:%d Method:%d", node_id, name_id))

        if byte_only then
            if offset < buf:len() then
                rpc_tree:add(f_scene_raw_data, buf(offset, buf:len() - offset), "Raw bytes payload")
                rpc_tree:append_text(" | Raw: " .. (buf:len() - offset) .. " bytes")
            end
        else
            if offset < buf:len() then
                local argc = buf(offset, 1):uint()
                rpc_tree:add(f_rpc_arg_count, buf(offset, 1), argc)
                offset = offset + 1
                rpc_tree:append_text(" | Args: " .. argc)
                offset = variant.decode_multiple(buf, offset, argc, rpc_tree, godot_enet)
            end
        end
    end

    return offset
end

-- Parse SIMPLIFY_PATH packet
local function parse_simplify_path(buf, offset, tree)
    local stree = tree:add(godot_enet, buf(offset, 0), "SIMPLIFY_PATH")
    offset = offset + 1

    if offset + 33 <= buf:len() then
        local md5 = buf(offset, 32):string()
        stree:add(f_cache_md5, buf(offset, 32), md5)
        offset = offset + 33
    end

    local cache_id = 0
    if offset + 4 <= buf:len() then
        cache_id = read_le32(buf, offset)
        stree:add(f_cache_id, buf(offset, 4), cache_id)
        offset = offset + 4
    end

    if offset < buf:len() then
        local path = buf(offset, buf:len() - offset):string()
        stree:add(f_cache_path, buf(offset, buf:len() - offset), path)
        stree:append_text(" | ID:" .. cache_id .. " Path:" .. path)
    end

    return buf:len()
end

-- Parse CONFIRM_PATH packet
local function parse_confirm_path(buf, offset, tree)
    local ctree = tree:add(godot_enet, buf(offset, 0), "CONFIRM_PATH")
    offset = offset + 1

    local valid = false
    if offset < buf:len() then
        valid = buf(offset, 1):uint() ~= 0
        ctree:add(f_cache_valid, buf(offset, 1), valid)
        offset = offset + 1
    end

    if offset + 4 <= buf:len() then
        local cache_id = read_le32(buf, offset)
        ctree:add(f_cache_id, buf(offset, 4), cache_id)
        ctree:append_text(" | ID:" .. cache_id .. " Valid:" .. tostring(valid))
        offset = offset + 4
    end

    return offset
end

-- Parse SPAWN packet
local function parse_spawn(buf, offset, tree)
    local stree = tree:add(godot_enet, buf(offset, 0), "SPAWN")
    offset = offset + 1

    if offset >= buf:len() then return buf:len() end
    local scene_id = buf(offset, 1):uint()
    stree:add(f_spawn_scene_id, buf(offset, 1), scene_id)
    offset = offset + 1

    if offset + 4 > buf:len() then return buf:len() end
    local path_id = read_le32(buf, offset)
    stree:add(f_spawn_path_id, buf(offset, 4), path_id)
    offset = offset + 4

    if offset + 4 > buf:len() then return buf:len() end
    local net_id = read_le32(buf, offset)
    stree:add(f_spawn_net_id, buf(offset, 4), net_id)
    offset = offset + 4

    if offset + 4 > buf:len() then return buf:len() end
    local sync_count = read_le32(buf, offset)
    stree:add(f_spawn_sync_count, buf(offset, 4), sync_count)
    offset = offset + 4

    if offset + 4 > buf:len() then return buf:len() end
    local name_len = read_le32(buf, offset)
    stree:add(f_spawn_name_len, buf(offset, 4), name_len)
    offset = offset + 4

    for i = 0, sync_count - 1 do
        if offset + 4 > buf:len() then break end
        local sync_id = read_le32(buf, offset)
        stree:add(f_spawn_sync_id, buf(offset, 4), sync_id)
        offset = offset + 4
    end

    if offset + name_len <= buf:len() then
        local name = buf(offset, name_len):string()
        stree:add(f_spawn_name, buf(offset, name_len), name)
        offset = offset + name_len
        stree:append_text(string.format(" | Scene:%d NetID:%d Name:%s", scene_id, net_id, name))
    end

    if scene_id == 255 and offset + 4 <= buf:len() then
        local arg_size = read_le32(buf, offset)
        stree:add(f_spawn_arg_size, buf(offset, 4), arg_size)
        offset = offset + 4
        if offset + arg_size <= buf:len() then
            local arg_tree = stree:add(godot_enet, buf(offset, arg_size), "Custom Spawn Arg")
            variant.decode(buf, offset, arg_tree, godot_enet, 0)
            offset = offset + arg_size
        end
    end

    if offset < buf:len() then
        local state_tree = stree:add(godot_enet, buf(offset, buf:len() - offset), "Initial State")
        local state_offset = offset
        local idx = 0
        while state_offset < buf:len() do
            local elem_tree = state_tree:add(godot_enet, buf(state_offset, 0), "State[" .. idx .. "]")
            local new_offset = variant.decode(buf, state_offset, elem_tree, godot_enet, 0)
            if new_offset <= state_offset then break end
            state_offset = new_offset
            idx = idx + 1
        end
    end

    return buf:len()
end

-- Parse DESPAWN packet
local function parse_despawn(buf, offset, tree)
    local dtree = tree:add(godot_enet, buf(offset, 0), "DESPAWN")
    offset = offset + 1

    if offset + 4 <= buf:len() then
        local net_id = read_le32(buf, offset)
        dtree:add(f_despawn_net_id, buf(offset, 4), net_id)
        dtree:append_text(" | NetID:" .. net_id)
        offset = offset + 4
    end

    return offset
end

-- Parse SYNC packet
local function parse_sync(buf, offset, tree, cmd_byte, ctx)
    local is_delta = (cmd_byte % 32) >= 16  -- bit 4 (CMD_FLAG_0_SHIFT)
    local stree = tree:add(godot_enet, buf(offset, 0), is_delta and "SYNC (Delta)" or "SYNC (Full)")
    stree:add(f_sync_is_delta, buf(offset, 1), is_delta)
    offset = offset + 1

    local prop_count = 0  -- synced properties (variants) across all entries

    if is_delta then
        local idx = 0
        while offset + 16 <= buf:len() do
            local entry_tree = stree:add(godot_enet, buf(offset, 0), "Delta[" .. idx .. "]")
            local net_id = read_le32(buf, offset)
            entry_tree:add(f_sync_net_id, buf(offset, 4), net_id)
            offset = offset + 4

            local indexes_lo = read_le32(buf, offset)
            local indexes_hi = read_le32(buf, offset + 4)
            entry_tree:add(f_sync_indexes, buf(offset, 8), string.format("0x%08x%08x", indexes_hi, indexes_lo))
            offset = offset + 8

            local size = read_le32(buf, offset)
            entry_tree:add(f_sync_data_size, buf(offset, 4), size)
            offset = offset + 4

            if offset + size > buf:len() then break end
            entry_tree:append_text(string.format(" | NetID:%d Size:%d", net_id, size))

            local data_tree = entry_tree:add(godot_enet, buf(offset, size), "Delta Data")
            local data_offset = offset
            local var_idx = 0
            while data_offset < offset + size do
                local elem_tree = data_tree:add(godot_enet, buf(data_offset, 0), "Var[" .. var_idx .. "]")
                local new_offset = variant.decode(buf, data_offset, elem_tree, godot_enet, 0)
                if new_offset <= data_offset then break end
                data_offset = new_offset
                var_idx = var_idx + 1
            end
            prop_count = prop_count + var_idx
            offset = offset + size
            idx = idx + 1
        end
    else
        if offset + 2 > buf:len() then return buf:len() end
        local sync_time = read_le16(buf, offset)
        stree:add(f_sync_time, buf(offset, 2), sync_time)
        stree:append_text(" | Time:" .. sync_time)
        offset = offset + 2

        local idx = 0
        while offset + 8 <= buf:len() do
            local entry_tree = stree:add(godot_enet, buf(offset, 0), "Sync[" .. idx .. "]")
            local net_id = read_le32(buf, offset)
            entry_tree:add(f_sync_net_id, buf(offset, 4), net_id)
            offset = offset + 4

            local size = read_le32(buf, offset)
            entry_tree:add(f_sync_data_size, buf(offset, 4), size)
            offset = offset + 4

            if offset + size > buf:len() then break end
            entry_tree:append_text(string.format(" | NetID:%d Size:%d", net_id, size))

            local data_tree = entry_tree:add(godot_enet, buf(offset, size), "Sync Data")
            local data_offset = offset
            local var_idx = 0
            while data_offset < offset + size do
                local elem_tree = data_tree:add(godot_enet, buf(data_offset, 0), "Var[" .. var_idx .. "]")
                local new_offset = variant.decode(buf, data_offset, elem_tree, godot_enet, 0)
                if new_offset <= data_offset then break end
                data_offset = new_offset
                var_idx = var_idx + 1
            end
            prop_count = prop_count + var_idx
            offset = offset + size
            idx = idx + 1
        end
    end

    -- Report the number of synced properties in the info column. For full
    -- sync each variant is one property; for delta sync the data holds one
    -- variant per changed property (bit set in the indexes mask).
    if ctx and ctx.extras and prop_count > 0 then
        table.insert(ctx.extras, string.format("Props:%d", prop_count))
    end

    return buf:len()
end

-- Forward declaration
local parse_scene_packet

-- Parse SYS command packet
local function parse_sys(buf, offset, tree, ctx)
    local ytree = tree:add(godot_enet, buf(offset, 0), "SYS")
    offset = offset + 1

    if offset >= buf:len() then return buf:len() end
    local sys_cmd = buf(offset, 1):uint()
    ytree:add(f_scene_sys_cmd, buf(offset, 1), sys_cmd)
    local sys_name = sys_commands[sys_cmd] or ("UNKNOWN_" .. sys_cmd)
    offset = offset + 1

    if sys_cmd == 0 then
        ytree:append_text(" | AUTH")
        if offset < buf:len() then
            ytree:add(f_scene_raw_data, buf(offset, buf:len() - offset), "Auth Data")
        end
        return buf:len()
    elseif sys_cmd == 1 or sys_cmd == 2 then
        if offset + 4 <= buf:len() then
            local peer_id = read_le32(buf, offset)
            ytree:add(f_scene_sys_peer, buf(offset, 4), peer_id)
            ytree:append_text(" | " .. sys_name .. " Peer:" .. peer_id)
            offset = offset + 4
        end
        return offset
    elseif sys_cmd == 3 then
        if offset + 4 <= buf:len() then
            local peer_id = read_le32(buf, offset)
            ytree:add(f_scene_sys_peer, buf(offset, 4), peer_id)
            offset = offset + 4
            ytree:append_text(" | RELAY Target:" .. peer_id)
            if offset < buf:len() then
                local relay_tree = ytree:add(godot_enet, buf(offset, buf:len() - offset), "Relayed Packet")
                local relayed_tvb = buf:range(offset, buf:len() - offset):tvb()
                parse_scene_packet(relayed_tvb, 0, relay_tree, ctx)
            end
        end
        return buf:len()
    end

    return offset
end

-- Main SceneMultiplayer packet parser
parse_scene_packet = function(buf, offset, tree, ctx)
    if offset >= buf:len() then return offset end

    local cmd_byte = buf(offset, 1):uint()
    local cmd = cmd_byte % 8
    local cmd_name = scene_commands[cmd] or ("UNKNOWN_" .. cmd)

    local scene_tree = tree:add(godot_enet, buf(offset, buf:len() - offset),
        "SceneMultiplayer: " .. cmd_name)
    scene_tree:add(f_scene_cmd_raw, buf(offset, 1), cmd_byte)
    scene_tree:add(f_scene_cmd, buf(offset, 1), cmd)
    scene_tree:add(f_scene_flag0, buf(offset, 1), (cmd_byte % 32) >= 16)   -- bit 4
    scene_tree:add(f_scene_flag1, buf(offset, 1), (cmd_byte % 64) >= 32)   -- bit 5
    scene_tree:add(f_scene_flag2, buf(offset, 1), (cmd_byte % 128) >= 64)  -- bit 6
    scene_tree:add(f_scene_flag3, buf(offset, 1), cmd_byte >= 128)          -- bit 7

    if cmd == 0 then
        parse_rpc(buf, offset, scene_tree, cmd_byte)
    elseif cmd == 1 then
        parse_simplify_path(buf, offset, scene_tree)
    elseif cmd == 2 then
        parse_confirm_path(buf, offset, scene_tree)
    elseif cmd == 3 then
        local rtree = scene_tree:add(godot_enet, buf(offset + 1, buf:len() - offset - 1), "RAW Data")
        rtree:add(f_scene_raw_data, buf(offset + 1, buf:len() - offset - 1))
        scene_tree:append_text(" | " .. (buf:len() - offset - 1) .. " bytes")
    elseif cmd == 4 then
        parse_spawn(buf, offset, scene_tree)
    elseif cmd == 5 then
        parse_despawn(buf, offset, scene_tree)
    elseif cmd == 6 then
        parse_sync(buf, offset, scene_tree, cmd_byte, ctx)
    elseif cmd == 7 then
        parse_sys(buf, offset, scene_tree, ctx)
    end

    return buf:len()
end

-- Peer ID cache: maps (flow, ENet header peer slot) -> Godot multiplayer
-- peer ID (MultiplayerAPI.get_unique_id()), built passively from the connect
-- handshake (verified against the Godot 4.8 source). Two different ID spaces
-- are involved:
--   - ENet header peerID / CONNECT outgoingPeerID: the slot index the
--     RECEIVER assigned the sender (ENet's outgoingPeerID). Not user-visible
--     in the engine; the dissector shows it as "Peer Slot".
--   - Godot peer ID: the unique ID Godot assigns each multiplayer peer
--     (the server is hardcoded to 1 by create_server). Shown as "Peer ID".
--   CONNECT (travels on the client->server flow): the body `data` field is
--     the client's peer ID (enet_multiplayer_peer.cpp passes it via
--     connect_to_host(..., unique_id) -> enet_host_connect(..., data)), and
--     body outgoingPeerID is the slot the client assigned the server.
--     Handshake packets carry header peer slot 0xFFF (unconnected).
--   VERIFY_CONNECT (travels on the reverse, server->client flow): body
--     outgoingPeerID is the slot the server assigned the client. Correlating
--     the two flows labels later packets with the Godot peer ID instead of
--     the ENet slot index. Server->client packets are labelled with the
--     server peer ID (1) — the Godot client-server convention
--     (create_server sets unique_id = 1; mesh mode with custom IDs is not
--     resolved on the accepting side).
-- Captures that miss the handshake simply have no peer ID label.
local peer_id_cache = {}    -- flow_key -> { [enet_header_peer_slot] = godot_peer_id }
local pending_connect = {}  -- flow_key -> { peer_id = ..., client_slot = ... }
-- flow_key -> peer ID of the packet DESTINATION on that flow (star topology:
-- CONNECT travels client->server, so its flow's dst is the server (peer ID
-- 1); VERIFY_CONNECT travels server->client, so its flow's dst is the client
-- that sent the CONNECT).
local flow_dst_peer = {}

local function flow_key_from(pinfo)
    if not pinfo or pinfo.src == nil or pinfo.dst == nil then return nil end
    -- Note: the Wireshark Lua Pinfo fields are src_port/dst_port (not
    -- dest_port); accessing a non-existent field raises a Lua error.
    return tostring(pinfo.src) .. ":" .. tostring(pinfo.src_port or 0) ..
           ">" .. tostring(pinfo.dst) .. ":" .. tostring(pinfo.dst_port or 0)
end

local function reverse_flow_key(flow_key)
    local a, b = flow_key:match("^(.-)>(.+)$")
    if not a then return nil end
    return b .. ">" .. a
end

local function cached_peer_id(flow_key, peer_slot)
    if flow_key and peer_id_cache[flow_key] then
        return peer_id_cache[flow_key][peer_slot]
    end
    return nil
end

-- "Peer:<src>→<dst>" label for the info column; nil when neither side is
-- known. "?" marks a side whose peer ID is unknown (handshake not captured).
local function peer_label(src_peer, dst_peer)
    if not src_peer and not dst_peer then return nil end
    return string.format("Peer:%s→%s",
        src_peer and tostring(src_peer) or "?",
        dst_peer and tostring(dst_peer) or "?")
end

-- Parse ENet command within a packet
local function parse_enet_command(buf, offset, tree, ctx)
    if offset + 4 > buf:len() then return buf:len() end

    local cmd_raw = buf(offset, 1):uint()
    local cmd = cmd_raw % 16
    local channel_id = buf(offset + 1, 1):uint()
    local reliable_seq = read_be16(buf, offset + 2)

    local cmd_name = enet_commands[cmd] or ("UNKNOWN_" .. cmd)
    local has_ack = (cmd_raw >= 128)
    local has_unseq = (cmd_raw % 128) >= 64

    local cmd_tree = tree:add(godot_enet, buf(offset, 0),
        string.format("ENet Cmd: %s (Ch:%d Seq:%d)", cmd_name, channel_id, reliable_seq))

    cmd_tree:add(f_enet_command_raw, buf(offset, 1), cmd_raw)
    cmd_tree:add(f_enet_command, buf(offset, 1), cmd)
    cmd_tree:add(f_enet_flag_ack, buf(offset, 1), has_ack)
    cmd_tree:add(f_enet_flag_unseq, buf(offset, 1), has_unseq)
    cmd_tree:add(f_enet_channel, buf(offset + 1, 1), channel_id)
    cmd_tree:add(f_enet_reliable_seq, buf(offset + 2, 2), reliable_seq)

    offset = offset + 4

    if cmd == 1 then
        -- ACKNOWLEDGE
        if offset + 4 <= buf:len() then
            local recv_seq = read_be16(buf, offset)
            local recv_time = read_be16(buf, offset + 2)
            cmd_tree:add(f_enet_ack_recv_seq, buf(offset, 2), recv_seq)
            cmd_tree:add(f_enet_ack_recv_time, buf(offset + 2, 2), recv_time)
            cmd_tree:append_text(string.format(" | RecvSeq:%d RecvTime:%d", recv_seq, recv_time))
            offset = offset + 4
        end

    elseif cmd == 2 then
        -- CONNECT
        if offset + 44 <= buf:len() then
            local out_peer = read_be16(buf, offset)
            local in_session = buf(offset + 2, 1):uint()
            local out_session = buf(offset + 3, 1):uint()
            local mtu = read_be32(buf, offset + 4)
            local window = read_be32(buf, offset + 8)
            local channels = read_be32(buf, offset + 12)
            local in_bw = read_be32(buf, offset + 16)
            local out_bw = read_be32(buf, offset + 20)
            local throttle_int = read_be32(buf, offset + 24)
            local throttle_accel = read_be32(buf, offset + 28)
            local throttle_decel = read_be32(buf, offset + 32)
            local connect_id = read_be32(buf, offset + 36)
            local data = read_be32(buf, offset + 40)

            cmd_tree:add(f_enet_connect_out_peer, buf(offset, 2), out_peer)
            cmd_tree:add(f_enet_connect_in_session, buf(offset + 2, 1), in_session)
            cmd_tree:add(f_enet_connect_out_session, buf(offset + 3, 1), out_session)
            cmd_tree:add(f_enet_connect_mtu, buf(offset + 4, 4), mtu)
            cmd_tree:add(f_enet_connect_window, buf(offset + 8, 4), window)
            cmd_tree:add(f_enet_connect_channels, buf(offset + 12, 4), channels)
            cmd_tree:add(f_enet_connect_in_bw, buf(offset + 16, 4), in_bw)
            cmd_tree:add(f_enet_connect_out_bw, buf(offset + 20, 4), out_bw)
            cmd_tree:add(f_enet_connect_throttle_interval, buf(offset + 24, 4), throttle_int)
            cmd_tree:add(f_enet_connect_throttle_accel, buf(offset + 28, 4), throttle_accel)
            cmd_tree:add(f_enet_connect_throttle_decel, buf(offset + 32, 4), throttle_decel)
            cmd_tree:add(f_enet_connect_id, buf(offset + 36, 4), connect_id)
            cmd_tree:add(f_enet_connect_data, buf(offset + 40, 4), data)
            cmd_tree:append_text(string.format(" | MTU:%d Chans:%d", mtu, channels))

            -- Cache the Godot multiplayer peer ID carried in the connect
            -- data field. This packet travels on the client->server flow;
            -- out_peer is the slot the client assigned the server (used when
            -- the VERIFY_CONNECT arrives on the reverse flow).
            if ctx and ctx.flow then
                pending_connect[ctx.flow] = { peer_id = data, client_slot = out_peer }
                peer_id_cache[ctx.flow] = peer_id_cache[ctx.flow] or {}
                -- Handshake packets carry the unconnected peer slot 0xFFF.
                peer_id_cache[ctx.flow][0xFFF] = data
                -- CONNECT travels client->server: this flow's destination is
                -- the server (peer ID 1, hardcoded by Godot).
                flow_dst_peer[ctx.flow] = 1
            end
            offset = offset + 44
        end

    elseif cmd == 3 then
        -- VERIFY_CONNECT
        if offset + 40 <= buf:len() then
            local out_peer = read_be16(buf, offset)
            local in_session = buf(offset + 2, 1):uint()
            local out_session = buf(offset + 3, 1):uint()
            local mtu = read_be32(buf, offset + 4)
            local window = read_be32(buf, offset + 8)
            local channels = read_be32(buf, offset + 12)
            local in_bw = read_be32(buf, offset + 16)
            local out_bw = read_be32(buf, offset + 20)
            local throttle_int = read_be32(buf, offset + 24)
            local throttle_accel = read_be32(buf, offset + 28)
            local throttle_decel = read_be32(buf, offset + 32)
            local connect_id = read_be32(buf, offset + 36)

            cmd_tree:add(f_enet_connect_out_peer, buf(offset, 2), out_peer)
            cmd_tree:add(f_enet_connect_in_session, buf(offset + 2, 1), in_session)
            cmd_tree:add(f_enet_connect_out_session, buf(offset + 3, 1), out_session)
            cmd_tree:add(f_enet_connect_mtu, buf(offset + 4, 4), mtu)
            cmd_tree:add(f_enet_connect_window, buf(offset + 8, 4), window)
            cmd_tree:add(f_enet_connect_channels, buf(offset + 12, 4), channels)
            cmd_tree:add(f_enet_connect_in_bw, buf(offset + 16, 4), in_bw)
            cmd_tree:add(f_enet_connect_out_bw, buf(offset + 20, 4), out_bw)
            cmd_tree:add(f_enet_connect_throttle_interval, buf(offset + 24, 4), throttle_int)
            cmd_tree:add(f_enet_connect_throttle_accel, buf(offset + 28, 4), throttle_accel)
            cmd_tree:add(f_enet_connect_throttle_decel, buf(offset + 32, 4), throttle_decel)
            cmd_tree:add(f_enet_connect_id, buf(offset + 36, 4), connect_id)
            cmd_tree:append_text(string.format(" | MTU:%d Chans:%d", mtu, channels))

            -- Correlate with the CONNECT on the reverse (client->server) flow:
            -- out_peer here is the slot the server assigned the client, which
            -- becomes the header peer slot of later client->server packets.
            if ctx and ctx.flow then
                local client_flow = reverse_flow_key(ctx.flow)
                local pend = client_flow and pending_connect[client_flow]
                if pend then
                    peer_id_cache[client_flow] = peer_id_cache[client_flow] or {}
                    peer_id_cache[client_flow][out_peer] = pend.peer_id
                    -- Reverse flow (server->client): the header peer slot is
                    -- the slot the client assigned the server; label it with
                    -- the server peer ID. Godot hardcodes the server peer ID
                    -- as 1 (create_server sets unique_id = 1).
                    peer_id_cache[ctx.flow] = peer_id_cache[ctx.flow] or {}
                    peer_id_cache[ctx.flow][pend.client_slot] = 1
                    -- VERIFY_CONNECT travels server->client: this flow's
                    -- destination is the client that sent the CONNECT.
                    flow_dst_peer[ctx.flow] = pend.peer_id
                    pending_connect[client_flow] = nil
                end
            end
            offset = offset + 40
        end

    elseif cmd == 4 then
        -- DISCONNECT
        if offset + 4 <= buf:len() then
            local data = read_be32(buf, offset)
            cmd_tree:add(f_enet_disconnect_data, buf(offset, 4), data)
            offset = offset + 4
        end

    elseif cmd == 5 then
        -- PING
        cmd_tree:append_text(" | Ping")

    elseif cmd == 6 then
        -- SEND_RELIABLE
        if offset + 2 <= buf:len() then
            local data_len = read_be16(buf, offset)
            cmd_tree:add(f_enet_send_data_len, buf(offset, 2), data_len)
            offset = offset + 2

            if offset + data_len <= buf:len() then
                local payload = buf(offset, data_len)
                cmd_tree:add(f_enet_payload, payload)
                cmd_tree:append_text(string.format(" | Data:%d bytes", data_len))

                -- Use a sub-Tvb bounded to the payload so SceneMultiplayer
                -- parsing cannot read into subsequent ENet commands.
                local payload_tree = cmd_tree:add(godot_enet, payload, "SceneMultiplayer Payload")
                local payload_tvb = buf:range(offset, data_len):tvb()
                parse_scene_packet(payload_tvb, 0, payload_tree, ctx)
                offset = offset + data_len
            end
        end

    elseif cmd == 7 then
        -- SEND_UNRELIABLE
        if offset + 4 <= buf:len() then
            local unrel_seq = read_be16(buf, offset)
            local data_len = read_be16(buf, offset + 2)
            cmd_tree:add(f_enet_send_unrel_seq, buf(offset, 2), unrel_seq)
            cmd_tree:add(f_enet_send_data_len, buf(offset + 2, 2), data_len)
            offset = offset + 4

            if offset + data_len <= buf:len() then
                local payload = buf(offset, data_len)
                cmd_tree:add(f_enet_payload, payload)
                cmd_tree:append_text(string.format(" | Seq:%d Data:%d bytes", unrel_seq, data_len))

                local payload_tree = cmd_tree:add(godot_enet, payload, "SceneMultiplayer Payload")
                local payload_tvb = buf:range(offset, data_len):tvb()
                parse_scene_packet(payload_tvb, 0, payload_tree, ctx)
                offset = offset + data_len
            end
        end

    elseif cmd == 8 or cmd == 12 then
        -- SEND_FRAGMENT / SEND_UNRELIABLE_FRAGMENT
        -- Header after command header: startSeq(2) + dataLen(2) + fragCount(4)
        --   + fragNumber(4) + totalLen(4) + fragOffset(4) = 20 bytes
        if offset + 20 <= buf:len() then
            local start_seq = read_be16(buf, offset)
            local data_len = read_be16(buf, offset + 2)
            local frag_count = read_be32(buf, offset + 4)
            local frag_number = read_be32(buf, offset + 8)
            local total_len = read_be32(buf, offset + 12)
            local frag_offset = read_be32(buf, offset + 16)

            cmd_tree:add(f_enet_frag_start_seq, buf(offset, 2), start_seq)
            cmd_tree:add(f_enet_send_data_len, buf(offset + 2, 2), data_len)
            cmd_tree:add(f_enet_frag_count, buf(offset + 4, 4), frag_count)
            cmd_tree:add(f_enet_frag_number, buf(offset + 8, 4), frag_number)
            cmd_tree:add(f_enet_frag_total_len, buf(offset + 12, 4), total_len)
            cmd_tree:add(f_enet_frag_offset, buf(offset + 16, 4), frag_offset)
            cmd_tree:append_text(string.format(" | Frag:%d/%d Offset:%d Len:%d",
                frag_number, frag_count, frag_offset, data_len))
            offset = offset + 20

            if offset + data_len <= buf:len() then
                cmd_tree:add(f_enet_payload, buf(offset, data_len),
                    string.format("Fragment data (%d/%d)", frag_number, frag_count))
                offset = offset + data_len
            end
        end

    elseif cmd == 9 then
        -- SEND_UNSEQUENCED
        if offset + 4 <= buf:len() then
            local unseq_group = read_be16(buf, offset)
            local data_len = read_be16(buf, offset + 2)
            cmd_tree:add(f_enet_send_unseq_group, buf(offset, 2), unseq_group)
            cmd_tree:add(f_enet_send_data_len, buf(offset + 2, 2), data_len)
            offset = offset + 4

            if offset + data_len <= buf:len() then
                local payload = buf(offset, data_len)
                cmd_tree:add(f_enet_payload, payload)
                cmd_tree:append_text(string.format(" | Group:%d Data:%d bytes", unseq_group, data_len))

                local payload_tree = cmd_tree:add(godot_enet, payload, "SceneMultiplayer Payload")
                local payload_tvb = buf:range(offset, data_len):tvb()
                parse_scene_packet(payload_tvb, 0, payload_tree, ctx)
                offset = offset + data_len
            end
        end

    elseif cmd == 10 then
        -- BANDWIDTH_LIMIT
        if offset + 8 <= buf:len() then
            local in_bw = read_be32(buf, offset)
            local out_bw = read_be32(buf, offset + 4)
            cmd_tree:add(f_enet_bw_in, buf(offset, 4), in_bw)
            cmd_tree:add(f_enet_bw_out, buf(offset + 4, 4), out_bw)
            cmd_tree:append_text(string.format(" | In:%d Out:%d", in_bw, out_bw))
            offset = offset + 8
        end

    elseif cmd == 11 then
        -- THROTTLE_CONFIGURE
        if offset + 12 <= buf:len() then
            local interval = read_be32(buf, offset)
            local accel = read_be32(buf, offset + 4)
            local decel = read_be32(buf, offset + 8)
            cmd_tree:add(f_enet_throttle_interval, buf(offset, 4), interval)
            cmd_tree:add(f_enet_throttle_accel, buf(offset + 4, 4), accel)
            cmd_tree:add(f_enet_throttle_decel, buf(offset + 8, 4), decel)
            cmd_tree:append_text(string.format(" | Int:%d Accel:%d Decel:%d", interval, accel, decel))
            offset = offset + 12
        end
    end

    return offset
end

-- Main dissector function
-- Packet header format (Godot 4.x ENet fork — thirdparty/enet/protocol.c,
-- enet_protocol_receive_incoming_commands / enet_protocol_send_outgoing_commands):
--   be16 @0: peerID (bits 0-11) | session (bits 12-13) |
--           COMPRESSED flag (bit 14) | SENT_TIME flag (bit 15)
--   be16 @2: sentTime — present ONLY when the SENT_TIME flag is set, so the
--           header is 2 bytes without it and 4 bytes with it. The flag is
--           set whenever the packet carries a command with the ACKNOWLEDGE
--           command flag (CONNECT, VERIFY_CONNECT, SEND_RELIABLE, PING, ...).
--   ENet commands follow the header.
local function dissect_godot_enet(buf, pinfo, tree)
    if buf:len() < 2 then return 0 end

    pinfo.cols.protocol = "GodotENet"

    local root_tree = tree:add(godot_enet, buf(), "Godot 4 ENet + SceneMultiplayer")

    local header_word = read_be16(buf, 0)
    local peer_slot = header_word % 4096
    local session = math.floor((header_word % 16384) / 4096)
    local is_compressed = (header_word % 32768) >= 16384
    local has_sent_time = header_word >= 32768
    local header_size = has_sent_time and 4 or 2

    -- Flow key for the peer ID cache (nil when addresses are unavailable,
    -- e.g. in the mock tests without flow info).
    local flow_key = flow_key_from(pinfo)
    local ctx = { flow = flow_key, extras = {} }

    root_tree:add(f_enet_peer_slot, buf(0, 2), peer_slot)

    local peer_id = cached_peer_id(flow_key, peer_slot)
    local dst_peer = flow_key and flow_dst_peer[flow_key] or nil
    local peer_id_in_tree = false
    if peer_id then
        root_tree:add(f_enet_peer_id, buf(0, 2), peer_id)
        peer_id_in_tree = true
    end

    root_tree:add(f_enet_header_flags, buf(0, 2), header_word)
    root_tree:add(f_enet_session, buf(0, 2), session)
    root_tree:add(f_enet_compressed, buf(0, 2), is_compressed)
    root_tree:add(f_enet_sent_time_flag, buf(0, 2), has_sent_time)

    -- Info column shows src→dst Godot peer IDs when the cache knows them.
    -- The ENet slot index is not user-visible in the engine, so it is only
    -- shown in the tree, not in the info column.
    local info_str = peer_label(peer_id, dst_peer) or "Godot ENet"

    if has_sent_time then
        if buf:len() < 4 then
            root_tree:append_text(" [MALFORMED - missing sentTime]")
            pinfo.cols.info = info_str .. " [malformed]"
            return buf:len()
        end
        local sent_time = read_be16(buf, 2)
        root_tree:add(f_enet_sent_time, buf(2, 2), sent_time)
    end

    if is_compressed then
        -- Compression applies to everything after the header; the payload
        -- cannot be dissected without the compressor.
        root_tree:append_text(" [COMPRESSED - cannot dissect]")
        pinfo.cols.info = info_str .. " [compressed]"
        return buf:len()
    end

    local offset = header_size
    local cmd_count = 0
    while offset + 4 <= buf:len() do
        local prev_offset = offset
        offset = parse_enet_command(buf, offset, root_tree, ctx)
        cmd_count = cmd_count + 1
        if offset <= prev_offset then break end
    end

    -- Parsing this packet may have populated the peer ID cache (e.g. it was
    -- a CONNECT); re-lookup so the tree and info column reflect it.
    peer_id = cached_peer_id(flow_key, peer_slot)
    dst_peer = flow_key and flow_dst_peer[flow_key] or nil
    if peer_id and not peer_id_in_tree then
        root_tree:add(f_enet_peer_id, buf(0, 2), peer_id)
    end

    root_tree:append_text(string.format(" | %s Commands:%d",
        peer_label(peer_id, dst_peer) or ("Slot:" .. peer_slot), cmd_count))
    -- NOTE: pinfo.cols.info cannot be read back for concatenation (reading it
    -- returns a Column userdata) — build the string locally, then assign once.
    local info_parts = {}
    local plabel = peer_label(peer_id, dst_peer)
    if plabel then
        info_parts[#info_parts + 1] = plabel
    end
    info_parts[#info_parts + 1] = string.format("Cmds:%d", cmd_count)
    for _, extra in ipairs(ctx.extras) do
        info_parts[#info_parts + 1] = extra
    end
    pinfo.cols.info = table.concat(info_parts, " ")

    return buf:len()
end

-- Port configuration: Godot has no default port — each project chooses its
-- own. The heuristic dissector (below) auto-detects ENet traffic on any port.
-- Additionally, users can register specific ports here via Preferences.
godot_enet.prefs.ports = Pref.string("UDP ports", "", "Comma-separated UDP ports to dissect as Godot ENet (e.g. \"7000,8080,9000\"). The heuristic dissector covers all other ports.")

local function register_configured_ports()
    local udp_table = DissectorTable.get("udp.port")
    local ports_str = godot_enet.prefs.ports or ""
    for port_str in string.gmatch(ports_str, "[^,]+") do
        local port = tonumber(port_str:match("^%s*(%d+)%s*$"))
        if port and port >= 1 and port <= 65535 then
            udp_table:add(port, godot_enet)
        end
    end
end

-- Register ports from preferences (empty by default — heuristic covers detection)
register_configured_ports()

-- Heuristic dissector for auto-detection on any port.
-- Validates the header word and the FIRST ENet command (including its
-- body/payload length) so random UDP traffic is not misdetected.
-- Compressed packets are rejected here (their payload cannot be validated);
-- configure the port in Preferences to have them flagged as compressed.
local function heuristic_checker(buf, pinfo, tree)
    if buf:len() < 6 then return false end  -- 2-byte header + 4-byte command header

    local header_word = read_be16(buf, 0)
    if (header_word % 32768) >= 16384 then return false end  -- COMPRESSED flag

    local has_sent_time = header_word >= 32768
    local header_size = has_sent_time and 4 or 2
    if buf:len() < header_size + 4 then return false end

    local cmd_byte = buf(header_size, 1):uint()
    local cmd = cmd_byte % 16
    if cmd < 1 or cmd > 12 then return false end

    -- Verify the first command (with body/payload) fits the buffer
    local cmd_len
    if cmd == 6 then
        -- SEND_RELIABLE: cmd hdr(4) + dataLength(2) + data
        if buf:len() < header_size + 6 then return false end
        cmd_len = 6 + read_be16(buf, header_size + 4)
    elseif cmd == 7 or cmd == 9 then
        -- SEND_UNRELIABLE / SEND_UNSEQUENCED: cmd hdr(4) + seq/group(2)
        -- + dataLength(2) + data
        if buf:len() < header_size + 8 then return false end
        cmd_len = 8 + read_be16(buf, header_size + 6)
    elseif cmd == 8 or cmd == 12 then
        -- SEND_FRAGMENT / SEND_UNRELIABLE_FRAGMENT: cmd hdr(4) + 20-byte
        -- body (dataLength at +6) + fragment data
        if buf:len() < header_size + 24 then return false end
        cmd_len = 24 + read_be16(buf, header_size + 6)
    else
        -- Fixed-size commands: body size after the 4-byte command header
        local body_sizes = { [1] = 4, [2] = 44, [3] = 40, [4] = 4, [5] = 0,
                             [10] = 8, [11] = 12 }
        cmd_len = 4 + (body_sizes[cmd] or 0)
    end
    if header_size + cmd_len > buf:len() then return false end

    dissect_godot_enet(buf, pinfo, tree)
    return true
end

-- Assign the dissector function so the protocol also works via
-- Decode As... and the configured-ports preference (not just the heuristic).
godot_enet.dissector = dissect_godot_enet

godot_enet:register_heuristic("udp", heuristic_checker)
