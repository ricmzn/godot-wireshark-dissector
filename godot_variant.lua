-- Godot Variant decoding module for Wireshark dissector
-- Decodes Godot 4 Variant types from SceneMultiplayer packets.
-- OBJECT variants are out of scope for parsing.

local variant_module = {}

-- Godot Variant types
variant_module.types = {
    [0]  = "NIL",
    [1]  = "BOOL",
    [2]  = "INT",
    [3]  = "FLOAT",
    [4]  = "STRING",
    [5]  = "VECTOR2",
    [6]  = "VECTOR2I",
    [7]  = "RECT2",
    [8]  = "RECT2I",
    [9]  = "VECTOR3",
    [10] = "VECTOR3I",
    [11] = "TRANSFORM2D",
    [12] = "VECTOR4",
    [13] = "VECTOR4I",
    [14] = "PLANE",
    [15] = "QUATERNION",
    [16] = "AABB",
    [17] = "BASIS",
    [18] = "TRANSFORM3D",
    [19] = "PROJECTION",
    [20] = "COLOR",
    [21] = "STRING_NAME",
    [22] = "NODE_PATH",
    [23] = "RID",
    [24] = "OBJECT",
    [25] = "CALLABLE",
    [26] = "SIGNAL",
    [27] = "DICTIONARY",
    [28] = "ARRAY",
    [29] = "PACKED_BYTE_ARRAY",
    [30] = "PACKED_INT32_ARRAY",
    [31] = "PACKED_INT64_ARRAY",
    [32] = "PACKED_FLOAT32_ARRAY",
    [33] = "PACKED_FLOAT64_ARRAY",
    [34] = "PACKED_STRING_ARRAY",
    [35] = "PACKED_VECTOR2_ARRAY",
    [36] = "PACKED_VECTOR3_ARRAY",
    [37] = "PACKED_COLOR_ARRAY",
    [38] = "PACKED_VECTOR4_ARRAY",
}

-- Variant encoding modes (bits 6-7 of meta byte)
variant_module.ENCODE_8  = 0x00
variant_module.ENCODE_16 = 0x40
variant_module.ENCODE_32 = 0x80
variant_module.ENCODE_64 = 0xC0

-- Protocol fields (will be set by main dissector)
variant_module.fields = {}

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

-- Helper: read little-endian uint64
local function read_le64(buf, offset)
    local lo = read_le32(buf, offset)
    local hi = read_le32(buf, offset + 4)
    return lo + hi * 4294967296
end

-- Decode a Godot string (uint32 LE length + UTF-8 bytes + padding to 4-byte boundary)
local function decode_godot_string(buf, offset)
    if offset + 4 > buf:len() then return nil, offset end
    local strlen = read_le32(buf, offset)
    offset = offset + 4
    local pad = 0
    if strlen % 4 ~= 0 then
        pad = 4 - (strlen % 4)
    end
    if offset + strlen > buf:len() then return nil, offset end
    local str = buf(offset, strlen):string()
    offset = offset + strlen + pad
    return str, offset
end

-- Decode container type info for typed ARRAY/DICTIONARY.
-- Kind is encoded in the variant header flags:
--   0=NONE (0 bytes), 1=BUILTIN (4 bytes), 2=CLASS_NAME (string), 3=SCRIPT (string)
-- Returns: new_offset, type_description
local function decode_container_type(buf, offset, kind)
    if kind == 0 then
        return offset, ""
    elseif kind == 1 then
        if offset + 4 > buf:len() then return buf:len(), "?" end
        local vt = read_le32(buf, offset)
        local type_name = variant_module.types[vt] or ("?" .. vt)
        return offset + 4, type_name
    elseif kind == 2 or kind == 3 then
        local str, new_offset = decode_godot_string(buf, offset)
        if str then
            return new_offset, str
        end
        return buf:len(), "?"
    end
    return offset, "?"
end

-- Skip a string in the full marshalling format. Returns new offset or nil on truncation.
local function skip_full_string(buf, offset)
    if offset + 4 > buf:len() then return nil end
    local strlen = read_le32(buf, offset)
    offset = offset + 4
    local pad = 0
    if strlen % 4 ~= 0 then pad = 4 - (strlen % 4) end
    if offset + strlen + pad > buf:len() then return nil end
    return offset + strlen + pad
end

-- Skip a container type in the full marshalling format. Returns new offset or nil.
local function skip_full_container_type(buf, offset, kind)
    if kind == 0 then return offset end
    if kind == 1 then
        if offset + 4 > buf:len() then return nil end
        return offset + 4
    end
    return skip_full_string(buf, offset)  -- kind 2 (CLASS_NAME) or 3 (SCRIPT)
end

-- Skip a variant in the FULL marshalling format (decode_variant, not the
-- compressed format). Used for skipping full OBJECT property values.
-- Every type has a 4-byte header here (unlike the compressed format where
-- BOOL/INT use a single meta byte). Returns new offset or nil on truncation.
local function skip_full_variant(buf, offset, depth)
    depth = depth or 0
    if depth > 16 then return nil end
    if offset + 4 > buf:len() then return nil end

    local header = read_le32(buf, offset)
    local vtype = header % 256  -- HEADER_TYPE_MASK = 0xFF
    local flags = math.floor(header / 65536)  -- upper 16 bits
    local is_64 = (flags % 2) == 1  -- HEADER_DATA_FLAG_64 = bit 16
    offset = offset + 4

    if vtype == 0 then
        return offset  -- NIL: header only
    elseif vtype == 1 then
        return offset + 4  -- BOOL: uint32 (full format, not compressed)
    elseif vtype == 2 then
        return offset + (is_64 and 8 or 4)  -- INT: int32 or int64
    elseif vtype == 3 then
        return offset + (is_64 and 8 or 4)  -- FLOAT: float or double
    elseif vtype == 4 or vtype == 21 then
        return skip_full_string(buf, offset)  -- STRING, STRING_NAME
    elseif vtype == 5 then
        return offset + (is_64 and 16 or 8)  -- VECTOR2
    elseif vtype == 6 then
        return offset + 8  -- VECTOR2I
    elseif vtype == 7 then
        return offset + (is_64 and 32 or 16)  -- RECT2
    elseif vtype == 8 then
        return offset + 16  -- RECT2I
    elseif vtype == 9 then
        return offset + (is_64 and 24 or 12)  -- VECTOR3
    elseif vtype == 10 then
        return offset + 12  -- VECTOR3I
    elseif vtype == 11 then
        return offset + (is_64 and 48 or 24)  -- TRANSFORM2D
    elseif vtype == 12 then
        return offset + (is_64 and 32 or 16)  -- VECTOR4
    elseif vtype == 13 then
        return offset + 16  -- VECTOR4I
    elseif vtype == 14 then
        return offset + (is_64 and 32 or 16)  -- PLANE
    elseif vtype == 15 then
        return offset + (is_64 and 32 or 16)  -- QUATERNION
    elseif vtype == 16 then
        return offset + (is_64 and 48 or 24)  -- AABB
    elseif vtype == 17 then
        return offset + (is_64 and 72 or 36)  -- BASIS
    elseif vtype == 18 then
        return offset + (is_64 and 96 or 48)  -- TRANSFORM3D
    elseif vtype == 19 then
        return offset + (is_64 and 128 or 64)  -- PROJECTION
    elseif vtype == 20 then
        return offset + 16  -- COLOR (always single-precision)
    elseif vtype == 22 then
        -- NODE_PATH: namecount|0x80000000, subnamecount, np_flags, N strings
        if offset + 12 > buf:len() then return nil end
        local namecount_flag = read_le32(buf, offset)
        if namecount_flag < 0x80000000 then return nil end  -- old format unsupported
        local namecount = namecount_flag - 0x80000000
        local subnamecount = read_le32(buf, offset + 4)
        local np_flags = read_le32(buf, offset + 8)
        offset = offset + 12
        if (np_flags % 4) >= 2 then subnamecount = subnamecount + 1 end
        for i = 1, namecount + subnamecount do
            offset = skip_full_string(buf, offset)
            if not offset then return nil end
        end
        return offset
    elseif vtype == 23 then
        return offset + 8  -- RID: uint64
    elseif vtype == 24 then
        -- OBJECT: check OBJECT_AS_ID flag (same bit as is_64)
        if is_64 then
            return offset + 8  -- ObjectID: uint64
        end
        -- Full object: class name string, then property count + properties
        local class_name_end = skip_full_string(buf, offset)
        if not class_name_end then return nil end
        -- Check if class name was empty (null object)
        local class_name_len = read_le32(buf, offset)
        if class_name_len == 0 then return class_name_end end
        offset = class_name_end
        if offset + 4 > buf:len() then return nil end
        local prop_count = read_le32(buf, offset)
        offset = offset + 4
        for i = 1, prop_count do
            offset = skip_full_string(buf, offset)  -- property name
            if not offset then return nil end
            offset = skip_full_variant(buf, offset, depth + 1)  -- property value
            if not offset then return nil end
        end
        return offset
    elseif vtype == 25 then
        return offset  -- CALLABLE: header only, no data (not serializable)
    elseif vtype == 26 then
        -- SIGNAL: name string + 8-byte ObjectID
        local name_end = skip_full_string(buf, offset)
        if not name_end then return nil end
        return name_end + 8
    elseif vtype == 27 then
        -- DICTIONARY: key container type, value container type, count, entries
        local key_kind = flags % 4
        local value_kind = math.floor((flags % 16) / 4)
        offset = skip_full_container_type(buf, offset, key_kind)
        if not offset then return nil end
        offset = skip_full_container_type(buf, offset, value_kind)
        if not offset then return nil end
        if offset + 4 > buf:len() then return nil end
        local count = read_le32(buf, offset) % 2147483648
        offset = offset + 4
        for i = 1, count do
            offset = skip_full_variant(buf, offset, depth + 1)  -- key
            if not offset then return nil end
            offset = skip_full_variant(buf, offset, depth + 1)  -- value
            if not offset then return nil end
        end
        return offset
    elseif vtype == 28 then
        -- ARRAY: element container type, count, elements
        local elem_kind = flags % 4
        offset = skip_full_container_type(buf, offset, elem_kind)
        if not offset then return nil end
        if offset + 4 > buf:len() then return nil end
        local count = read_le32(buf, offset) % 2147483648
        offset = offset + 4
        for i = 1, count do
            offset = skip_full_variant(buf, offset, depth + 1)
            if not offset then return nil end
        end
        return offset
    elseif vtype >= 29 and vtype <= 38 then
        -- Packed arrays
        if offset + 4 > buf:len() then return nil end
        local count = read_le32(buf, offset)
        offset = offset + 4
        if vtype == 34 then
            -- PACKED_STRING_ARRAY: count strings
            for i = 1, count do
                offset = skip_full_string(buf, offset)
                if not offset then return nil end
            end
            return offset
        end
        local elem_size = 1
        if vtype == 29 then elem_size = 1
        elseif vtype == 30 then elem_size = 4
        elseif vtype == 31 then elem_size = 8
        elseif vtype == 32 then elem_size = 4
        elseif vtype == 33 then elem_size = 8
        elseif vtype == 35 then elem_size = is_64 and 16 or 8
        elseif vtype == 36 then elem_size = is_64 and 24 or 12
        elseif vtype == 37 then elem_size = 16  -- COLOR always single-precision
        elseif vtype == 38 then elem_size = is_64 and 32 or 16
        end
        local total = count * elem_size
        if offset + total > buf:len() then return nil end
        return offset + total
    end
    return nil  -- unknown type
end

-- Decode a compressed Variant (MultiplayerAPI::decode_and_decompress_variant)
-- Returns: new offset
function variant_module.decode(buf, offset, parent_tree, proto, depth, full)
    depth = depth or 0
    local f = variant_module.fields

    if depth > 16 then
        parent_tree:add(f.unknown, buf(offset, 0), "Max depth reached")
        return offset
    end
    if offset >= buf:len() then return offset end

    local start_offset = offset
    local meta = buf(offset, 1):uint()
    local vtype = meta % 64  -- bits 0-5
    local emode = meta - vtype  -- bits 6-7
    local type_name = variant_module.types[vtype] or ("UNKNOWN_" .. vtype)

    local vtree = parent_tree:add(proto, buf(offset, 1), "Variant: " .. type_name)
    vtree:add(f.meta, buf(offset, 1), meta)
    vtree:add(f.type, buf(offset, 1), vtype)
    offset = offset + 1

    -- BOOL: value is in bit 7 of meta byte (top-level compressed format only;
    -- nested variants inside DICTIONARY/ARRAY use the full marshalling format
    -- and fall through to the full-header path below — see marshalls.cpp
    -- decode_variant, which recurses with full-format decoding).
    if not full and vtype == 1 then
        local val = (meta >= 128)
        vtree:add(f.bool, buf(start_offset, 1), val)
        vtree:append_text(" = " .. tostring(val))
        return offset
    end

    -- INT: encoding mode determines size (top-level compressed format only)
    if not full and vtype == 2 then
        local val = 0
        local size = 0
        if emode == variant_module.ENCODE_8 then
            val = buf(offset, 1):uint()
            if val >= 128 then val = val - 256 end  -- signed int8
            size = 1
        elseif emode == variant_module.ENCODE_16 then
            val = read_le16(buf, offset)
            if val >= 32768 then val = val - 65536 end
            size = 2
        elseif emode == variant_module.ENCODE_32 then
            val = read_le32(buf, offset)
            if val >= 2147483648 then val = val - 4294967296 end
            size = 4
        else
            val = read_le64(buf, offset)
            size = 8
        end
        -- math.floor: on Lua 5.3+ `/` is float division and a float value can
        -- be rejected for integer ProtoFields; math.floor works on all versions.
        vtree:add(f.encode_mode, buf(start_offset, 1), math.floor(emode / 64))
        -- 64-bit ProtoFields require an Int64/UInt64 object as the value in
        -- current Wireshark Lua (a plain number raises "calling 'add' on bad
        -- self (userdata expected, got number)").
        vtree:add(f.int, buf(offset, size), Int64(val))
        vtree:append_text(" = " .. tostring(val))
        return offset + size
    end

    -- For all other types, the full marshalled variant follows.
    -- Layout: [meta/type byte] [3 bytes header rest] [data...]
    -- We already read byte 0 as meta. Now read bytes 1-3 as the rest of the header.
    if offset + 3 > buf:len() then
        vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated header")
        return buf:len()
    end

    local header_flags = read_le16(buf, offset + 1)  -- bytes 2-3 of original header
    offset = offset + 3

    local is_64 = (header_flags % 2) == 1  -- HEADER_DATA_FLAG_64 is bit 16

    -- Now decode based on type
    if vtype == 0 then
        -- NIL: no data
        vtree:append_text(" = nil")

    elseif vtype == 1 then
        -- BOOL in full marshalling format (nested inside DICTIONARY/ARRAY):
        -- 4-byte header already consumed; value is a LE uint32 (marshalls.cpp
        -- encode_variant BOOL case: encode_uint32(bool)).
        if offset + 4 > buf:len() then
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated BOOL")
            return buf:len()
        end
        local val = read_le32(buf, offset) ~= 0
        vtree:add(f.bool, buf(offset, 4), val)
        vtree:append_text(" = " .. tostring(val))
        offset = offset + 4

    elseif vtype == 2 then
        -- INT in full marshalling format (nested inside DICTIONARY/ARRAY):
        -- LE int32, or LE int64 when HEADER_DATA_FLAG_64 is set.
        local val, size
        if is_64 then
            if offset + 8 > buf:len() then
                vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated INT64")
                return buf:len()
            end
            val = read_le64(buf, offset)
            size = 8
        else
            if offset + 4 > buf:len() then
                vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated INT")
                return buf:len()
            end
            val = read_le32(buf, offset)
            if val >= 2147483648 then val = val - 4294967296 end  -- signed int32
            size = 4
        end
        vtree:add(f.int, buf(offset, size), Int64(val))
        vtree:append_text(" = " .. tostring(val))
        offset = offset + size

    elseif vtype == 3 then
        -- FLOAT
        local val, size
        if is_64 then
            val = buf(offset, 8):le_double()
            size = 8
        else
            val = buf(offset, 4):le_float()
            size = 4
        end
        vtree:add(f.float, buf(offset, size), val)
        vtree:append_text(string.format(" = %.6f", val))
        offset = offset + size

    elseif vtype == 4 or vtype == 21 then
        -- STRING or STRING_NAME
        local str, new_offset = decode_godot_string(buf, offset)
        if str then
            vtree:add(f.string_len, buf(offset, 4), str:len())
            vtree:add(f.string, buf(offset + 4, str:len()), str)
            vtree:append_text(' = "' .. str .. '"')
            offset = new_offset
        else
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Failed to decode string")
            offset = buf:len()
        end

    elseif vtype == 5 then
        -- VECTOR2
        local x, y, size
        if is_64 then
            x = buf(offset, 8):le_double()
            y = buf(offset + 8, 8):le_double()
            size = 16
        else
            x = buf(offset, 4):le_float()
            y = buf(offset + 4, 4):le_float()
            size = 8
        end
        local s = string.format("(%.4f, %.4f)", x, y)
        vtree:add(f.vec2, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 6 then
        -- VECTOR2I
        local x = read_le32(buf, offset)
        local y = read_le32(buf, offset + 4)
        if x >= 2147483648 then x = x - 4294967296 end
        if y >= 2147483648 then y = y - 4294967296 end
        local s = string.format("(%d, %d)", x, y)
        vtree:add(f.vec2i, buf(offset, 8), s)
        vtree:append_text(" = " .. s)
        offset = offset + 8

    elseif vtype == 7 then
        -- RECT2
        local px, py, sx, sy, size
        if is_64 then
            px = buf(offset, 8):le_double()
            py = buf(offset + 8, 8):le_double()
            sx = buf(offset + 16, 8):le_double()
            sy = buf(offset + 24, 8):le_double()
            size = 32
        else
            px = buf(offset, 4):le_float()
            py = buf(offset + 4, 4):le_float()
            sx = buf(offset + 8, 4):le_float()
            sy = buf(offset + 12, 4):le_float()
            size = 16
        end
        local s = string.format("pos(%.4f, %.4f) size(%.4f, %.4f)", px, py, sx, sy)
        vtree:add(f.rect2, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 8 then
        -- RECT2I
        local px = read_le32(buf, offset)
        local py = read_le32(buf, offset + 4)
        local sx = read_le32(buf, offset + 8)
        local sy = read_le32(buf, offset + 12)
        if px >= 2147483648 then px = px - 4294967296 end
        if py >= 2147483648 then py = py - 4294967296 end
        if sx >= 2147483648 then sx = sx - 4294967296 end
        if sy >= 2147483648 then sy = sy - 4294967296 end
        local s = string.format("pos(%d, %d) size(%d, %d)", px, py, sx, sy)
        vtree:add(f.rect2i, buf(offset, 16), s)
        vtree:append_text(" = " .. s)
        offset = offset + 16

    elseif vtype == 9 then
        -- VECTOR3
        local x, y, z, size
        if is_64 then
            x = buf(offset, 8):le_double()
            y = buf(offset + 8, 8):le_double()
            z = buf(offset + 16, 8):le_double()
            size = 24
        else
            x = buf(offset, 4):le_float()
            y = buf(offset + 4, 4):le_float()
            z = buf(offset + 8, 4):le_float()
            size = 12
        end
        local s = string.format("(%.4f, %.4f, %.4f)", x, y, z)
        vtree:add(f.vec3, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 10 then
        -- VECTOR3I
        local x = read_le32(buf, offset)
        local y = read_le32(buf, offset + 4)
        local z = read_le32(buf, offset + 8)
        if x >= 2147483648 then x = x - 4294967296 end
        if y >= 2147483648 then y = y - 4294967296 end
        if z >= 2147483648 then z = z - 4294967296 end
        local s = string.format("(%d, %d, %d)", x, y, z)
        vtree:add(f.vec3i, buf(offset, 12), s)
        vtree:append_text(" = " .. s)
        offset = offset + 12

    elseif vtype == 11 then
        -- TRANSFORM2D (6 floats/doubles)
        local size = is_64 and 48 or 24
        local vals = {}
        for i = 0, 5 do
            if is_64 then
                vals[i] = buf(offset + i * 8, 8):le_double()
            else
                vals[i] = buf(offset + i * 4, 4):le_float()
            end
        end
        local s = string.format("[%.4f,%.4f | %.4f,%.4f | %.4f,%.4f]",
            vals[0], vals[1], vals[2], vals[3], vals[4], vals[5])
        vtree:add(f.transform2d, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 12 then
        -- VECTOR4
        local x, y, z, w, size
        if is_64 then
            x = buf(offset, 8):le_double()
            y = buf(offset + 8, 8):le_double()
            z = buf(offset + 16, 8):le_double()
            w = buf(offset + 24, 8):le_double()
            size = 32
        else
            x = buf(offset, 4):le_float()
            y = buf(offset + 4, 4):le_float()
            z = buf(offset + 8, 4):le_float()
            w = buf(offset + 12, 4):le_float()
            size = 16
        end
        local s = string.format("(%.4f, %.4f, %.4f, %.4f)", x, y, z, w)
        vtree:add(f.vec4, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 13 then
        -- VECTOR4I
        local x = read_le32(buf, offset)
        local y = read_le32(buf, offset + 4)
        local z = read_le32(buf, offset + 8)
        local w = read_le32(buf, offset + 12)
        if x >= 2147483648 then x = x - 4294967296 end
        if y >= 2147483648 then y = y - 4294967296 end
        if z >= 2147483648 then z = z - 4294967296 end
        if w >= 2147483648 then w = w - 4294967296 end
        local s = string.format("(%d, %d, %d, %d)", x, y, z, w)
        vtree:add(f.vec4i, buf(offset, 16), s)
        vtree:append_text(" = " .. s)
        offset = offset + 16

    elseif vtype == 14 then
        -- PLANE
        local nx, ny, nz, d, size
        if is_64 then
            nx = buf(offset, 8):le_double()
            ny = buf(offset + 8, 8):le_double()
            nz = buf(offset + 16, 8):le_double()
            d = buf(offset + 24, 8):le_double()
            size = 32
        else
            nx = buf(offset, 4):le_float()
            ny = buf(offset + 4, 4):le_float()
            nz = buf(offset + 8, 4):le_float()
            d = buf(offset + 12, 4):le_float()
            size = 16
        end
        local s = string.format("n(%.4f, %.4f, %.4f) d=%.4f", nx, ny, nz, d)
        vtree:add(f.plane, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 15 then
        -- QUATERNION
        local x, y, z, w, size
        if is_64 then
            x = buf(offset, 8):le_double()
            y = buf(offset + 8, 8):le_double()
            z = buf(offset + 16, 8):le_double()
            w = buf(offset + 24, 8):le_double()
            size = 32
        else
            x = buf(offset, 4):le_float()
            y = buf(offset + 4, 4):le_float()
            z = buf(offset + 8, 4):le_float()
            w = buf(offset + 12, 4):le_float()
            size = 16
        end
        local s = string.format("(%.4f, %.4f, %.4f, %.4f)", x, y, z, w)
        vtree:add(f.quaternion, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 16 then
        -- AABB
        local px, py, pz, sx, sy, sz, size
        if is_64 then
            px = buf(offset, 8):le_double()
            py = buf(offset + 8, 8):le_double()
            pz = buf(offset + 16, 8):le_double()
            sx = buf(offset + 24, 8):le_double()
            sy = buf(offset + 32, 8):le_double()
            sz = buf(offset + 40, 8):le_double()
            size = 48
        else
            px = buf(offset, 4):le_float()
            py = buf(offset + 4, 4):le_float()
            pz = buf(offset + 8, 4):le_float()
            sx = buf(offset + 12, 4):le_float()
            sy = buf(offset + 16, 4):le_float()
            sz = buf(offset + 20, 4):le_float()
            size = 24
        end
        local s = string.format("pos(%.4f,%.4f,%.4f) size(%.4f,%.4f,%.4f)", px, py, pz, sx, sy, sz)
        vtree:add(f.aabb, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 17 then
        -- BASIS (9 floats/doubles)
        local size = is_64 and 72 or 36
        local vals = {}
        for i = 0, 8 do
            if is_64 then
                vals[i] = buf(offset + i * 8, 8):le_double()
            else
                vals[i] = buf(offset + i * 4, 4):le_float()
            end
        end
        local s = string.format("[%.3f,%.3f,%.3f | %.3f,%.3f,%.3f | %.3f,%.3f,%.3f]",
            vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7], vals[8])
        vtree:add(f.basis, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 18 then
        -- TRANSFORM3D (basis 9 + origin 3 = 12 floats/doubles)
        local size = is_64 and 96 or 48
        local vals = {}
        for i = 0, 11 do
            if is_64 then
                vals[i] = buf(offset + i * 8, 8):le_double()
            else
                vals[i] = buf(offset + i * 4, 4):le_float()
            end
        end
        local s = string.format("basis[%.3f,%.3f,%.3f|%.3f,%.3f,%.3f|%.3f,%.3f,%.3f] orig(%.3f,%.3f,%.3f)",
            vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6], vals[7], vals[8],
            vals[9], vals[10], vals[11])
        vtree:add(f.transform3d, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 19 then
        -- PROJECTION (16 floats/doubles)
        local size = is_64 and 128 or 64
        local vals = {}
        for i = 0, 15 do
            if is_64 then
                vals[i] = buf(offset + i * 8, 8):le_double()
            else
                vals[i] = buf(offset + i * 4, 4):le_float()
            end
        end
        local s = string.format("[%.3f,%.3f,%.3f,%.3f|...]", vals[0], vals[1], vals[2], vals[3])
        vtree:add(f.projection, buf(offset, size), s)
        vtree:append_text(" = " .. s)
        offset = offset + size

    elseif vtype == 20 then
        -- COLOR (4 floats)
        local r = buf(offset, 4):le_float()
        local g = buf(offset + 4, 4):le_float()
        local b = buf(offset + 8, 4):le_float()
        local a = buf(offset + 12, 4):le_float()
        local s = string.format("(%.4f, %.4f, %.4f, %.4f)", r, g, b, a)
        vtree:add(f.color, buf(offset, 16), s)
        vtree:append_text(" = " .. s)
        offset = offset + 16

    elseif vtype == 22 then
        -- NODE_PATH (from marshalls.cpp decode_variant)
        -- Format: uint32 (high bit = new format flag, low 31 bits = namecount)
        --         uint32 subnamecount, uint32 np_flags
        --         then (namecount + subnamecount) godot strings
        if offset + 4 > buf:len() then
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated NodePath")
            return buf:len()
        end
        local strlen_or_flags = read_le32(buf, offset)

        if strlen_or_flags >= 0x80000000 then
            -- New format
            local namecount = strlen_or_flags - 0x80000000
            if offset + 12 > buf:len() then
                vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated NodePath header")
                return buf:len()
            end
            local subnamecount = read_le32(buf, offset + 4)
            local np_flags = read_le32(buf, offset + 8)
            offset = offset + 12

            if (np_flags % 4) >= 2 then  -- np_flags & 2: obsolete format
                subnamecount = subnamecount + 1
            end

            local names = {}
            local subnames = {}
            local total = namecount + subnamecount
            for i = 0, total - 1 do
                local str, new_offset = decode_godot_string(buf, offset)
                if not str then break end
                if i < namecount then
                    table.insert(names, str)
                else
                    table.insert(subnames, str)
                end
                offset = new_offset
            end

            local path_str = table.concat(names, "/")
            if #subnames > 0 then
                path_str = path_str .. ":" .. table.concat(subnames, ":")
            end
            vtree:add(f.node_path, buf(start_offset, offset - start_offset), path_str)
            vtree:append_text(' = "' .. path_str .. '"')
        else
            -- Old format is rejected by Godot's decoder (ERR_INVALID_DATA)
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "NodePath old format (unsupported)")
            offset = buf:len()
        end

    elseif vtype == 23 then
        -- RID (uint64)
        local rid = read_le64(buf, offset)
        vtree:add(f.rid, buf(offset, 8), UInt64(rid))
        vtree:append_text(" = " .. tostring(rid))
        offset = offset + 8

    elseif vtype == 24 then
        -- OBJECT (from marshalls.cpp decode_variant)
        -- HEADER_DATA_FLAG_OBJECT_AS_ID shares bit 16 with HEADER_DATA_FLAG_64,
        -- so `is_64` is true when the object is encoded as an ID.
        if is_64 then
            -- Object encoded as ID: 8-byte ObjectID (uint64 LE).
            -- This is the default for multiplayer (allow_object_decoding=false).
            if offset + 8 > buf:len() then
                vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated ObjectID")
                return buf:len()
            end
            local obj_id = read_le64(buf, offset)
            vtree:add(f.object_id, buf(offset, 8), UInt64(obj_id))
            if obj_id == 0 then
                vtree:append_text(" = null")
            else
                vtree:append_text(" = ObjectID(" .. string.format("%.0f", obj_id) .. ")")
            end
            offset = offset + 8
        else
            -- Full object encoding: contents out of scope, but we can determine
            -- the size by walking the structure (class name + property count +
            -- property name/value pairs). Show as opaque placeholder.
            local obj_start = start_offset
            local end_offset = skip_full_variant(buf, start_offset, depth)
            if end_offset and end_offset > start_offset then
                local obj_size = end_offset - start_offset
                vtree:add(f.object_skip, buf(start_offset, obj_size),
                    string.format("Full OBJECT (%d bytes, contents not parsed)", obj_size))
                vtree:append_text(string.format(" (full object, %d bytes, opaque)", obj_size))
                offset = end_offset
            else
                -- Cannot determine size — consume rest of buffer to avoid misparsing
                vtree:add(f.object_skip, buf(offset, buf:len() - offset),
                    "Full OBJECT (size unknown, contents not parsed)")
                vtree:append_text(" (full object, opaque)")
                if offset < buf:len() then
                    vtree:add(f.unknown, buf(offset, buf:len() - offset), "OBJECT data (not parsed)")
                    offset = buf:len()
                end
            end
        end

    elseif vtype == 25 then
        -- CALLABLE: not serializable — encode writes nothing beyond the header,
        -- decode returns an empty Callable(). Just the 4-byte header, no data.
        vtree:append_text(" (not serializable)")

    elseif vtype == 26 then
        -- SIGNAL: name string + 8-byte ObjectID
        local str, new_offset = decode_godot_string(buf, offset)
        if str and new_offset + 8 <= buf:len() then
            local obj_id = read_le64(buf, new_offset)
            vtree:add(f.string, buf(offset, new_offset - offset), str)
            vtree:add(f.object_id, buf(new_offset, 8), UInt64(obj_id))
            vtree:append_text(string.format(' = Signal("%s", %.0f)', str, obj_id))
            offset = new_offset + 8
        else
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated SIGNAL")
            offset = buf:len()
        end

    elseif vtype == 27 then
        -- DICTIONARY (from marshalls.cpp decode_variant)
        -- Header flags bits 0-1: key container type kind
        -- Header flags bits 2-3: value container type kind
        -- Then: key container type data, value container type data, uint32 count, entries
        local key_kind = header_flags % 4
        local value_kind = math.floor((header_flags % 16) / 4)

        local key_type_str, value_type_str
        offset, key_type_str = decode_container_type(buf, offset, key_kind)
        offset, value_type_str = decode_container_type(buf, offset, value_kind)

        if offset + 4 > buf:len() then
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated dictionary")
            return buf:len()
        end
        local count = read_le32(buf, offset)
        count = count % 2147483648  -- mask high bit (shared flag)
        vtree:add(f.dict_count, buf(offset, 4), count)
        offset = offset + 4

        local type_info = ""
        if key_type_str ~= "" or value_type_str ~= "" then
            type_info = " <" .. key_type_str .. ", " .. value_type_str .. ">"
        end
        vtree:append_text(" = {...}" .. type_info .. " (" .. count .. " entries)")
        for i = 0, count - 1 do
            if offset >= buf:len() then break end
            local key_tree = vtree:add(proto, buf(offset, 0), "Key[" .. i .. "]")
            -- Nested variants are always full marshalling format (marshalls.cpp
            -- decode_variant recurses with full-format decoding), even when the
            -- top-level variant came through the compressed decoder.
            offset = variant_module.decode(buf, offset, key_tree, proto, depth + 1, true)
            if offset >= buf:len() then break end
            local val_tree = vtree:add(proto, buf(offset, 0), "Value[" .. i .. "]")
            offset = variant_module.decode(buf, offset, val_tree, proto, depth + 1, true)
        end

    elseif vtype == 28 then
        -- ARRAY (from marshalls.cpp decode_variant)
        -- Header flags bits 0-1: element container type kind
        -- Then: container type data, uint32 count, elements
        local elem_kind = header_flags % 4

        local elem_type_str
        offset, elem_type_str = decode_container_type(buf, offset, elem_kind)

        if offset + 4 > buf:len() then
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated array")
            return buf:len()
        end
        local count = read_le32(buf, offset)
        count = count % 2147483648  -- mask high bit (shared flag)
        vtree:add(f.array_count, buf(offset, 4), count)
        offset = offset + 4

        local type_info = ""
        if elem_type_str ~= "" then
            type_info = " <" .. elem_type_str .. ">"
        end
        vtree:append_text(" = [...]" .. type_info .. " (" .. count .. " elements)")
        for i = 0, count - 1 do
            if offset >= buf:len() then break end
            local elem_tree = vtree:add(proto, buf(offset, 0), "Elem[" .. i .. "]")
            -- Nested variants are always full marshalling format (see DICTIONARY).
            offset = variant_module.decode(buf, offset, elem_tree, proto, depth + 1, true)
        end

    elseif vtype >= 29 and vtype <= 38 then
        -- Packed arrays (from marshalls.cpp decode_variant)
        if offset + 4 > buf:len() then
            vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated packed array")
            return buf:len()
        end
        local count = read_le32(buf, offset)
        vtree:add(f.array_count, buf(offset, 4), count)
        offset = offset + 4

        -- Element sizes: some types are fixed, vector types depend on is_64 flag.
        -- COLOR arrays are always single-precision (16 bytes).
        local elem_size = 1
        local type_suffix = "bytes"
        if vtype == 29 then
            elem_size = 1; type_suffix = "bytes"
        elseif vtype == 30 then
            elem_size = 4; type_suffix = "int32"
        elseif vtype == 31 then
            elem_size = 8; type_suffix = "int64"
        elseif vtype == 32 then
            elem_size = 4; type_suffix = "float32"
        elseif vtype == 33 then
            elem_size = 8; type_suffix = "float64"
        elseif vtype == 34 then
            elem_size = 0; type_suffix = "strings"
        elseif vtype == 35 then
            elem_size = is_64 and 16 or 8; type_suffix = "vec2"
        elseif vtype == 36 then
            elem_size = is_64 and 24 or 12; type_suffix = "vec3"
        elseif vtype == 37 then
            elem_size = 16; type_suffix = "color"  -- always single-precision
        elseif vtype == 38 then
            elem_size = is_64 and 32 or 16; type_suffix = "vec4"
        end

        if vtype == 34 then
            -- PackedStringArray
            vtree:append_text(" = [" .. count .. " strings]")
            for i = 0, count - 1 do
                local str, new_offset = decode_godot_string(buf, offset)
                if str then
                    vtree:add(f.string, buf(offset + 4, str:len()), "[" .. i .. "] " .. str)
                    offset = new_offset
                else
                    break
                end
            end
        else
            local total_size = count * elem_size
            if count == 0 then
                vtree:append_text(" = [0 " .. type_suffix .. "]")
            elseif offset + total_size <= buf:len() then
                vtree:add(f.bytes, buf(offset, total_size), count .. " " .. type_suffix)
                vtree:append_text(" = [" .. count .. " " .. type_suffix .. "]")
                offset = offset + total_size
            else
                vtree:add(f.unknown, buf(offset, buf:len() - offset), "Truncated packed array data")
                offset = buf:len()
            end
        end

    else
        -- CALLABLE, SIGNAL, or unknown types
        vtree:add(f.unknown, buf(offset, buf:len() - offset), "Unparsed type: " .. type_name)
        vtree:append_text(" (unparsed)")
        offset = buf:len()
    end

    return offset
end

-- Decode multiple variants
-- Returns: new offset
function variant_module.decode_multiple(buf, offset, count, parent_tree, proto)
    local f = variant_module.fields
    local vtree = parent_tree:add(proto, buf(offset, 0), "Variants (" .. count .. ")")
    for i = 0, count - 1 do
        if offset >= buf:len() then break end
        local elem_tree = vtree:add(proto, buf(offset, 0), "Arg[" .. i .. "]")
        offset = variant_module.decode(buf, offset, elem_tree, proto, 0)
    end
    return offset
end

return variant_module
