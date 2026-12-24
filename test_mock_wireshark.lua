-- Mock Wireshark Lua API for offline testing of the Godot ENet dissector.
-- Provides just enough of the Wireshark Lua API to load and run the dissector.

-- Captured output for assertions
__output = {
    tree_log = {},
    info = "",
    protocol = "",
}

-- Wireshark Lua Int64/UInt64 classes. The mock does not validate field value
-- types (real-engine testing covers that), so these are identity functions.
-- Current Wireshark requires them as values for 64-bit ProtoFields.
function Int64(v) return v end
function UInt64(v) return v end

-- Byte array -> TvbRange mock
local TvbRange = {}
TvbRange.__index = TvbRange
setmetatable(TvbRange, {
    __call = function(cls, data, offset, length)
        local self = setmetatable({}, cls)
        self.data = data
        self.offset = offset or 0
        self.length = length or (#data - (offset or 0))
        return self
    end,
})

function TvbRange:len()
    return self.length
end

function TvbRange:offset()
    return self.offset
end

function TvbRange:uint()
    local val = 0
    for i = 0, self.length - 1 do
        local byte = self.data[self.offset + i + 1] or 0
        val = val * 256 + byte  -- big-endian (network order)
    end
    return val
end

function TvbRange:le_uint()
    local val = 0
    for i = self.length - 1, 0, -1 do
        local byte = self.data[self.offset + i + 1] or 0
        val = val * 256 + byte  -- little-endian
    end
    return val
end

function TvbRange:int()
    local val = self:uint()
    local bits = self.length * 8
    local max_unsigned = 2 ^ bits
    local sign_bit = 2 ^ (bits - 1)
    if val >= sign_bit then
        val = val - max_unsigned
    end
    return val
end

function TvbRange:le_int()
    local val = self:le_uint()
    local bits = self.length * 8
    local max_unsigned = 2 ^ bits
    local sign_bit = 2 ^ (bits - 1)
    if val >= sign_bit then
        val = val - max_unsigned
    end
    return val
end

function TvbRange:le_float()
    -- Read 4 bytes LE as IEEE 754 single-precision float (pure Lua, no loadstring)
    local b0 = self.data[self.offset + 1] or 0
    local b1 = self.data[self.offset + 2] or 0
    local b2 = self.data[self.offset + 3] or 0
    local b3 = self.data[self.offset + 4] or 0
    local bits = b0 + b1 * 256 + b2 * 65536 + b3 * 16777216
    local sign = 1
    if bits >= 2147483648 then
        sign = -1
        bits = bits - 2147483648
    end
    local exp = math.floor(bits / 8388608)  -- bits 23-30
    local mant = bits % 8388608  -- bits 0-22
    if exp == 0 then
        return sign * mant * 2 ^ (-149)
    elseif exp == 255 then
        if mant == 0 then return sign * (1/0) end
        return 0/0  -- NaN
    end
    return sign * (1 + mant / 8388608) * 2 ^ (exp - 127)
end

function TvbRange:le_double()
    -- Read 8 bytes LE as IEEE 754 double-precision (pure Lua)
    local bytes = {}
    for i = 1, 8 do
        bytes[i] = self.data[self.offset + i] or 0
    end
    -- Reconstruct as two 32-bit words
    local lo = bytes[1] + bytes[2] * 256 + bytes[3] * 65536 + bytes[4] * 16777216
    local hi = bytes[5] + bytes[6] * 256 + bytes[7] * 65536 + bytes[8] * 16777216
    local sign = 1
    if hi >= 2147483648 then
        sign = -1
        hi = hi - 2147483648
    end
    local exp = math.floor(hi / 1048576)  -- bits 20-30 of hi word
    local mant_hi = hi % 1048576  -- bits 0-19 of hi word
    local mant = mant_hi * 4294967296 + lo  -- full 52-bit mantissa
    if exp == 0 then
        return sign * mant * 2 ^ (-1074)
    elseif exp == 2047 then
        if mant == 0 then return sign * (1/0) end
        return 0/0
    end
    return sign * (1 + mant / 4503599627370496) * 2 ^ (exp - 1023)
end

function TvbRange:string()
    local chars = {}
    for i = 0, self.length - 1 do
        local b = self.data[self.offset + i + 1]
        if b and b > 0 then
            table.insert(chars, string.char(b))
        end
    end
    return table.concat(chars)
end

function TvbRange:bytes()
    local parts = {}
    for i = 0, self.length - 1 do
        local b = self.data[self.offset + i + 1] or 0
        table.insert(parts, string.format("%02x", b))
    end
    return table.concat(parts)
end

function TvbRange:raw()
    local parts = {}
    for i = 0, self.length - 1 do
        table.insert(parts, self.data[self.offset + i + 1] or 0)
    end
    return parts
end

-- Create a new Tvb containing just this range's data (0-based offsets).
-- Matches Wireshark's TvbRange:tvb() behavior.
function TvbRange:tvb()
    local new_data = {}
    for i = 1, self.length do
        new_data[i] = self.data[self.offset + i] or 0
    end
    return create_tvb(new_data)
end

-- Tvb mock (callable: tvb(offset, length) -> TvbRange)
local Tvb = {}
Tvb.__index = Tvb
setmetatable(Tvb, {
    __call = function(cls, data)
        local self = setmetatable({data = data}, cls)
        -- Make the instance itself callable
        local mt = getmetatable(self) or {}
        mt.__call = function(tvb_self, offset, length)
            return TvbRange(tvb_self.data, offset, length)
        end
        setmetatable(self, mt)
        return self
    end,
    __index = Tvb,
})

function Tvb:len()
    return #self.data
end

function Tvb:offset()
    return 0
end

function Tvb:range(offset, length)
    return TvbRange(self.data, offset or 0, length or (#self.data - (offset or 0)))
end

-- Make Tvb instances callable
local tvb_mt = {
    __call = function(self, offset, length)
        return TvbRange(self.data, offset, length)
    end,
    __index = Tvb,
}

function create_tvb(data)
    local self = {data = data}
    setmetatable(self, tvb_mt)
    return self
end

-- TreeItem mock
local TreeItem = {}
TreeItem.__index = TreeItem

function TreeItem.new(label, depth)
    local self = setmetatable({}, TreeItem)
    self.label = label or ""
    self.depth = depth or 0
    self.children = {}
    self.text_parts = {}
    return self
end

function TreeItem:add(proto_or_field, tvb_range, value, label)
    local child_label = label or ""
    local display_value = value
    -- Apply value-string table mapping (like real Wireshark)
    if type(proto_or_field) == "table" and proto_or_field.table and value ~= nil then
        local mapped = proto_or_field.table[value]
        if mapped then
            display_value = mapped .. " (" .. tostring(value) .. ")"
        end
    end
    if not label and type(proto_or_field) == "table" and proto_or_field.name then
        child_label = proto_or_field.name
        if display_value ~= nil then
            child_label = child_label .. ": " .. tostring(display_value)
        end
    elseif not label and type(value) == "string" then
        child_label = value
    elseif not label and value ~= nil then
        child_label = tostring(value)
    end
    local child = TreeItem.new(child_label, self.depth + 1)
    child.field = proto_or_field
    child.value = value
    child.log_index = #__output.tree_log + 1
    if tvb_range and tvb_range.offset then
        child.range_offset = tvb_range.offset
        child.range_length = tvb_range.length
    end
    table.insert(self.children, child)
    table.insert(__output.tree_log, {
        depth = child.depth,
        label = child_label,
        value = value,
    })
    return child
end

function TreeItem:append_text(text)
    table.insert(self.text_parts, text)
    self.label = self.label .. text
    -- Update the log entry too
    if self.log_index and __output.tree_log[self.log_index] then
        __output.tree_log[self.log_index].label = self.label
    end
end

function TreeItem:set_text(text)
    self.label = text
end

-- ProtoField mock
local ProtoField = {}
function ProtoField.uint8(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "uint8", base = base, table = table}
end
function ProtoField.uint16(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "uint16", base = base, table = table}
end
function ProtoField.uint32(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "uint32", base = base, table = table}
end
function ProtoField.uint64(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "uint64", base = base, table = table}
end
function ProtoField.int64(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "int64", base = base, table = table}
end
function ProtoField.double(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "double", base = base, table = table}
end
function ProtoField.bool(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "bool", base = base, table = table}
end
function ProtoField.string(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "string", base = base, table = table}
end
function ProtoField.bytes(abbr, name, base, table)
    return {abbr = abbr, name = name, type = "bytes", base = base, table = table}
end

-- Proto mock
local Proto = {}
Proto.__index = Proto
setmetatable(Proto, {
    __call = function(cls, name, desc)
        local self = setmetatable({}, cls)
        self.name = name
        self.description = desc
        self.fields = {}
        self.prefs = {}
        return self
    end,
})

function Proto:register_heuristic(list_name, func)
    self.heuristic = func
end

-- Pref mock (Wireshark preferences)
Pref = {
    string = function(label, default, desc) return default end,
    uint = function(label, default, desc) return default end,
    bool = function(label, default, desc) return default end,
    statictext = function(label, default, desc) return default end,
}

-- base constants
base = {
    DEC = 1,
    HEX = 2,
    OCT = 3,
    BIN = 4,
}

-- DissectorTable mock
local DissectorTable = {}
function DissectorTable.get(name)
    return {
        add = function(self, port, proto)
            -- no-op for testing
        end,
    }
end

-- pinfo mock
function create_pinfo(src, dst, src_port, dst_port)
    local p = {
        cols = {
            protocol = "",
            info = "",
        },
        _set_protocol = function(self, val)
            self.cols.protocol = val
            __output.protocol = val
        end,
        _set_info = function(self, val)
            self.cols.info = val
            __output.info = val
        end,
    }
    -- Optional flow info (real Wireshark exposes pinfo.src/dst as Address
    -- objects and pinfo.src_port/dest_port as numbers; the dissector only
    -- uses tostring() on them, so plain strings work here).
    if src ~= nil then p.src = src end
    if dst ~= nil then p.dst = dst end
    if src_port ~= nil then p.src_port = src_port end
    if dst_port ~= nil then p.dst_port = dst_port end
    return p
end

-- Override dofile to handle relative paths in the test environment
local original_dofile = dofile
__test_dir = ""
function dofile(path)
    -- If path contains godot_variant, load from test dir
    if path:match("godot_variant%.lua") then
        return original_dofile(__test_dir .. "godot_variant.lua")
    end
    return original_dofile(path)
end

-- Helper to reset output between tests
function reset_output()
    __output.tree_log = {}
    __output.info = ""
    __output.protocol = ""
end

-- Helper to print tree log
function print_tree_log()
    for _, entry in ipairs(__output.tree_log) do
        local indent = string.rep("  ", entry.depth)
        local val_str = entry.value ~= nil and (" = " .. tostring(entry.value)) or ""
        print(indent .. entry.label .. val_str)
    end
end

-- Helper to find a value in the tree log by label pattern
function find_in_log(pattern)
    for _, entry in ipairs(__output.tree_log) do
        if entry.label:match(pattern) then
            return entry
        end
    end
    return nil
end

-- Export mocks as globals (Wireshark style)
_G.ProtoField = ProtoField
_G.Proto = Proto
_G.base = base
_G.DissectorTable = DissectorTable
_G.TreeItem = TreeItem
_G.TvbRange = TvbRange
_G.create_tvb = create_tvb
_G.create_pinfo = create_pinfo
_G.reset_output = reset_output
_G.print_tree_log = print_tree_log
_G.find_in_log = find_in_log
