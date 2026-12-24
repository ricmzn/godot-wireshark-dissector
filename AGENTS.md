# AGENTS.md

Instructions for AI agents working on this project.

## Start Here

**Read `README.md` first** for the project overview, what the dissector
parses, installation, usage, file layout, and limitations. This file does not
repeat that information — it only covers agent-specific concerns: where to
find protocol reference material, how to test changes, and pitfalls learned
during development.

## Reference Source: Godot Engine Source

**Always use the Godot engine source code as the authoritative protocol
reference.** Do not guess packet formats — verify against the source.

Clone the Godot repository (branch `4.8`) to a location of your choosing
outside this project directory, shallow clone is sufficient:

```bash
gh repo clone godotengine/godot <your-choice-of-path> -- --depth 1 --branch 4.8
```

If a Godot clone already exists on this machine, prefer using it over
re-cloning. Check common locations or ask the user.

Key files to consult when modifying the dissector (paths below are relative
to the Godot repository root; see README.md "Protocol Reference" for the
high-level list):

| Protocol Area | Godot Source File (relative to repo root) |
|---|---|
| ENet packet structures | `thirdparty/enet/enet/protocol.h` |
| ENet command sizes | `thirdparty/enet/protocol.c` (search `commandSizes`) |
| SceneMultiplayer command enum | `modules/multiplayer/scene_multiplayer.h` (search `NetworkCommands`) |
| Packet dispatch logic | `modules/multiplayer/scene_multiplayer.cpp` (search `_process_packet`) |
| RPC packet format | `modules/multiplayer/scene_rpc_interface.cpp` (search `_send_rpc`, `process_rpc`) |
| RPC compression flags | `modules/multiplayer/scene_rpc_interface.h` (search `NetworkNodeIdCompression`) |
| SPAWN/DESPAWN format | `modules/multiplayer/scene_replication_interface.cpp` (search `_make_spawn_packet`, `on_spawn_receive`) |
| SYNC/delta format | `modules/multiplayer/scene_replication_interface.cpp` (search `_send_sync`, `_send_delta`, `on_sync_receive`) |
| SIMPLIFY/CONFIRM_PATH | `modules/multiplayer/scene_cache_interface.cpp` (search `process_simplify_path`) |
| Variant type enum | `core/variant/variant.h` (search `enum Type`) |
| Variant binary encoding | `core/io/marshalls.cpp` (search `decode_variant`) |
| Variant header flags | `core/io/marshalls.cpp` (search `HEADER_DATA_FLAG`) |
| Compressed variant format | `scene/main/multiplayer_api.cpp` (search `encode_and_compress_variant`) |
| Container type encoding | `core/io/marshalls.cpp` (search `_decode_container_type`) |
| NODE_PATH format | `core/io/marshalls.cpp` (search `Variant::NODE_PATH`) |
| Spawner INVALID_ID | `modules/multiplayer/multiplayer_spawner.h` (search `INVALID_ID`) |

### Protocol Facts Worth Knowing

These are implementation details discovered during development that are not
obvious from reading the source. They supplement (not repeat) the protocol
documentation in README.md.

- **Endianness**: ENet headers use big-endian (network order). Godot Variant
  payloads use little-endian. The dissector has `read_be16`/`read_be32` and
  `read_le16`/`read_le32` helpers — use the right one.
- **SceneMultiplayer command byte**: bits 0-2 = command type, bits 4-7 = flags
  (meaning varies per command). Extract with `cmd_byte % 8` for the command.
- **RPC command byte**: bits 4-5 = node ID compression, bit 6 = name ID
  compression, bit 7 = byte_only/no_args.
- **Compressed variants**: BOOL and INT use a single meta byte (type in bits
  0-5, encoding mode in bits 6-7). All other types use the full 4-byte
  marshalled header where byte 0 = type, byte 1 = unused, bytes 2-3 = flags
  (LE uint16). `HEADER_DATA_FLAG_64` is bit 0 of that flags uint16.
- **DICTIONARY/ARRAY**: container type data (variable length, kind encoded in
  header flags) comes BEFORE the element count. Do not assume fixed offsets.
- **NODE_PATH**: starts with `namecount | 0x80000000`, then `subnamecount`,
  `np_flags`, then N length-prefixed strings. Not a simple string.
- **RPC path-based nodes**: `node_id = 0x80000000 | path_offset` where
  `path_offset` is relative to the SceneMultiplayer packet start (not the
  ENet buffer start). The path is a null-terminated C string at that offset.
- **Packed vector arrays**: element size depends on `HEADER_DATA_FLAG_64`
  (doubles in 64-bit builds). COLOR arrays are always 16 bytes/element.
- **OBJECT variants**: `HEADER_DATA_FLAG_OBJECT_AS_ID` shares bit 16 with
  `HEADER_DATA_FLAG_64`. When set (the multiplayer default), the object is
  just an 8-byte ObjectID. When clear, it's a full object: class name string +
  property count + (name string + full-format Variant) per property. Full
  object sizes ARE determinable without parsing contents — all variant types
  are skippable in the full marshalling format (see `skip_full_variant` in
  `godot_variant.lua`).
- **CALLABLE is not serializable**: the encode case body is empty (writes
  nothing beyond the 4-byte header), decode returns an empty `Callable()`.
  Always 4 bytes total.
- **SIGNAL is serializable**: name string + 8-byte ObjectID after the header.
- **Full vs compressed variant formats**: RPC args use the compressed format
  (BOOL/INT use a single meta byte). Property values inside full objects use
  the full marshalling format (every type has a 4-byte header, BOOL is 4+4
  bytes, INT is 4+4 or 4+8). The dissector has separate code paths for each
  (`variant_module.decode` for compressed, `skip_full_variant` for full).

## Running Tests

See README.md "Running the Tests" for the basic command. This section covers
agent-specific test infrastructure details.

### Test Architecture

- **`test_mock_wireshark.lua`** — Mock Wireshark Lua API (`Proto`,
  `ProtoField`, `TreeItem`, `Tvb`, `TvbRange` with `:tvb()` support,
  `DissectorTable`). Captures all tree additions into `__output.tree_log`
  for assertion.
- **`run_tests.py`** — Python test runner. Contains packet builder functions
  that construct test packets byte-by-byte matching the Godot source
  structures, feeds them through the dissector via `lupa`, and validates the
  captured tree output.

### Adding a New Test

1. Add a packet builder function in `run_tests.py` (see existing builders
   like `build_scene_rpc`, `encode_compressed_int` for patterns).
2. Add a test case in `main()` using `runner.run_packet(name, packet, validations)`
   where `validations` is a list of `(substring, expected_value_or_None)` tuples
   matched against tree item labels.
3. Run `python3 run_tests.py` and verify the new test passes.

### Syntax Check Only

```bash
python3 -c "
import lupa
lua = lupa.LuaRuntime(unpack_returned_tuples=True)
for fname in ['godot_variant.lua', 'godot_enet_dissector.lua']:
    with open(fname) as f:
        source = f.read()
    check = lua.eval('function(src) local f, err = load(src); if f then return \"OK\" else return err end end')
    print(f'{fname}: {check(source)}')
"
```

## Making Changes

1. **Read the Godot source first** for any protocol format you are touching.
   The source files listed above are the authoritative reference.
2. **Make the change** in `godot_enet_dissector.lua` or `godot_variant.lua`.
3. **Add or update tests** in `run_tests.py` to cover the change.
4. **Run the full test suite** — all tests must pass.
5. **Run the syntax check** on both Lua files.
6. **Update documentation** (see below) — never leave docs stale.

## Keeping Documentation Up to Date

Documentation must be updated in the same commit as any code change that
affects it. Stale docs are worse than no docs — they mislead users and
future agents.

### Division of Labor Between Docs

- **`README.md`** is the single source of truth for: project overview, what
  the dissector parses, installation, usage, display filters, file layout,
  limitations, and how to run tests. Do not duplicate this content elsewhere.
- **`AGENTS.md`** (this file) is the single source of truth for: Godot
  reference paths, protocol implementation facts, test architecture,
  development workflow, and pitfalls. Do not duplicate README content here.

When adding information, put it in the correct file. When updating existing
information, check both files to see which one owns it.

### When to update `README.md`

- **New protocol commands or variant types supported** → update the Overview
  tables and feature lists.
- **New display filter fields** → add them to the Display Filter Examples.
- **Changes to installation steps or file layout** → update Installation and
  the Files table.
- **New limitations or removed limitations** → update the Limitations section.
  For example, when NODE_PATH parsing was implemented, the old "simplified
  string representation" limitation had to be removed.
- **Test count changes** → update the expected test output
  (`RESULTS: N passed, 0 failed`).

### When to update `AGENTS.md` (this file)

- **New protocol facts discovered** during implementation → add them to the
  Protocol Facts section so the next agent doesn't have to rediscover them.
- **New Godot source files consulted** → add them to the reference table.
- **New common pitfalls encountered** → add them to the Common Pitfalls
  section.
- **Changes to the test architecture or how to run tests** → update the
  Running Tests section.

### When to update inline comments

- Comments in `godot_enet_dissector.lua` and `godot_variant.lua` that describe
  packet formats must match the actual code. If you change a parsing offset
  or bit extraction, update the adjacent comment explaining the format.
- Reference the Godot source file and function name in comments (e.g.
  `-- from marshalls.cpp decode_variant`) so future agents can verify.

## Common Pitfalls

- **Bit extraction**: Lua has no bitwise operators in 5.1/5.2 (Wireshark uses
  Lua 5.2+). Use modulo and division: `math.floor((byte % 64) / 16)` extracts
  bits 4-5. Always verify bit math with the test suite.
- **`buf:len()` bounds**: When parsing a sub-packet, use a bounded sub-Tvb
  (`buf:range(offset, len):tvb()`) so parsing cannot read into adjacent data.
- **Lua number precision**: Integers beyond 2^53 lose precision. This affects
  64-bit INT and RID variant display.
- **The mock is not Wireshark**: The mock's `TvbRange:string()` strips null
  bytes; real Wireshark may not. The mock's `le_float`/`le_double` are pure
  Lua implementations. Test failures may be mock artifacts — verify against
  the Godot source before changing the dissector.
- **No hardcoded ports**: Godot has no default port — each project chooses
  its own. The dissector uses a heuristic for auto-detection and a
  preferences-based port list (`godot_enet.prefs.ports`). Do not add
  hardcoded port registrations.
