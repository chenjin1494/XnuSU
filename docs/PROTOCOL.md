# XnuSU Control Protocol (`org.unixnu.xnusu`)

Transport: `PF_SYSTEM`, `SOCK_DGRAM`, `SYSPROTO_CONTROL`, control name `org.unixnu.xnusu`.

## Frame Format

Every request and response is `[24-byte header][payload_len bytes]`, little-endian:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | `4` | `magic` | `0x58535531` (`"XSU1"`) |
| `4` | `4` | `version` | Protocol version (`1`) |
| `8` | `2` | `cmd` | `xnusu_cmd_t` |
| `10` | `2` | `flags` | `0` on request; `xnusu_err_t` on response |
| `12` | `4` | `seq` | Monotonic caller sequence echoed in response |
| `16` | `4` | `payload_len` | `0 .. 65536` |
| `20` | `4` | `crc32` | IEEE CRC-32 over payload (`0` if empty) |

## Commands

| ID | Name | Caller Gate | Request | Response |
| --- | --- | --- | --- | --- |
| `1` | `XNUSU_CMD_STATUS` | `uid=0` or `MANAGER` | empty | `xnusu_status_resp_t` |
| `2` | `XNUSU_CMD_GRANT_ROOT` | allowlist (`ROOT`) | `xnusu_grant_req_t` | `xnusu_grant_resp_t` |
| `3` | `XNUSU_CMD_REVOKE_ROOT` | active `(pid, pidversion)` | empty | empty |
| `4` | `XNUSU_CMD_SET_ALLOWLIST` | `uid=0` or `MANAGER` | `allowlist.bin` container | empty |
| `5` | `XNUSU_CMD_GET_ALLOWLIST` | `uid=0` or `MANAGER` | empty | `allowlist.bin` container |
| `6` | `XNUSU_CMD_SET_OVERLAYS` | `uid=0` or `MANAGER` | `overlays.bin` container | empty |
| `7` | `XNUSU_CMD_GET_OVERLAYS` | `uid=0` or `MANAGER` | empty | `overlays.bin` container |
| `8` | `XNUSU_CMD_SET_SAFE_MODE` | `uid=0` or `MANAGER` | `xnusu_safe_mode_req_t` | empty |
| `9` | `XNUSU_CMD_MARK_BOOT_COMPLETED` | `uid=0` or `MANAGER` | empty | empty |
| `10` | `XNUSU_CMD_QUERY_INJECT` | `uid=0` or `MANAGER` | empty | `xnusu_inject_resp_t` |
| `11` | `XNUSU_CMD_SET_TWEAK_FILTERS` | `uid=0` or `MANAGER` | `tweaks.bin` container | empty |
| `12` | `XNUSU_CMD_GET_TWEAK_FILTERS` | `uid=0` or `MANAGER` | empty | `tweaks.bin` container |
| `13` | `XNUSU_CMD_GET_DIAG` | `uid=0` or `MANAGER` | empty | diag text (`<= 2048 B`) |
| `14` | `XNUSU_CMD_GET_LOG` | `uid=0` or `MANAGER` | empty | log tail (`<= 8191 B`) |
| `15` | `XNUSU_CMD_SET_LOG` | `uid=0` | log tail (`<= 8191 B`) | empty |
| `16` | `XNUSU_CMD_QUEUE_MOD_ACTION` | `uid=0` or `MANAGER` | `xnusu_mod_action_req_t` | empty |
| `17` | `XNUSU_CMD_POP_MOD_ACTION` | `uid=0` | empty | `xnusu_mod_action_req_t` |
| `18` | `XNUSU_CMD_GET_SYNC_STATE` | `uid=0` or `MANAGER` | empty | `xnusu_sync_state_resp_t` (incl. `pending_rpcs`) |
| `19` | `XNUSU_CMD_RPC_SUBMIT` | `uid=0` or `MANAGER` | `xnusu_rpc_req_hdr_t` (`144 B`) + inline (`<= 48 KiB`) | `xnusu_rpc_resp_hdr_t` (`24 B`, assigned `req_id`) |
| `20` | `XNUSU_CMD_RPC_POP` | `uid=0` | empty | `xnusu_rpc_req_hdr_t` + inline request bytes |
| `21` | `XNUSU_CMD_RPC_COMPLETE` | `uid=0` | `xnusu_rpc_resp_hdr_t` + inline (`<= 48 KiB`) | empty |
| `22` | `XNUSU_CMD_RPC_FETCH` | `uid=0` or owning `MANAGER` | `req_id` (`u32`) | `xnusu_rpc_resp_hdr_t` + inline response bytes |
| `23` | `XNUSU_CMD_BLOB_PUT_CHUNK` | `dir=0`: `uid=0`/`MANAGER`; `dir=1`: `uid=0` | `xnusu_blob_put_hdr_t` (`56 B`) + chunk (`<= 48 KiB`) | empty |
| `24` | `XNUSU_CMD_BLOB_GET_CHUNK` | `dir=0`: `uid=0`; `dir=1`: `uid=0`/owning `MANAGER` | `xnusu_blob_get_req_t` (`16 B`) | `xnusu_blob_get_resp_hdr_t` (`16 B`) + chunk (`<= 48 KiB`) |
| `25` | `XNUSU_CMD_SET_PORTS` | `uid=0` or `MANAGER` | `ports.bin` container (`XSPH`) | empty |
| `26` | `XNUSU_CMD_GET_PORTS` | `uid=0` or `MANAGER` | empty | `ports.bin` container (`XSPH`) |
| `27` | `XNUSU_CMD_SET_HIDE_PROCS` | `uid=0` or `MANAGER` | `hideprocs.bin` container (`XSHP`) | empty |
| `28` | `XNUSU_CMD_GET_HIDE_PROCS` | `uid=0` or `MANAGER` | empty | `hideprocs.bin` container (`XSHP`) |
| `29` | `XNUSU_CMD_SET_HIDE_SYSCTL` | `uid=0` or `MANAGER` | `hidesysctl.bin` container (`XSHS`) | empty |
| `30` | `XNUSU_CMD_GET_HIDE_SYSCTL` | `uid=0` or `MANAGER` | empty | `hidesysctl.bin` container (`XSHS`) |
| `31` | `XNUSU_CMD_SET_HWSPOOF` | `uid=0` or `MANAGER` | `hwspoof.bin` container (`XSHW`) | empty |
| `32` | `XNUSU_CMD_GET_HWSPOOF` | `uid=0` or `MANAGER` | empty | `hwspoof.bin` container (`XSHW`) |
| `33` | `XNUSU_CMD_SET_ROOTHIDE` | `uid=0` or `MANAGER` | `roothide.bin` container (`XSRH`) | empty |
| `34` | `XNUSU_CMD_GET_ROOTHIDE` | `uid=0` or `MANAGER` | empty | `roothide.bin` container (`XSRH`) |

`xnusu_mod_action_t` values: `1 = ENABLE`, `2 = DISABLE`, `3 = REMOVE` (queue capacity `16`).

## RPC Operations (`XNUSU_CMD_RPC_*`, `xnusu_rpc_op_t`)

| Op | Name | Direction / Blob | Description |
| --- | --- | --- | --- |
| `1` | `XNUSU_RPC_MOD_INSTALL` | Upload `dir=0` `.zip` (`<= 16 MiB`) | Validate & install/upgrade `.zip` module |
| `2` | `XNUSU_RPC_RESPRING` | Inline JSON | Send `SIGTERM` to `SpringBoard` |
| `3` | `XNUSU_RPC_REBOOT` | Inline JSON | Trigger device `reboot(RB_AUTOBOOT)` |
| `4` | `XNUSU_RPC_LIST_APPS` | Inline JSON or `dir=1` blob | Scan user apps (`*` wildcard + `CDHash`), `/Applications`, and core services |
| `5` | `XNUSU_RPC_GET_MOD_HEALTH` | Inline JSON | Return `var/run/mod-health.json` (`pending_restart`, `warnings`) |
| `6` | `XNUSU_RPC_DISABLE_ALL_MODS` | Inline JSON | Write `disable` marker in every module directory |
| `7` | `XNUSU_RPC_GET_PROFILES` | Inline JSON (`<= 40 KiB`) | Read `<root>/profiles.json` custom templates |
| `8` | `XNUSU_RPC_SET_PROFILES` | Inline JSON array (`<= 40 KiB`) | Atomically persist `<root>/profiles.json` |
| `9` | `XNUSU_RPC_MOD_ACTION` | `meta=<id>`, optional `\n`-sep args | Run `action` / `action.sh` hook (`15 s` timeout, captured output) |
| `10` | `XNUSU_RPC_MOD_CFG_GET` | `meta=<id>` | Read `<root>/moddata/<id>/config.json` |
| `11` | `XNUSU_RPC_MOD_CFG_SET` | `meta=<id>`, inline JSON object (`<= 40 KiB`) | Atomically write `<root>/moddata/<id>/config.json` |
| `12` | `XNUSU_RPC_EXPORT_BACKUP` | Inline JSON or `dir=1` blob | Export rules, module disabled flags, and custom templates |
| `13` | `XNUSU_RPC_IMPORT_BACKUP` | Inline JSON or `dir=0` blob | Restore rules (preserving existing `manager` rule), disabled flags, and templates |
| `14` | `XNUSU_RPC_EXPORT_BUGREPORT` | Download `dir=1` `.zip` | Export `diag.txt`, `summary.json`, `mod-health.json`, `backup.json`, and `xnusud.log` tail |

Kernel RPC mailbox limits: `q[8]`, `inflight[8]`, `done[8]`, `60 s` TTL sweep, single bounded upload/download blob slots (`<= 16 MiB`, SHA-256 checked when `flags & 1`), `Z_WAITOK` allocations strictly outside `g_xnusu_rw`. Non-root `MANAGER` ownership is bound to `(pid, pidversion)` and download slot ownership is transferred on `RPC_COMPLETE`.

## Persistent Container Layout (48-byte Header)

Used for `allowlist.bin` (`"XSAL"`), `overlays.bin` (`"XSOV"`), `state.bin` (`"XSST"`), `tweaks.bin` (`"XSTF"`), `ports.bin` (`"XSPH"`), `hideprocs.bin` (`"XSHP"`), `hidesysctl.bin` (`"XSHS"`), `hwspoof.bin` (`"XSHW"`), and `roothide.bin` (`"XSRH"`):

- `ports.bin` (`XSPH`, max `64` rules, `80 B`/rec): `enabled(1)`, `proto(1)` (`1=TCP, 2=UDP, 3=BOTH`), `addr_scope(1)` (`0=LOOPBACK, 1=ANY`), `scope(1)` (`0=ALL, 1=THIRD_PARTY, 2=RULE`), `port_start(u16)`, `port_end(u16)`, `target_rule_id(u32)`, `reserved(u32)`, `module_id[64]`.
- `hideprocs.bin` (`XSHP`, max `64` rules, `108 B`/rec): `enabled(1)`, `match_pid(1)`, `scope(1)`, `reserved(1)`, `pid(u32)`, `target_rule_id(u32)`, `comm[32]`, `module_id[64]`.
- `hidesysctl.bin` (`XSHS`, max `64` rules, `136 B`/rec): `enabled(1)`, `is_prefix(1)`, `scope(1)`, `reserved(1)`, `target_rule_id(u32)`, `name[64]`, `module_id[64]`.
- `hwspoof.bin` (`XSHW`, single `1688 B` record): `enabled(1)`, `scope(1)`, `gpu_apple_family(1)`, `gpu_app_count(1)`, `flags(u32)` (`bits 0..9`: `IDENTITY`, `CPU_MEM`, `CACHE`, `ISA`, `DARWIN_VER`, `IOKIT`, `STORAGE_TIER`, `GPU_NAME`, `GPU_FAMILY`, `CLOCK_SYNC`), `target_rule_id(u32)`, `ncpu(u32)`, `perf_cores(u32)`, `eff_cores(u32)`, `cpu_family(u32)`, `cpu_type(u32)`, `cpu_subtype(u32)`, `l1i_cache(u32)`, `l1d_cache(u32)`, `l2_cache(u32)`, `cacheline(u32)`, `isa_mask(u32)` (`bits 0..10` for `hw.optional.arm.FEAT_*`), `memsize_bytes(u64)`, `storage_tier_bytes(u64)`, `hw_machine[32]`, `hw_model[32]`, `hw_targettype[32]`, `os_release[32]`, `os_version[128]`, `os_productversion[32]`, `os_build[32]`, `gpu_name[64]`, `gpu_product[64]`, `gpu_vendor[64]`, `preset_id[32]`, `module_id[64]`, `gpu_family_apps[16][64]`.
- Kernel read-only GPU bridge `sysctl`: `kern.unixnu_hw_gpu_profile` returns `xnusu_hw_gpu_profile_t` (`176 B`: `version=1`, `flags` `bit0=GPU_NAME bit1=GPU_FAMILY_APP_MATCH`, `max_apple_family`, `reserved`, `gpu_name[64]`, `gpu_product[64]`, `gpu_vendor[32]`) for callers in scope, or `ENOENT` when disabled or exempt.
- `roothide.bin` (`XSRH`, single `6352 B` record): `enabled(1)`, `app_mode(1)` (`0=ALL_THIRD_PARTY`, `1=DENYLIST_ONLY`), `app_count(1)` (`0..32`), `custom_path_count(1)` (`0..32`), `flags(u32)` (`bits 0..6`: `HIDE_PATHS`, `HIDE_MOUNTS`, `SSV_SNAPSHOT`, `CLEAN_ENVIRON`, `LS_GUARD`, `HIDE_HOSTS`, `STRICT_PROC`), `generation(u32)`, `reserved(u32)`, `ssv_snapshot_from[128]`, `module_id[64]`, `app_list[32][64]`, `custom_paths[32][128]`.

Capability bitmask: `XNUSU_PROF_NET_EXEMPT` = `1 << 7` (`XNUSU_PROF_ALL_MASK = 0xff`). `XNUSU_PROF_PLATFORM_BIN` (`1 << 5`) is restricted to `XNUSU_MATCH_CDHASH` rules.

| Offset | Size | Field |
| --- | --- | --- |
| `0` | `4` | `magic` (LE u32) |
| `4` | `4` | `version` (`1`, LE u32) |
| `8` | `4` | `count` (LE u32) |
| `12` | `4` | `payload_len` (LE u32) |
| `16` | `32` | `SHA-256(payload)` |
| `48` | `payload_len` | Encoded records |

The SwiftUI Manager App (`manager/`, `org.unixnu.xnusu.manager`) connects as an allowlisted `XNUSU_PROF_MANAGER` (`0x40`) client using the same frame format. For module authoring, see [MODULE_DEV.md](MODULE_DEV.md).
