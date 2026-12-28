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

## Persistent Container Layout (48-byte Header)

Used for `allowlist.bin` (`"XSAL"`), `overlays.bin` (`"XSOV"`), and `state.bin` (`"XSST"`):

| Offset | Size | Field |
| --- | --- | --- |
| `0` | `4` | `magic` (LE u32) |
| `4` | `4` | `version` (`1`, LE u32) |
| `8` | `4` | `count` (LE u32) |
| `12` | `4` | `payload_len` (LE u32) |
| `16` | `32` | `SHA-256(payload)` |
| `48` | `payload_len` | Encoded records |

Phase 2 SwiftUI Manager App connects as an allowlisted `XNUSU_PROF_MANAGER` client using the same frame format.
