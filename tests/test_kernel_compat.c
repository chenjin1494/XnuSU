/* SPDX-License-Identifier: MIT
 * Cross-side contract test verifying userspace core library matches kernel/xnusu_kernel.inc
 * constants, wire layout sizes, Bloom hash bits, UUID wildcard semantics, and manager path scope.
 */
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Replicate exact kernel Bloom helper check by verifying shared test vectors and source invariants. */
static uint64_t ref_bloom_bit(const char *path) {
    if (!path || path[0] != '/') return 0u;
    uint32_t h = 2166136261u;
    int slashes = 0;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/') {
            slashes++;
            if (slashes >= 3) break;
        }
        h ^= (uint32_t)(unsigned char)*p;
        h *= 16777619u;
    }
    return 1ull << (h & 63u);
}

static bool file_contains(const char *path, const char *needle) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > 4 * 1024 * 1024) { fclose(fp); return false; }
    char *buf = (char *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(fp); return false; }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[n] = '\0';
    bool found = strstr(buf, needle) != NULL;
    free(buf);
    return found;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    const char *inc_path = argv[1];

    /* Wire-size & constant parity checks. */
    assert(XNUSU_MAX_RULES == 64);
    assert(XNUSU_MAX_OVERLAYS == 128);
    assert(XNUSU_MAX_TWEAK_RULES == 64);
    assert(XNUSU_LOG_RING_BYTES == 8192u);
    assert(XNUSU_CMD_GET_DIAG == 13);
    assert(XNUSU_CMD_GET_LOG == 14);
    assert(XNUSU_CMD_SET_LOG == 15);
    assert(XNUSU_CMD_QUEUE_MOD_ACTION == 16);
    assert(XNUSU_CMD_POP_MOD_ACTION == 17);
    assert(XNUSU_CMD_GET_SYNC_STATE == 18);
    assert(XNUSU_CMD_RPC_SUBMIT == 19);
    assert(XNUSU_CMD_RPC_POP == 20);
    assert(XNUSU_CMD_RPC_COMPLETE == 21);
    assert(XNUSU_CMD_RPC_FETCH == 22);
    assert(XNUSU_CMD_BLOB_PUT_CHUNK == 23);
    assert(XNUSU_CMD_BLOB_GET_CHUNK == 24);
    assert(XNUSU_CMD_SET_PORTS == 25);
    assert(XNUSU_CMD_GET_PORTS == 26);
    assert(XNUSU_CMD_SET_HIDE_PROCS == 27);
    assert(XNUSU_CMD_GET_HIDE_PROCS == 28);
    assert(XNUSU_CMD_SET_HIDE_SYSCTL == 29);
    assert(XNUSU_CMD_GET_HIDE_SYSCTL == 30);
    assert(XNUSU_CMD_SET_HWSPOOF == 31);
    assert(XNUSU_CMD_GET_HWSPOOF == 32);
    assert(XNUSU_CMD_SET_ROOTHIDE == 33);
    assert(XNUSU_CMD_GET_ROOTHIDE == 34);
    assert(XNUSU_PROF_NET_EXEMPT == (1u << 7));
    assert(XNUSU_PROF_ALL_MASK == 0xffu);

    /* Ensure kernel inc enforces the hardened invariants we audited. */
    assert(file_contains(inc_path, "xnusu_k_manager_allow_hidden_path(buf)"));
    assert(file_contains(inc_path, "xnusu_k_rel_path_safe(rel)"));
    assert(file_contains(inc_path, "xnusu_k_moddata_config_path(rel)"));
    assert(file_contains(inc_path, "return hidden ? ENOENT : 0; /* Fail closed for stealth paths under memory pressure. */"));
    assert(file_contains(inc_path, "xnusu_k_ovl_bloom_bit(buf)"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_GET_SYNC_STATE"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_QUEUE_MOD_ACTION"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_GET_LOG"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_RPC_SUBMIT"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_BLOB_PUT_CHUNK"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_BLOB_GET_CHUNK"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_SET_PORTS"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_SET_HIDE_PROCS"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_SET_HIDE_SYSCTL"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_SET_HWSPOOF"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_GET_HWSPOOF"));
    assert(file_contains(inc_path, "xnusu_hw_sysctl_override"));
    assert(file_contains(inc_path, "xnusu_hw_iokit_sanitize_prop"));
    assert(file_contains(inc_path, "xnusu_hw_statfs64_override"));
    assert(file_contains(inc_path, "sysctl_unixnu_hw_gpu_profile"));
    assert(file_contains(inc_path, "XNUSU_K_HW_F_CLOCK_SYNC"));
    assert(file_contains(inc_path, "xnusu_hw_pid_should_trap_clock"));
    assert(file_contains(inc_path, "xnusu_hw_note_clock_trap"));
    assert(file_contains(inc_path, "xnusu_hw_clock_on_exec"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_SET_ROOTHIDE"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_GET_ROOTHIDE"));
    assert(file_contains(inc_path, "xnusu_rh_should_hide_mount"));
    assert(file_contains(inc_path, "xnusu_rh_statfs64_override"));
    assert(file_contains(inc_path, "xnusu_rh_sanitize_exec_env"));
    assert(file_contains(inc_path, "xnusu_rh_mask_platform_binary_fast"));
    assert(file_contains(inc_path, "xnusu_rh_mask_platform_binary_dynamic"));
    assert(file_contains(inc_path, "xnusu_rh_strict_proc_deny"));
    assert(file_contains(inc_path, "g_xnusu_stealth_rw"));
    assert(file_contains(inc_path, "XNUSU_K_PROF_NET_EXEMPT"));
    assert(file_contains(inc_path, "xnusu_proc_is_platform_binary"));
    assert(file_contains(inc_path, "g_xnusu_blob_dn.transfer_id == g_xnusu_rpc_done[dslot].transfer_id"));
    assert(file_contains(inc_path, "still_mgr"));
    assert(file_contains(inc_path, "g_xnusu_events[XNUSU_K_EVENT_RING_CAP]"));
    assert(!file_contains(inc_path, "if (!r->require_all && r->has_classes)"));

    /* Bloom bit parity between core/overlay.c and reference kernel formula. */
    assert(xnusu_overlay_bloom_bit("/private/var/tmp/a") == ref_bloom_bit("/private/var/tmp/a"));
    assert(xnusu_overlay_bloom_bit("/etc/hosts") == ref_bloom_bit("/etc/hosts"));
    assert(xnusu_overlay_bloom_bit("/System/Library/CoreServices/SpringBoard.app/SpringBoard") ==
           ref_bloom_bit("/System/Library/CoreServices/SpringBoard.app/SpringBoard"));

    /* Struct sizes fit comfortably within XNUSU_MAX_PAYLOAD (64 KiB). */
    assert(sizeof(xnusu_mod_action_req_t) == 68u);
    assert(sizeof(xnusu_sync_state_resp_t) == 24u);
    assert(sizeof(xnusu_rpc_req_hdr_t) == 144u);
    assert(sizeof(xnusu_rpc_resp_hdr_t) == 24u);
    assert(sizeof(xnusu_blob_put_hdr_t) == 56u);
    assert(sizeof(xnusu_blob_get_req_t) == 16u);
    assert(sizeof(xnusu_blob_get_resp_hdr_t) == 16u);

    puts("XNUSU KERNEL COMPAT CONTRACT TESTS: PASS");
    return 0;
}
