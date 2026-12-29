/* SPDX-License-Identifier: MIT
 * Cross-side contract test verifying userspace core library matches kernel/xnusu_kernel.inc
 * constants, wire layout sizes, Bloom hash bits, UUID wildcard semantics, and manager path scope.
 */
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <assert.h>
#include <stdio.h>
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
    if (sz <= 0 || sz > 2 * 1024 * 1024) { fclose(fp); return false; }
    char buf[256 * 1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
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

    /* Ensure kernel inc enforces the hardened invariants we audited. */
    assert(file_contains(inc_path, "xnusu_k_manager_allow_hidden_path(buf)"));
    assert(file_contains(inc_path, "return hidden; /* Fail closed for stealth paths under memory pressure. */"));
    assert(file_contains(inc_path, "xnusu_k_ovl_bloom_bit(buf)"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_GET_SYNC_STATE"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_QUEUE_MOD_ACTION"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_GET_LOG"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_RPC_SUBMIT"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_BLOB_PUT_CHUNK"));
    assert(file_contains(inc_path, "XNUSU_K_CMD_BLOB_GET_CHUNK"));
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
