/* SPDX-License-Identifier: MIT
 * Host unit tests for XnuSU portable C11 core (compiled with ASan + UBSan).
 */
#include "xnusu/core.h"
#include "xnusu/paths.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void make_cdhash_rule(
    xnusu_allow_rule_t *r,
    uint32_t id,
    const char *path,
    uint8_t fill_byte,
    uint32_t profile) {
    memset(r, 0, sizeof(*r));
    r->rule_id = id;
    r->enabled = 1;
    r->match_mode = XNUSU_MATCH_CDHASH;
    r->profile = profile;
    memset(r->cdhash, fill_byte, XNUSU_CDHASH_LEN);
    snprintf(r->exec_path, sizeof(r->exec_path), "%s", path);
}

static void make_caller(
    xnusu_caller_id_t *c,
    uint32_t pid,
    uint32_t pidver,
    const char *path,
    uint8_t fill_byte,
    const char *sid,
    const char *team) {
    memset(c, 0, sizeof(*c));
    c->pid = pid;
    c->pidversion = pidver;
    c->uid = 501;
    c->gid = 501;
    c->has_cdhash = 1;
    memset(c->cdhash, fill_byte, XNUSU_CDHASH_LEN);
    snprintf(c->exec_path, sizeof(c->exec_path), "%s", path);
    if (sid) snprintf(c->signing_id, sizeof(c->signing_id), "%s", sid);
    if (team) snprintf(c->team_id, sizeof(c->team_id), "%s", team);
}

static void test_sha256_and_protocol(void) {
    /* FIPS 180-4 test vector for "abc". */
    const uint8_t msg[] = { 'a', 'b', 'c' };
    uint8_t digest[32];
    char hex[65];
    xnusu_sha256_bytes(msg, sizeof(msg), digest);
    xnusu_bytes_to_hex(digest, 32, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    uint8_t raw[XNUSU_HDR_BYTES];
    const uint8_t payload[] = "hello-kctl";
    xnusu_msg_hdr_t h = {
        .magic = XNUSU_PROTO_MAGIC,
        .version = XNUSU_PROTO_VERSION,
        .cmd = XNUSU_CMD_STATUS,
        .flags = 0,
        .seq = 42,
        .payload_len = (uint32_t)(sizeof(payload) - 1),
        .crc32 = xnusu_crc32(payload, sizeof(payload) - 1),
    };
    xnusu_encode_hdr(raw, &h);
    xnusu_msg_hdr_t d;
    assert(xnusu_decode_hdr(raw, &d) == XNUSU_ERR_OK);
    assert(xnusu_validate_hdr_and_payload(&d, payload, sizeof(payload) - 1) == XNUSU_ERR_OK);

    /* Corrupt CRC must fail validation. */
    d.crc32 ^= 1u;
    assert(xnusu_validate_hdr_and_payload(&d, payload, sizeof(payload) - 1) == XNUSU_ERR_INVALID);
    /* Version mismatch must report BAD_VERSION. */
    h.version = 99;
    assert(xnusu_validate_hdr_and_payload(&h, payload, sizeof(payload) - 1) == XNUSU_ERR_BAD_VERSION);
}

static void test_path_validation(void) {
    assert(xnusu_path_is_canonical_abs("/"));
    assert(xnusu_path_is_canonical_abs("/private/var/tmp/a"));
    assert(!xnusu_path_is_canonical_abs("relative/path"));
    assert(!xnusu_path_is_canonical_abs("/a/../b"));
    assert(!xnusu_path_is_canonical_abs("/a/./b"));
    assert(!xnusu_path_is_canonical_abs("/a//b"));
    assert(!xnusu_path_is_canonical_abs("/a/b/"));
    assert(!xnusu_path_is_canonical_abs(""));
}

static void test_policy_and_sessions(void) {
    xnusu_policy_table_t tbl;
    xnusu_session_table_t st;
    xnusu_policy_init(&tbl);
    xnusu_sessions_init(&st);

    const char *app = "/private/var/containers/Bundle/Application/UUID/Tool.app/Tool";
    xnusu_allow_rule_t r_sid;
    memset(&r_sid, 0, sizeof(r_sid));
    r_sid.rule_id = 10;
    r_sid.enabled = 1;
    r_sid.match_mode = XNUSU_MATCH_SIGNING_ID;
    r_sid.profile = XNUSU_PROF_ROOT;
    snprintf(r_sid.exec_path, sizeof(r_sid.exec_path), "%s", app);
    snprintf(r_sid.signing_id, sizeof(r_sid.signing_id), "com.example.tool");
    assert(xnusu_policy_upsert_rule(&tbl, &r_sid) == XNUSU_ERR_OK);

    xnusu_allow_rule_t r_cdh;
    make_cdhash_rule(&r_cdh, 20, app, 0xaa,
                     XNUSU_PROF_ROOT | XNUSU_PROF_MODULE_VIEW | XNUSU_PROF_TWEAK_INJECT);
    assert(xnusu_policy_upsert_rule(&tbl, &r_cdh) == XNUSU_ERR_OK);

    /* Strict CDHash match beats Signing ID fallback. */
    xnusu_caller_id_t c_ok, c_wrong, c_shared_uid;
    make_caller(&c_ok, 100, 1, app, 0xaa, "com.example.tool", "TEAM1");
    const xnusu_allow_rule_t *m = xnusu_policy_match_caller(&tbl, &c_ok);
    assert(m && m->rule_id == 20);

    /* Same uid=501 but different app path must be denied (no Android-style UID bleed). */
    make_caller(&c_shared_uid, 101, 1,
                "/private/var/containers/Bundle/Application/OTHER/EnvCheck.app/EnvCheck",
                0xaa, "com.example.envcheck", "TEAM1");
    assert(xnusu_policy_match_caller(&tbl, &c_shared_uid) == NULL);

    /* Authorize root only grants intersection with requested profile. */
    uint32_t granted = 0;
    assert(xnusu_policy_authorize_root(&tbl, &st, &c_ok,
           XNUSU_PROF_ROOT | XNUSU_PROF_NO_SANDBOX, false, NULL, &granted) == XNUSU_ERR_OK);
    assert(granted == XNUSU_PROF_ROOT);
    assert(xnusu_session_check_capability(&st, 100, 1, XNUSU_PROF_ROOT));
    assert(!xnusu_session_check_capability(&st, 100, 1, XNUSU_PROF_NO_SANDBOX));
    /* PID reuse with different pidversion must fail session lookup & revoke. */
    assert(xnusu_session_find(&st, 100, 2) == NULL);
    assert(xnusu_session_revoke(&st, 100, 2) == XNUSU_ERR_STALE_SESSION);
    assert(xnusu_session_revoke(&st, 100, 1) == XNUSU_ERR_OK);
    assert(xnusu_session_count_active(&st) == 0);

    /* Safe mode strips module view and tweak inject even for matching rule. */
    assert(xnusu_policy_authorize_root(&tbl, &st, &c_ok,
           XNUSU_PROF_ALL_MASK, true, NULL, &granted) == XNUSU_ERR_OK);
    assert(granted == XNUSU_PROF_ROOT);

    /* Default zero-injection invariant. */
    uint32_t rid = 0, prof = 0;
    assert(!xnusu_policy_should_inject_loader(&tbl, &c_ok, false, false, &rid, &prof));
    assert(!xnusu_policy_should_inject_loader(&tbl, &c_ok, true, true, &rid, &prof));
    assert(!xnusu_policy_should_inject_loader(&tbl, &c_shared_uid, false, true, &rid, &prof));
    assert(xnusu_policy_should_inject_loader(&tbl, &c_ok, false, true, &rid, &prof));
    assert(rid == 20 && (prof & XNUSU_PROF_TWEAK_INJECT) != 0);

    /* Fallback Signing ID rule matches when CDHash differs. */
    make_caller(&c_wrong, 102, 1, app, 0xbb, "com.example.tool", "TEAM1");
    m = xnusu_policy_match_caller(&tbl, &c_wrong);
    assert(m && m->rule_id == 10);

    assert(xnusu_policy_remove_rule(&tbl, 20) == XNUSU_ERR_OK);
    assert(xnusu_policy_remove_rule(&tbl, 20) == XNUSU_ERR_NOT_FOUND);
}

static void test_overlay(void) {
    xnusu_overlay_table_t ov;
    xnusu_overlay_init(&ov);

    /* Reject backing path outside XNUSU_ROOT/modules/ and reject overlaying XNUSU_ROOT itself. */
    xnusu_overlay_rule_t bad;
    memset(&bad, 0, sizeof(bad));
    bad.enabled = 1;
    bad.scope = XNUSU_SCOPE_ALL_ALLOWED;
    snprintf(bad.module_id, sizeof(bad.module_id), "bad-mod");
    snprintf(bad.virtual_path, sizeof(bad.virtual_path), "/etc/hosts");
    snprintf(bad.real_path, sizeof(bad.real_path), "/tmp/evil");
    assert(xnusu_overlay_add_rule(&ov, &bad) == XNUSU_ERR_INVALID);

    snprintf(bad.virtual_path, sizeof(bad.virtual_path), "%s/state.bin", XNUSU_ROOT);
    snprintf(bad.real_path, sizeof(bad.real_path), "%s/modules/bad-mod/overlay/x", XNUSU_ROOT);
    assert(xnusu_overlay_add_rule(&ov, &bad) == XNUSU_ERR_INVALID);

    /* Valid directory overlay + higher-priority whiteout. */
    xnusu_overlay_rule_t dir_r;
    memset(&dir_r, 0, sizeof(dir_r));
    dir_r.enabled = 1;
    dir_r.is_dir = 1;
    dir_r.scope = XNUSU_SCOPE_MATCHED_RULE;
    dir_r.target_rule_id = 7;
    dir_r.priority = 10;
    snprintf(dir_r.module_id, sizeof(dir_r.module_id), "mod-a");
    snprintf(dir_r.virtual_path, sizeof(dir_r.virtual_path), "/private/var/tmp/demo");
    snprintf(dir_r.real_path, sizeof(dir_r.real_path), "%s/modules/mod-a/overlay/private/var/tmp/demo", XNUSU_ROOT);
    assert(xnusu_overlay_add_rule(&ov, &dir_r) == XNUSU_ERR_OK);

    xnusu_overlay_rule_t wo;
    memset(&wo, 0, sizeof(wo));
    wo.enabled = 1;
    wo.is_whiteout = 1;
    wo.scope = XNUSU_SCOPE_MATCHED_RULE;
    wo.target_rule_id = 7;
    wo.priority = 20;
    snprintf(wo.module_id, sizeof(wo.module_id), "mod-b");
    snprintf(wo.virtual_path, sizeof(wo.virtual_path), "/private/var/tmp/demo/secret");
    assert(xnusu_overlay_add_rule(&ov, &wo) == XNUSU_ERR_OK);

    char out_path[XNUSU_PATH_MAX];
    bool is_wo = false;
    /* Unauthorized rule_id or missing MODULE_VIEW gets zero visibility. */
    assert(!xnusu_overlay_lookup(&ov, "/private/var/tmp/demo/a.txt", 9, XNUSU_PROF_MODULE_VIEW, false, false, out_path, &is_wo));
    assert(!xnusu_overlay_lookup(&ov, "/private/var/tmp/demo/a.txt", 7, XNUSU_PROF_ROOT, false, false, out_path, &is_wo));
    assert(!xnusu_overlay_lookup(&ov, "/private/var/tmp/demo/a.txt", 7, XNUSU_PROF_MODULE_VIEW, false, true, out_path, &is_wo));

    assert(xnusu_overlay_lookup(&ov, "/private/var/tmp/demo/a.txt", 7, XNUSU_PROF_MODULE_VIEW, false, false, out_path, &is_wo));
    assert(!is_wo);
    assert(strstr(out_path, "/modules/mod-a/overlay/private/var/tmp/demo/a.txt") != NULL);

    assert(xnusu_overlay_lookup(&ov, "/private/var/tmp/demo/secret", 7, XNUSU_PROF_MODULE_VIEW, false, false, out_path, &is_wo));
    assert(is_wo);

    assert(xnusu_overlay_is_hidden_path(XNUSU_ROOT "/allowlist.bin"));
    assert(!xnusu_overlay_is_hidden_path("/private/var/db/other"));
    assert(xnusu_overlay_remove_module(&ov, "mod-a") == XNUSU_ERR_OK);
    assert(ov.rule_count == 1);
}

static void test_module_and_recovery(void) {
    assert(xnusu_module_id_valid("hello-xnusu_1.0"));
    assert(!xnusu_module_id_valid("../escape"));
    assert(!xnusu_module_id_valid("a/b"));
    assert(!xnusu_module_id_valid(""));

    const char *prop =
        "# comment\n"
        "id=demo-mod\n"
        "name=Demo Module\n"
        "version=1.2.0\n"
        "versionCode=12\n"
        "author=operator\n"
        "description=Test module\n";
    xnusu_module_meta_t meta;
    assert(xnusu_module_parse_prop(prop, strlen(prop), &meta) == XNUSU_ERR_OK);
    assert(strcmp(meta.id, "demo-mod") == 0 && meta.version_code == 12);
    assert(xnusu_module_is_active(&meta, false));
    assert(!xnusu_module_is_active(&meta, true));
    xnusu_module_plan_flags(&meta, true, false, false);
    assert(!xnusu_module_is_active(&meta, false));

    const char *plist =
        "<plist><dict><key>Filter</key><dict>"
        "<key>Bundles</key><array><string>com.apple.springboard</string></array>"
        "<key>Executables</key><array><string>SpringBoard</string></array>"
        "<key>Mode</key><string>All</string>"
        "</dict></dict></plist>";
    xnusu_tweak_filter_t f;
    assert(xnusu_tweak_filter_parse_simple(plist, strlen(plist), &f) == XNUSU_ERR_OK);
    assert(f.require_all == 1);
    assert(xnusu_tweak_filter_matches(&f, "com.apple.springboard", "SpringBoard"));
    assert(!xnusu_tweak_filter_matches(&f, "com.apple.springboard", "Other"));

    /* Auto Safe Mode on 2 consecutive incomplete boots. */
    xnusu_recovery_state_t rs;
    xnusu_recovery_init(&rs);
    xnusu_recovery_begin_boot(&rs, false, false);
    assert(rs.boot_attempts == 1 && xnusu_recovery_modules_allowed(&rs));
    xnusu_recovery_mark_boot_completed(&rs);
    assert(rs.boot_attempts == 0 && rs.last_boot_completed_seq == 1);
    xnusu_recovery_begin_boot(&rs, false, false);
    assert(rs.boot_attempts == 1 && rs.safe_mode_active == 0);
    xnusu_recovery_begin_boot(&rs, false, false);
    assert(rs.boot_attempts == 2 && rs.safe_mode_active == 1);
    assert(rs.safe_mode_reason == XNUSU_SAFE_BOOT_LOOP);
    assert(!xnusu_recovery_modules_allowed(&rs));
    xnusu_recovery_set_manual_safe_mode(&rs, false, XNUSU_SAFE_NONE);
    assert(xnusu_recovery_modules_allowed(&rs) && rs.boot_attempts == 0);
}

static void test_config_roundtrip_and_tamper(void) {
    xnusu_policy_table_t pt, pt2;
    xnusu_policy_init(&pt);
    xnusu_allow_rule_t r;
    make_cdhash_rule(&r, 1, "/private/var/containers/Bundle/Application/X/A.app/A", 0x5a, XNUSU_PROF_DEFAULT_ROOT);
    assert(xnusu_policy_upsert_rule(&pt, &r) == XNUSU_ERR_OK);

    uint8_t *buf = NULL;
    size_t len = 0;
    assert(xnusu_encode_allowlist(&pt, &buf, &len) == XNUSU_ERR_OK);
    assert(xnusu_decode_allowlist(buf, len, &pt2) == XNUSU_ERR_OK);
    assert(pt2.rule_count == 1 && pt2.rules[0].rule_id == 1);
    buf[len - 1] ^= 0x01u;
    assert(xnusu_decode_allowlist(buf, len, &pt2) == XNUSU_ERR_INVALID);
    free(buf);

    xnusu_overlay_table_t ov, ov2;
    xnusu_overlay_init(&ov);
    xnusu_overlay_rule_t o;
    memset(&o, 0, sizeof(o));
    o.enabled = 1;
    o.scope = XNUSU_SCOPE_ALL_ALLOWED;
    snprintf(o.module_id, sizeof(o.module_id), "m1");
    snprintf(o.virtual_path, sizeof(o.virtual_path), "/etc/demo.conf");
    snprintf(o.real_path, sizeof(o.real_path), "%s/modules/m1/overlay/etc/demo.conf", XNUSU_ROOT);
    assert(xnusu_overlay_add_rule(&ov, &o) == XNUSU_ERR_OK);
    assert(xnusu_encode_overlays(&ov, &buf, &len) == XNUSU_ERR_OK);
    assert(xnusu_decode_overlays(buf, len, &ov2) == XNUSU_ERR_OK);
    assert(ov2.rule_count == 1 && strcmp(ov2.rules[0].virtual_path, "/etc/demo.conf") == 0);
    buf[0] ^= 0xffu;
    assert(xnusu_decode_overlays(buf, len, &ov2) == XNUSU_ERR_INVALID);
    free(buf);

    xnusu_recovery_state_t rs, rs2;
    xnusu_recovery_init(&rs);
    rs.boot_attempts = 1;
    assert(xnusu_encode_recovery_state(&rs, &buf, &len) == XNUSU_ERR_OK);
    assert(xnusu_decode_recovery_state(buf, len, &rs2) == XNUSU_ERR_OK);
    assert(rs2.boot_attempts == 1);
    buf[XNUSU_FILE_HDR_BYTES] ^= 0x80u;
    assert(xnusu_decode_recovery_state(buf, len, &rs2) == XNUSU_ERR_INVALID);
    free(buf);

    /* Tweak filter table (XSTF) roundtrip, tamper rejection, OR/All/Classes matching, and empty zero-inject. */
    xnusu_tweak_table_t tt, tt2;
    xnusu_tweak_init(&tt);
    assert(!xnusu_tweak_table_matches(&tt, "com.apple.springboard", "SpringBoard"));

    xnusu_tweak_filter_t tf;
    memset(&tf, 0, sizeof(tf));
    tf.require_all = 1;
    tf.bundle_count = 1;
    tf.exec_count = 1;
    snprintf(tf.bundles[0], sizeof(tf.bundles[0]), "com.apple.springboard");
    snprintf(tf.execs[0], sizeof(tf.execs[0]), "SpringBoard");
    assert(xnusu_tweak_add_from_filter(&tt, "demo-mod", &tf) == XNUSU_ERR_OK);
    assert(xnusu_tweak_table_matches(&tt, "com.apple.springboard", "SpringBoard"));
    assert(!xnusu_tweak_table_matches(&tt, "com.apple.springboard", "Other"));
    assert(!xnusu_tweak_table_matches(&tt, "com.other.app", "SpringBoard"));

    assert(xnusu_encode_tweaks(&tt, &buf, &len) == XNUSU_ERR_OK);
    assert(xnusu_decode_tweaks(buf, len, &tt2) == XNUSU_ERR_OK);
    assert(tt2.rule_count == 1 && tt2.rules[0].require_all == 1);
    assert(xnusu_tweak_table_matches(&tt2, "com.apple.springboard", "SpringBoard"));
    buf[len - 1] ^= 0x04u;
    assert(xnusu_decode_tweaks(buf, len, &tt2) == XNUSU_ERR_INVALID);
    free(buf);

    /* OR-mode splitting (>4 exec entries -> multiple compact records). */
    xnusu_tweak_init(&tt);
    memset(&tf, 0, sizeof(tf));
    tf.exec_count = 5;
    for (uint32_t i = 0; i < 5; i++) snprintf(tf.execs[i], sizeof(tf.execs[i]), "proc%u", i);
    assert(xnusu_tweak_add_from_filter(&tt, "split-mod", &tf) == XNUSU_ERR_OK);
    assert(tt.rule_count == 2);
    assert(xnusu_tweak_table_matches(&tt, "", "proc4"));
    assert(!xnusu_tweak_table_matches(&tt, "", "proc9"));

    /* Classes-only filter falls back conservatively. */
    xnusu_tweak_init(&tt);
    const char *cls_plist = "<plist><dict><key>Filter</key><dict><key>Classes</key><array><string>NSObject</string></array></dict></dict></plist>";
    assert(xnusu_tweak_filter_parse_simple(cls_plist, strlen(cls_plist), &tf) == XNUSU_ERR_OK);
    assert(tf.has_classes == 1 && xnusu_tweak_add_from_filter(&tt, "cls-mod", &tf) == XNUSU_ERR_OK);
    assert(xnusu_tweak_table_matches(&tt, "any.bundle", "any_exec"));

    /* Regression #1: OR + Classes MUST NOT degrade into match-all when Bundles/Executables exist. */
    xnusu_tweak_init(&tt);
    const char *or_cls_plist =
        "<!-- <key>Bundles</key><array><string>com.evil.comment</string></array> -->"
        "<plist><dict>"
        "<key>Other</key><dict><key>Bundles</key><array><string>com.wrong.scope</string></array></dict>"
        "<key>Filter</key><dict>"
        "<key>Bundles</key><array><string>com.apple.springboard</string></array>"
        "<key>Classes</key><array><string>UIView</string></array>"
        "</dict></dict></plist>";
    assert(xnusu_tweak_filter_parse_simple(or_cls_plist, strlen(or_cls_plist), &tf) == XNUSU_ERR_OK);
    assert(tf.bundle_count == 1 && strcmp(tf.bundles[0], "com.apple.springboard") == 0);
    assert(xnusu_tweak_add_from_filter(&tt, "sb-cls", &tf) == XNUSU_ERR_OK);
    assert(xnusu_tweak_table_matches(&tt, "com.apple.springboard", "SpringBoard"));
    assert(!xnusu_tweak_table_matches(&tt, "com.unrelated.app", "OtherApp"));

    /* Regression #9: Container UUID wildcard strictly requires CDHash mode & single segment. */
    const char *wc = "/private/var/containers/Bundle/Application/*/XnuSUManager.app/XnuSUManager";
    assert(xnusu_rule_exec_path_valid(wc, XNUSU_MATCH_CDHASH));
    assert(!xnusu_rule_exec_path_valid(wc, XNUSU_MATCH_SIGNING_ID));
    assert(!xnusu_rule_exec_path_valid("/private/var/containers/Bundle/Application/*/*/App", XNUSU_MATCH_CDHASH));
    assert(!xnusu_rule_exec_path_valid("/private/var/containers/Bundle/Application/*/../evil", XNUSU_MATCH_CDHASH));
    assert(xnusu_path_matches_rule_exec(wc, "/private/var/containers/Bundle/Application/AAA-111/XnuSUManager.app/XnuSUManager", XNUSU_MATCH_CDHASH));
    assert(!xnusu_path_matches_rule_exec(wc, "/private/var/containers/Bundle/Application/AAA/BBB/XnuSUManager.app/XnuSUManager", XNUSU_MATCH_CDHASH));

    /* Regression #3: Overlay Bloom bitmask matches registered prefixes. */
    xnusu_overlay_table_t ovb;
    xnusu_overlay_init(&ovb);
    xnusu_overlay_rule_t obr;
    memset(&obr, 0, sizeof(obr));
    obr.enabled = 1;
    obr.scope = XNUSU_SCOPE_ALL_ALLOWED;
    snprintf(obr.module_id, sizeof(obr.module_id), "bloom");
    snprintf(obr.virtual_path, sizeof(obr.virtual_path), "/private/var/tmp/xnusu-hello.txt");
    snprintf(obr.real_path, sizeof(obr.real_path), "%s/modules/bloom/overlay/private/var/tmp/xnusu-hello.txt", XNUSU_ROOT);
    assert(xnusu_overlay_add_rule(&ovb, &obr) == XNUSU_ERR_OK);
    uint64_t bmask = xnusu_overlay_bloom_build(&ovb);
    assert((bmask & xnusu_overlay_bloom_bit("/private/var/tmp/xnusu-hello.txt")) != 0);
}

typedef struct {
    size_t files;
    size_t matched;
} zip_test_ctx_t;

static int zip_test_cb(const xnusu_zip_entry_info_t *info, const uint8_t *data, size_t len, void *ctx) {
    zip_test_ctx_t *zt = (zip_test_ctx_t *)ctx;
    zt->files++;
    if (strcmp(info->name, "module.prop") == 0 && len > 0 &&
        strstr((const char *)data, "id=zip-test") != NULL) {
        zt->matched++;
    }
    return XNUSU_ERR_OK;
}

static void test_zip_and_update_json(void) {
    assert(xnusu_zip_path_safe("module.prop"));
    assert(xnusu_zip_path_safe("tweaks/Foo.dylib"));
    assert(!xnusu_zip_path_safe("/etc/passwd"));
    assert(!xnusu_zip_path_safe("../escape"));
    assert(!xnusu_zip_path_safe("a/../b"));
    assert(!xnusu_zip_path_safe("a//b"));
    assert(!xnusu_zip_path_safe("a\\b"));
    assert(!xnusu_zip_path_safe("./foo"));

    const char *prop = "id=zip-test\nname=ZipTest\nversion=1.0.0\nversionCode=2\nupdateJson=https://example.com/u.json\n";
    xnusu_module_meta_t meta;
    assert(xnusu_module_parse_prop(prop, strlen(prop), &meta) == XNUSU_ERR_OK);
    assert(strcmp(meta.update_json, "https://example.com/u.json") == 0);
    const char *bad_prop = "id=zip-test\nupdateJson=http://insecure.example/u.json\n";
    assert(xnusu_module_parse_prop(bad_prop, strlen(bad_prop), &meta) == XNUSU_ERR_INVALID);

    const char *big = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    xnusu_zip_build_item_t items[2] = {
        { "module.prop", 0644u, (const uint8_t *)prop, strlen(prop) },
        { "overlay/data.txt", 0644u, (const uint8_t *)big, strlen(big) },
    };
    uint8_t *zbuf = NULL;
    size_t zlen = 0;
    assert(xnusu_zip_build(items, 2u, &zbuf, &zlen) == XNUSU_ERR_OK);
    zip_test_ctx_t zt = { 0, 0 };
    assert(xnusu_zip_extract_cb(zbuf, zlen, 64u, 4096u, 8192u, zip_test_cb, &zt) == XNUSU_ERR_OK);
    assert(zt.files == 2u && zt.matched == 1u);

    /* Reject CRC corruption. */
    uint8_t *badz = (uint8_t *)malloc(zlen);
    assert(badz != NULL);
    memcpy(badz, zbuf, zlen);
    badz[30 + strlen("module.prop") + 2] ^= 0xffu;
    assert(xnusu_zip_extract_cb(badz, zlen, 64u, 4096u, 8192u, zip_test_cb, &zt) != XNUSU_ERR_OK);
    free(badz);

    /* Reject bomb cap. */
    assert(xnusu_zip_extract_cb(zbuf, zlen, 64u, 10u, 8192u, zip_test_cb, &zt) == XNUSU_ERR_FULL);
    free(zbuf);

    /* Reject traversal entry crafted via build check. */
    xnusu_zip_build_item_t bad_items[1] = {
        { "../evil", 0644u, (const uint8_t *)"x", 1u },
    };
    assert(xnusu_zip_build(bad_items, 1u, &zbuf, &zlen) == XNUSU_ERR_INVALID);
}

static void test_macho_info_validation(void) {
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    /* Minimal invalid bytes rejected. */
    xnusu_macho_info_t info;
    assert(xnusu_macho_inspect(buf, sizeof(buf), &info) != XNUSU_ERR_OK);
    /* Minimal unsigned arm64e MH_EXECUTE rejected by strict tweak validator. */
    uint32_t magic = 0xfeedfacfu;
    uint32_t cputype = 0x0100000cu;
    uint32_t cpusub = 0x80000002u;
    uint32_t filetype = 6u; /* MH_DYLIB */
    memcpy(buf + 0, &magic, 4);
    memcpy(buf + 4, &cputype, 4);
    memcpy(buf + 8, &cpusub, 4);
    memcpy(buf + 12, &filetype, 4);
    assert(xnusu_macho_inspect(buf, sizeof(buf), &info) == XNUSU_ERR_OK);
    assert(info.has_arm64e && !info.is_signed);
    char err[128];
    assert(xnusu_macho_validate_tweak(buf, sizeof(buf), true, err, sizeof(err)) != XNUSU_ERR_OK);
}

static void test_stealth_and_platform_caps(void) {
    /* 1. PLATFORM_BIN strictly requires XNUSU_MATCH_CDHASH. */
    xnusu_allow_rule_t r;
    memset(&r, 0, sizeof(r));
    r.rule_id = 9;
    r.enabled = 1;
    r.match_mode = XNUSU_MATCH_SIGNING_ID;
    r.profile = XNUSU_PROF_PLATFORM_BIN | XNUSU_PROF_NET_EXEMPT;
    strcpy(r.exec_path, "/usr/bin/tool");
    strcpy(r.signing_id, "com.example.tool");
    assert(xnusu_policy_validate_rule(&r) == XNUSU_ERR_INVALID);
    r.match_mode = XNUSU_MATCH_CDHASH;
    r.cdhash[0] = 0xab;
    assert(xnusu_policy_validate_rule(&r) == XNUSU_ERR_OK);

    /* 2. Port rules: IPv4 loopback, IPv6 ::1, ::ffff:127.0.0.1, proto, scope, exempt, safe_mode. */
    xnusu_port_table_t pt;
    xnusu_port_init(&pt);
    xnusu_port_rule_t pr;
    memset(&pr, 0, sizeof(pr));
    pr.enabled = 1;
    pr.proto = XNUSU_PROTO_BOTH;
    pr.addr_scope = XNUSU_ADDR_LOOPBACK;
    pr.scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
    pr.port_start = 2222;
    pr.port_end = 2225;
    strcpy(pr.module_id, "port-hide");
    assert(xnusu_port_add_rule(&pt, &pr) == XNUSU_ERR_OK);

    uint8_t lo4[16] = { 127, 0, 0, 1 };
    uint8_t lan4[16] = { 192, 168, 1, 5 };
    uint8_t lo6[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };
    uint8_t v4m[16] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1 };
    assert(xnusu_port_table_matches(&pt, false, false, false, 0, XNUSU_PROTO_TCP, 2222, false, lo4));
    assert(xnusu_port_table_matches(&pt, false, false, false, 0, XNUSU_PROTO_UDP, 2225, true, lo6));
    assert(xnusu_port_table_matches(&pt, false, false, false, 0, XNUSU_PROTO_TCP, 2223, true, v4m));
    assert(!xnusu_port_table_matches(&pt, false, false, false, 0, XNUSU_PROTO_TCP, 2222, false, lan4));
    assert(!xnusu_port_table_matches(&pt, false, false, false, 0, XNUSU_PROTO_TCP, 8099, false, lo4));
    assert(!xnusu_port_table_matches(&pt, false, true, false, 0, XNUSU_PROTO_TCP, 2222, false, lo4));
    assert(!xnusu_port_table_matches(&pt, true, false, false, 0, XNUSU_PROTO_TCP, 2222, false, lo4));

    uint8_t *enc = NULL;
    size_t elen = 0;
    assert(xnusu_encode_ports(&pt, &enc, &elen) == XNUSU_ERR_OK);
    xnusu_port_table_t pt2;
    assert(xnusu_decode_ports(enc, elen, &pt2) == XNUSU_ERR_OK);
    assert(pt2.rule_count == 1 && pt2.rules[0].port_start == 2222 && pt2.rules[0].port_end == 2225);
    enc[elen - 1] ^= 0x01;
    assert(xnusu_decode_ports(enc, elen, &pt2) == XNUSU_ERR_INVALID);
    free(enc);

    /* 3. Process hiding rules + roundtrip. */
    xnusu_hide_proc_table_t hp;
    xnusu_hide_proc_init(&hp);
    xnusu_hide_proc_rule_t hpr;
    memset(&hpr, 0, sizeof(hpr));
    hpr.enabled = 1;
    hpr.match_pid = 0;
    hpr.scope = XNUSU_STEALTH_THIRD_PARTY;
    strcpy(hpr.comm, "unixnu-dropbear");
    strcpy(hpr.module_id, "cli");
    assert(xnusu_hide_proc_add_rule(&hp, &hpr) == XNUSU_ERR_OK);
    assert(xnusu_hide_proc_table_matches(&hp, false, false, true, 0, 123, "unixnu-dropbear"));
    assert(!xnusu_hide_proc_table_matches(&hp, false, false, false, 0, 123, "unixnu-dropbear"));
    assert(!xnusu_hide_proc_table_matches(&hp, false, true, true, 0, 123, "unixnu-dropbear"));
    assert(xnusu_encode_hide_procs(&hp, &enc, &elen) == XNUSU_ERR_OK);
    xnusu_hide_proc_table_t hp2;
    assert(xnusu_decode_hide_procs(enc, elen, &hp2) == XNUSU_ERR_OK && hp2.rule_count == 1);
    free(enc);

    /* 4. Sysctl hiding rules (dot-boundary prefix) + roundtrip. */
    xnusu_hide_sysctl_table_t hs;
    xnusu_hide_sysctl_init(&hs);
    xnusu_hide_sysctl_rule_t hsr;
    memset(&hsr, 0, sizeof(hsr));
    hsr.enabled = 1;
    hsr.is_prefix = 1;
    hsr.scope = XNUSU_STEALTH_ALL_NON_EXEMPT;
    strcpy(hsr.name, "kern.unixnu");
    assert(xnusu_hide_sysctl_add_rule(&hs, &hsr) == XNUSU_ERR_OK);
    assert(xnusu_hide_sysctl_table_matches(&hs, false, false, false, 0, "kern.unixnu"));
    assert(xnusu_hide_sysctl_table_matches(&hs, false, false, false, 0, "kern.unixnu.diag"));
    assert(!xnusu_hide_sysctl_table_matches(&hs, false, false, false, 0, "kern.unixnux"));
    assert(!xnusu_sysctl_name_valid("kern..bad"));
    assert(xnusu_encode_hide_sysctls(&hs, &enc, &elen) == XNUSU_ERR_OK);
    xnusu_hide_sysctl_table_t hs2;
    assert(xnusu_decode_hide_sysctls(enc, elen, &hs2) == XNUSU_ERR_OK && hs2.rule_count == 1);
    free(enc);

    /* 5. port-hide JSON config parser (single ports + spans + disabled + invalid). */
    const char *cfg_json = "{\"enabled\":true,\"proto\":\"both\",\"addr_scope\":\"loopback\",\"scope\":\"all\",\"ports\":[22,2222,\"8000-8005\"]}";
    bool en = false;
    xnusu_port_table_t jtbl;
    assert(xnusu_port_cfg_parse_json(cfg_json, strlen(cfg_json), "port-hide", &en, &jtbl) == XNUSU_ERR_OK);
    assert(en && jtbl.rule_count == 3);
    assert(jtbl.rules[2].port_start == 8000 && jtbl.rules[2].port_end == 8005);
    const char *cfg_off = "{\"enabled\":false,\"ports\":[22]}";
    assert(xnusu_port_cfg_parse_json(cfg_off, strlen(cfg_off), "port-hide", &en, &jtbl) == XNUSU_ERR_OK);
    assert(!en && jtbl.rule_count == 0);
    const char *cfg_bad = "{\"enabled\":true,\"ports\":[\"99999\"]}";
    assert(xnusu_port_cfg_parse_json(cfg_bad, strlen(cfg_bad), "port-hide", &en, &jtbl) == XNUSU_ERR_INVALID);
}

static void test_hw_spoof_presets_and_codec(void) {
    assert(xnusu_hw_preset_count() >= 8u);
    for (size_t i = 0; i < xnusu_hw_preset_count(); i++) {
        const xnusu_hw_preset_t *p = xnusu_hw_preset_at(i);
        assert(p != NULL && p->preset_id[0] && p->hw_machine[0]);
        xnusu_hw_spoof_cfg_t cfg;
        xnusu_hw_spoof_init(&cfg);
        cfg.enabled = 1;
        assert(xnusu_hw_spoof_apply_preset(&cfg, p->preset_id) == XNUSU_ERR_OK);
        assert(xnusu_hw_spoof_validate(&cfg) == XNUSU_ERR_OK);
    }

    xnusu_hw_spoof_cfg_t cfg;
    xnusu_hw_spoof_init(&cfg);
    cfg.enabled = 1;
    assert(xnusu_hw_spoof_apply_preset(&cfg, "iPad17,3") == XNUSU_ERR_OK);
    assert(strcmp(cfg.hw_machine, "iPad17,3") == 0);
    assert(strcmp(cfg.hw_model, "J820AP") == 0);
    assert(cfg.ncpu == 9 && cfg.p_cores == 3 && cfg.e_cores == 6);
    assert(cfg.gpu_family == 10);
    assert((cfg.flags & XNUSU_HW_F_GPU_NAME) != 0);
    assert((cfg.flags & XNUSU_HW_F_GPU_FAMILY) == 0);
    assert((cfg.flags & XNUSU_HW_F_STORAGE_TIER) == 0);

    cfg.flags |= XNUSU_HW_F_GPU_FAMILY;
    assert(xnusu_hw_spoof_add_gpu_app(&cfg, "com.unixnu.iOSEnvCheck") == XNUSU_ERR_OK);
    assert(xnusu_hw_spoof_gpu_app_matches(&cfg, "com.unixnu.iOSEnvCheck", "iOSEnvCheck"));
    assert(!xnusu_hw_spoof_gpu_app_matches(&cfg, "com.miHoYo.hkrpg", "hkrpg"));

    /* Binary container roundtrip + tamper rejection. */
    uint8_t *enc = NULL;
    size_t elen = 0;
    assert(xnusu_encode_hw_spoof(&cfg, &enc, &elen) == XNUSU_ERR_OK);
    xnusu_hw_spoof_cfg_t dec;
    assert(xnusu_decode_hw_spoof(enc, elen, &dec) == XNUSU_ERR_OK);
    assert(dec.enabled == 1 && dec.ncpu == 9 && strcmp(dec.gpu_name, "Apple M5 GPU") == 0);
    assert(dec.gpu_family_app_count == 1 && strcmp(dec.gpu_family_apps[0], "com.unixnu.iOSEnvCheck") == 0);
    enc[elen - 1] ^= 0x80;
    assert(xnusu_decode_hw_spoof(enc, elen, &dec) == XNUSU_ERR_INVALID);
    free(enc);

    /* JSON format -> parse roundtrip + invalid rejection. */
    char jbuf[4096];
    assert(xnusu_hw_spoof_format_json(&cfg, jbuf, sizeof(jbuf)) == XNUSU_ERR_OK);
    xnusu_hw_spoof_cfg_t jcfg;
    assert(xnusu_hw_spoof_parse_json(jbuf, strlen(jbuf), "hw-spoof", &jcfg) == XNUSU_ERR_OK);
    assert(jcfg.enabled == 1 && jcfg.ncpu == 9 && jcfg.gpu_family_app_count == 1);
    assert(strcmp(jcfg.gpu_name, "Apple M5 GPU") == 0);

    const char *bad_cpu = "{\"enabled\":true,\"preset\":\"ipad17_3_m5\",\"ncpu\":9,\"p_cores\":5,\"e_cores\":3}";
    assert(xnusu_hw_spoof_parse_json(bad_cpu, strlen(bad_cpu), "hw-spoof", &jcfg) == XNUSU_ERR_INVALID);
    assert(xnusu_hw_spoof_del_gpu_app(&cfg, "com.unixnu.iOSEnvCheck") == XNUSU_ERR_OK);
    assert(!xnusu_hw_spoof_gpu_app_matches(&cfg, "com.unixnu.iOSEnvCheck", "iOSEnvCheck"));
}

static void test_roothide_codec_and_matching(void) {
    xnusu_roothide_cfg_t rh;
    xnusu_roothide_init_default(&rh);
    assert(rh.enabled == 1);
    assert(rh.app_mode == XNUSU_RH_APPMODE_ALL_THIRD_PARTY);
    assert((rh.flags & XNUSU_RH_F_HIDE_PATHS) != 0);
    assert((rh.flags & XNUSU_RH_F_HIDE_MOUNTS) != 0);
    assert((rh.flags & XNUSU_RH_F_SSV_SNAPSHOT) != 0);
    assert((rh.flags & XNUSU_RH_F_CLEAN_ENVIRON) != 0);
    assert((rh.flags & XNUSU_RH_F_LS_GUARD) != 0);
    assert((rh.flags & XNUSU_RH_F_HIDE_HOSTS) == 0);
    assert((rh.flags & XNUSU_RH_F_STRICT_PROC) == 0);
    assert(xnusu_roothide_validate(&rh) == XNUSU_ERR_OK);

    /* ALL_THIRD_PARTY: app_list acts as exclusion allowlist. */
    assert(xnusu_roothide_matches_app(&rh, "com.unixnu.iOSEnvCheck", "/private/var/containers/Bundle/Application/1/iOSEnvCheck.app/iOSEnvCheck", "iOSEnvCheck"));
    assert(xnusu_roothide_add_app(&rh, "com.unixnu.iOSEnvCheck") == XNUSU_ERR_OK);
    assert(!xnusu_roothide_matches_app(&rh, "com.unixnu.iOSEnvCheck", NULL, "iOSEnvCheck"));
    assert(xnusu_roothide_matches_app(&rh, "com.tencent.xin", NULL, "WeChat"));

    /* DENYLIST_ONLY: only listed apps match (including prefix wildcard). */
    rh.app_mode = XNUSU_RH_APPMODE_DENYLIST_ONLY;
    assert(xnusu_roothide_matches_app(&rh, "com.unixnu.iOSEnvCheck", NULL, "iOSEnvCheck"));
    assert(!xnusu_roothide_matches_app(&rh, "com.tencent.xin", NULL, "WeChat"));
    assert(xnusu_roothide_add_app(&rh, "com.tencent.*") == XNUSU_ERR_OK);
    assert(xnusu_roothide_matches_app(&rh, "com.tencent.xin", NULL, "WeChat"));

    /* Custom path validation: reject root / critical dirs / traversal. */
    assert(xnusu_roothide_add_path(&rh, "/private/var/mobile/secret/") == XNUSU_ERR_OK);
    assert(rh.custom_path_count == 1 && strcmp(rh.custom_paths[0], "/private/var/mobile/secret") == 0);
    assert(xnusu_roothide_add_path(&rh, "/System") == XNUSU_ERR_INVALID);
    assert(xnusu_roothide_add_path(&rh, "/var/../etc") == XNUSU_ERR_INVALID);
    assert(xnusu_roothide_add_path(&rh, "relative/path") == XNUSU_ERR_INVALID);

    /* XSRH container roundtrip + tamper rejection. */
    uint8_t *enc = NULL;
    size_t elen = 0;
    assert(xnusu_encode_roothide(&rh, &enc, &elen) == XNUSU_ERR_OK);
    assert(elen == XNUSU_FILE_HDR_BYTES + 6352u);
    xnusu_roothide_cfg_t dec;
    assert(xnusu_decode_roothide(enc, elen, &dec) == XNUSU_ERR_OK);
    assert(dec.enabled == 1 && dec.app_mode == XNUSU_RH_APPMODE_DENYLIST_ONLY);
    assert(dec.app_count == 2 && dec.custom_path_count == 1);
    assert(strcmp(dec.custom_paths[0], "/private/var/mobile/secret") == 0);
    enc[elen - 1] ^= 0x40;
    assert(xnusu_decode_roothide(enc, elen, &dec) == XNUSU_ERR_INVALID);
    free(enc);

    /* Reject bad SSV snapshot prefix. */
    snprintf(rh.ssv_snapshot_from, sizeof(rh.ssv_snapshot_from), "/dev/disk5s1");
    assert(xnusu_roothide_validate(&rh) == XNUSU_ERR_INVALID);

    size_t pcnt = 0;
    const char *const *procs = xnusu_roothide_default_procs(&pcnt);
    assert(procs != NULL && pcnt == 12u);
}

int main(void) {
    test_sha256_and_protocol();
    test_path_validation();
    test_policy_and_sessions();
    test_overlay();
    test_module_and_recovery();
    test_config_roundtrip_and_tamper();
    test_zip_and_update_json();
    test_macho_info_validation();
    test_stealth_and_platform_caps();
    test_hw_spoof_presets_and_codec();
    test_roothide_codec_and_matching();
    puts("XNUSU CORE UNIT TESTS: PASS");
    return 0;
}
