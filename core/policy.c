/* SPDX-License-Identifier: MIT
 * Caller identity matching, capability scoping, and (pid, pidversion) session tracking.
 *
 * Unlike Android (one UID per app), all third-party iOS/iPadOS apps share uid=501 (mobile).
 * Rules therefore match CDHash + exec_path by default, with explicit opt-in fallback to
 * Signing ID or Team ID + exec_path. Every runtime session binds (pid, pidversion).
 */
#include "xnusu/core.h"

#include <string.h>

static bool is_nonzero_cdhash(const uint8_t h[XNUSU_CDHASH_LEN]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < XNUSU_CDHASH_LEN; i++) acc |= h[i];
    return acc != 0;
}

static bool has_nul_within(const char *s, size_t cap) {
    return s != NULL && memchr(s, '\0', cap) != NULL;
}

bool xnusu_path_is_canonical_abs(const char *path) {
    if (!path || path[0] != '/') return false;
    size_t len = strlen(path);
    if (len == 0 || len >= XNUSU_PATH_MAX) return false;
    /* Reject duplicate slashes, trailing slash (except root), "." and ".." segments. */
    if (len > 1 && path[len - 1] == '/') return false;
    const char *p = path;
    while (*p != '\0') {
        if (*p != '/') return false;
        p++;
        if (*p == '/') return false; /* double slash */
        if (*p == '\0') break;
        const char *seg = p;
        while (*p != '\0' && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if (slen == 0) return false;
        if (slen == 1 && seg[0] == '.') return false;
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') return false;
    }
    return true;
}

void xnusu_policy_init(xnusu_policy_table_t *tbl) {
    memset(tbl, 0, sizeof(*tbl));
}

void xnusu_sessions_init(xnusu_session_table_t *st) {
    memset(st, 0, sizeof(*st));
    st->next_seq = 1;
}

static const char kContainerWildcardPrefix[] = "/private/var/containers/Bundle/Application/*/";
#define XNUSU_CONTAINER_PREFIX_LEN 43u /* "/private/var/containers/Bundle/Application/" */

bool xnusu_rule_exec_path_valid(const char *path, uint8_t match_mode) {
    if (!path) return false;
    if (match_mode == XNUSU_MATCH_CDHASH &&
        strncmp(path, kContainerWildcardPrefix, sizeof(kContainerWildcardPrefix) - 1u) == 0) {
        const char *rest = path + (sizeof(kContainerWildcardPrefix) - 1u);
        if (rest[0] == '\0' || strchr(rest, '*') != NULL) return false;
        /* Validate remainder as canonical absolute path with leading slash. */
        char probe[XNUSU_PATH_MAX];
        size_t rlen = strlen(rest);
        if (rlen + 2u > sizeof(probe)) return false;
        probe[0] = '/';
        memcpy(probe + 1, rest, rlen + 1u);
        return xnusu_path_is_canonical_abs(probe);
    }
    if (strchr(path, '*') != NULL) return false;
    return xnusu_path_is_canonical_abs(path);
}

bool xnusu_path_matches_rule_exec(const char *rule_path, const char *caller_path, uint8_t match_mode) {
    if (!rule_path || !caller_path) return false;
    if (match_mode == XNUSU_MATCH_CDHASH &&
        strncmp(rule_path, kContainerWildcardPrefix, sizeof(kContainerWildcardPrefix) - 1u) == 0) {
        static const char kAppPrefix[] = "/private/var/containers/Bundle/Application/";
        if (strncmp(caller_path, kAppPrefix, XNUSU_CONTAINER_PREFIX_LEN) != 0) return false;
        const char *seg = caller_path + XNUSU_CONTAINER_PREFIX_LEN;
        const char *slash = strchr(seg, '/');
        if (!slash || slash == seg) return false;
        const char *rule_rest = rule_path + (sizeof(kContainerWildcardPrefix) - 1u);
        return strcmp(slash + 1, rule_rest) == 0;
    }
    return strcmp(rule_path, caller_path) == 0;
}

int xnusu_policy_validate_rule(const xnusu_allow_rule_t *rule) {
    if (!rule) return XNUSU_ERR_INVALID;
    if (rule->rule_id == 0) return XNUSU_ERR_INVALID;
    if ((rule->profile & ~XNUSU_PROF_ALL_MASK) != 0) return XNUSU_ERR_INVALID;
    if (!has_nul_within(rule->exec_path, sizeof(rule->exec_path)) ||
        !has_nul_within(rule->signing_id, sizeof(rule->signing_id)) ||
        !has_nul_within(rule->team_id, sizeof(rule->team_id)) ||
        !has_nul_within(rule->note, sizeof(rule->note))) {
        return XNUSU_ERR_INVALID;
    }
    if (!xnusu_rule_exec_path_valid(rule->exec_path, rule->match_mode)) return XNUSU_ERR_INVALID;
    if ((rule->profile & XNUSU_PROF_PLATFORM_BIN) != 0 && rule->match_mode != XNUSU_MATCH_CDHASH) {
        return XNUSU_ERR_INVALID;
    }
    switch (rule->match_mode) {
    case XNUSU_MATCH_CDHASH:
        if (!is_nonzero_cdhash(rule->cdhash)) return XNUSU_ERR_INVALID;
        break;
    case XNUSU_MATCH_SIGNING_ID:
        if (rule->signing_id[0] == '\0') return XNUSU_ERR_INVALID;
        break;
    case XNUSU_MATCH_TEAM_ID:
        if (rule->team_id[0] == '\0') return XNUSU_ERR_INVALID;
        break;
    default:
        return XNUSU_ERR_INVALID;
    }
    return XNUSU_ERR_OK;
}

int xnusu_policy_upsert_rule(xnusu_policy_table_t *tbl, const xnusu_allow_rule_t *rule) {
    if (!tbl) return XNUSU_ERR_INVALID;
    int rc = xnusu_policy_validate_rule(rule);
    if (rc != XNUSU_ERR_OK) return rc;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        if (tbl->rules[i].rule_id == rule->rule_id) {
            tbl->rules[i] = *rule;
            tbl->generation++;
            return XNUSU_ERR_OK;
        }
    }
    if (tbl->rule_count >= XNUSU_MAX_RULES) return XNUSU_ERR_FULL;
    tbl->rules[tbl->rule_count++] = *rule;
    tbl->generation++;
    return XNUSU_ERR_OK;
}

int xnusu_policy_remove_rule(xnusu_policy_table_t *tbl, uint32_t rule_id) {
    if (!tbl || rule_id == 0) return XNUSU_ERR_INVALID;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        if (tbl->rules[i].rule_id == rule_id) {
            if (i + 1 < tbl->rule_count) {
                memmove(&tbl->rules[i], &tbl->rules[i + 1],
                        (size_t)(tbl->rule_count - i - 1u) * sizeof(tbl->rules[0]));
            }
            tbl->rule_count--;
            memset(&tbl->rules[tbl->rule_count], 0, sizeof(tbl->rules[0]));
            tbl->generation++;
            return XNUSU_ERR_OK;
        }
    }
    return XNUSU_ERR_NOT_FOUND;
}

static bool rule_matches_caller(const xnusu_allow_rule_t *r, const xnusu_caller_id_t *caller) {
    if (!r->enabled) return false;
    if (!xnusu_path_matches_rule_exec(r->exec_path, caller->exec_path, r->match_mode)) return false;
    switch (r->match_mode) {
    case XNUSU_MATCH_CDHASH:
        if (!caller->has_cdhash) return false;
        return xnusu_consttime_eq(r->cdhash, caller->cdhash, XNUSU_CDHASH_LEN);
    case XNUSU_MATCH_SIGNING_ID:
        if (caller->signing_id[0] == '\0') return false;
        return strcmp(r->signing_id, caller->signing_id) == 0;
    case XNUSU_MATCH_TEAM_ID:
        if (caller->team_id[0] == '\0') return false;
        return strcmp(r->team_id, caller->team_id) == 0;
    default:
        return false;
    }
}

const xnusu_allow_rule_t *xnusu_policy_match_caller(
    const xnusu_policy_table_t *tbl,
    const xnusu_caller_id_t *caller) {
    if (!tbl || !caller || !xnusu_path_is_canonical_abs(caller->exec_path)) return NULL;
    /* Strict CDHash match always takes priority over Signing ID / Team ID fallback rules. */
    const xnusu_allow_rule_t *best = NULL;
    for (uint32_t i = 0; i < tbl->rule_count; i++) {
        const xnusu_allow_rule_t *r = &tbl->rules[i];
        if (!rule_matches_caller(r, caller)) continue;
        if (!best || r->match_mode < best->match_mode) {
            best = r;
            if (best->match_mode == XNUSU_MATCH_CDHASH) break;
        }
    }
    return best;
}

static xnusu_session_t *session_slot_for(xnusu_session_table_t *st, uint32_t pid, uint32_t pidversion) {
    xnusu_session_t *free_slot = NULL;
    xnusu_session_t *oldest = NULL;
    for (size_t i = 0; i < XNUSU_MAX_SESSIONS; i++) {
        xnusu_session_t *s = &st->slots[i];
        if (s->active && s->pid == pid && s->pidversion == pidversion) return s;
        if (!s->active && !free_slot) free_slot = s;
        if (s->active && (!oldest || s->created_seq < oldest->created_seq)) oldest = s;
    }
    if (free_slot) return free_slot;
    /* Evict oldest entry only after exhausting free slots to stay strictly bounded in kernel memory. */
    return oldest;
}

int xnusu_policy_authorize_root(
    const xnusu_policy_table_t *tbl,
    xnusu_session_table_t *sessions,
    const xnusu_caller_id_t *caller,
    uint32_t requested_profile,
    bool safe_mode,
    xnusu_allow_rule_t *out_rule,
    uint32_t *out_granted_profile) {
    if (!tbl || !sessions || !caller || caller->pid == 0) return XNUSU_ERR_INVALID;
    const xnusu_allow_rule_t *matched = xnusu_policy_match_caller(tbl, caller);
    if (!matched) return XNUSU_ERR_DENIED;
    if ((matched->profile & XNUSU_PROF_ROOT) == 0) return XNUSU_ERR_DENIED;

    uint32_t allowed = matched->profile;
    /* In safe mode, module view and tweak injection are forcibly stripped even for root rules. */
    if (safe_mode) {
        allowed &= ~(XNUSU_PROF_MODULE_VIEW | XNUSU_PROF_TWEAK_INJECT);
    }
    uint32_t req = requested_profile == 0 ? XNUSU_PROF_ROOT : requested_profile;
    uint32_t granted = allowed & req;
    if ((granted & XNUSU_PROF_ROOT) == 0) return XNUSU_ERR_DENIED;

    xnusu_session_t *slot = session_slot_for(sessions, caller->pid, caller->pidversion);
    if (!slot) return XNUSU_ERR_FULL;
    slot->active = 1;
    slot->root_active = 1;
    slot->reserved = 0;
    slot->pid = caller->pid;
    slot->pidversion = caller->pidversion;
    slot->rule_id = matched->rule_id;
    slot->granted_profile = granted;
    slot->created_seq = sessions->next_seq++;

    if (out_rule) *out_rule = *matched;
    if (out_granted_profile) *out_granted_profile = granted;
    return XNUSU_ERR_OK;
}

bool xnusu_policy_should_inject_loader(
    const xnusu_policy_table_t *tbl,
    const xnusu_caller_id_t *caller,
    bool safe_mode,
    bool has_matching_tweak,
    uint32_t *out_rule_id,
    uint32_t *out_profile) {
    if (out_rule_id) *out_rule_id = 0;
    if (out_profile) *out_profile = 0;
    /* Default zero-injection invariant: safe mode or no matching tweak -> never insert loader. */
    if (safe_mode || !has_matching_tweak || !tbl || !caller) return false;
    const xnusu_allow_rule_t *matched = xnusu_policy_match_caller(tbl, caller);
    if (!matched) return false;
    if ((matched->profile & XNUSU_PROF_TWEAK_INJECT) == 0) return false;
    if (out_rule_id) *out_rule_id = matched->rule_id;
    if (out_profile) *out_profile = matched->profile;
    return true;
}

const xnusu_session_t *xnusu_session_find(
    const xnusu_session_table_t *sessions,
    uint32_t pid,
    uint32_t pidversion) {
    if (!sessions || pid == 0) return NULL;
    for (size_t i = 0; i < XNUSU_MAX_SESSIONS; i++) {
        const xnusu_session_t *s = &sessions->slots[i];
        if (s->active && s->pid == pid && s->pidversion == pidversion) return s;
    }
    return NULL;
}

int xnusu_session_revoke(xnusu_session_table_t *sessions, uint32_t pid, uint32_t pidversion) {
    if (!sessions || pid == 0) return XNUSU_ERR_INVALID;
    for (size_t i = 0; i < XNUSU_MAX_SESSIONS; i++) {
        xnusu_session_t *s = &sessions->slots[i];
        if (s->active && s->pid == pid && s->pidversion == pidversion) {
            memset(s, 0, sizeof(*s));
            return XNUSU_ERR_OK;
        }
    }
    return XNUSU_ERR_STALE_SESSION;
}

uint32_t xnusu_session_count_active(const xnusu_session_table_t *sessions) {
    if (!sessions) return 0;
    uint32_t n = 0;
    for (size_t i = 0; i < XNUSU_MAX_SESSIONS; i++) {
        if (sessions->slots[i].active) n++;
    }
    return n;
}

bool xnusu_session_check_capability(
    const xnusu_session_table_t *sessions,
    uint32_t pid,
    uint32_t pidversion,
    uint32_t cap_flag) {
    const xnusu_session_t *s = xnusu_session_find(sessions, pid, pidversion);
    if (!s || !s->root_active) return false;
    return (s->granted_profile & cap_flag) == cap_flag;
}
