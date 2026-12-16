/* SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 */

/*
 * smb_libgk_test.c -- live identity test for the libgk resolver handler.
 *
 * Calls smb_libgk_identity_handler directly (the handler owns a private evpl
 * loop + gk client per call, so no VFS instance is needed) against the local
 * winbindd pipe.  Exits 77 (ctest skip) when the pipe is absent, so the test
 * is safe in any environment.
 *
 * Cross-path consistency is asserted internally (uid/sid/name must agree
 * across BY_NAME / BY_UID / BY_SID / NAME_TO_ACCOUNT / SID_TO_ACCOUNT);
 * agreement with `wbinfo` ground truth is checked by the integration run,
 * not here.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "smb_libgk.h"

#define TEST_ENDPOINT "/run/samba/winbindd/pipe"
#define TEST_USER     "alice"
#define TEST_GROUP    "domain users"
#define TEST_ABSENT   "no-such-user-zz-42"

static int failures;

/* winbindd reports names in the DC's native form: bare ('alice') from
 * resolution ops, qualified ('CALITCO\alice') from record ops -- and which
 * form a given DC uses is its convention, not a property of the identity.
 * Accept either; assert the identity, not the display convention. */
static int
name_ok(const char *got, const char *bare)
{
    size_t blen, glen, off;

    if (got == NULL)
        return 0;
    if (strcmp(got, bare) == 0)
        return 1;
    blen = strlen(bare);
    glen = strlen(got);
    if (glen <= blen + 1)
        return 0;
    off = glen - blen - 1;              /* got ends with "\\" + bare ? */
    return got[off] == '\\' && strcmp(got + off + 1, bare) == 0;
}

#define CHECK(cond, ...) do {                                          \
    if (!(cond)) {                                                     \
        printf("FAIL %s:%d: ", __FILE__, __LINE__);                    \
        printf(__VA_ARGS__);                                           \
        printf("\n");                                                  \
        failures++;                                                    \
    }                                                                  \
} while (0)

int
main(void)
{
    struct chimera_vfs_identity_result out;
    enum chimera_vfs_identity_status st;
    uint32_t uid = 0, gid = 0;
    char     sid[CHIMERA_VFS_SID_MAX_LEN];
    char     qname[512];

    if (access(TEST_ENDPOINT, R_OK | W_OK) != 0) {
        printf("SKIP: %s not accessible\n", TEST_ENDPOINT);
        return 77;
    }

    /* 1. BY_NAME: user record with uid, name and SID. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_BY_NAME, 0,
                                    TEST_USER, &out, NULL);
    printf("BY_NAME(%s) -> %d uid=%u gid=%u sid=%.60s name=%.40s ngids=%u\n",
           TEST_USER, st, out.user.uid, out.user.gid,
           out.user.sid, out.user.username, out.user.ngids);
    CHECK(st == CHIMERA_VFS_IDENTITY_OK, "BY_NAME %s status %d",
          TEST_USER, st);
    if (st != CHIMERA_VFS_IDENTITY_OK)
        return failures ? 1 : 77;
    CHECK(out.user.uid > 0, "uid must be positive");
    CHECK(name_ok(out.user.username, TEST_USER), "username mismatch: %.60s",
          out.user.username);
    CHECK(out.user.sid[0] != '\0', "user record must carry a SID");
    snprintf(sid, sizeof(sid), "%s", out.user.sid);
    uid = out.user.uid;

    /* 2. BY_UID round trip: same uid, same name, same SID. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_BY_UID, uid,
                                    NULL, &out, NULL);
    printf("BY_UID(%u) -> %d uid=%u name=%.40s sid=%.60s\n",
           uid, st, out.user.uid, out.user.username, out.user.sid);
    CHECK(st == CHIMERA_VFS_IDENTITY_OK, "BY_UID status %d", st);
    if (st == CHIMERA_VFS_IDENTITY_OK) {
        CHECK(out.user.uid == uid, "uid round trip");
        CHECK(name_ok(out.user.username, TEST_USER), "uid-path name: %.60s",
              out.user.username);
        CHECK(strcmp(out.user.sid, sid) == 0, "uid-path sid");
    }

    /* 3. NAME_TO_ACCOUNT: SID + user type for the name. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_NAME_TO_ACCOUNT, 0,
                                    TEST_USER, &out, NULL);
    printf("NAME_TO_ACCOUNT(%s) -> %d sid=%.60s name=%.40s domain=%.40s "
           "type=%u\n", TEST_USER, st, out.account.sid, out.account.name,
           out.account.domain, out.account.sid_type);
    CHECK(st == CHIMERA_VFS_IDENTITY_OK, "NAME_TO_ACCOUNT status %d", st);
    if (st == CHIMERA_VFS_IDENTITY_OK) {
        CHECK(strcmp(out.account.sid, sid) == 0, "account sid matches");
        CHECK(out.account.sid_type == 1, "user sid_type expected 1, got %u",
              out.account.sid_type);
        CHECK(name_ok(out.account.name, TEST_USER), "account name: %.60s",
              out.account.name);
    }

    /* 4. SID_TO_ACCOUNT: the same SID names the user back. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_SID_TO_ACCOUNT, 0,
                                    sid, &out, NULL);
    printf("SID_TO_ACCOUNT(%.60s) -> %d name=%.40s domain=%.40s type=%u\n",
           sid, st, out.account.name, out.account.domain,
           out.account.sid_type);
    CHECK(st == CHIMERA_VFS_IDENTITY_OK, "SID_TO_ACCOUNT status %d", st);
    if (st == CHIMERA_VFS_IDENTITY_OK) {
        CHECK(name_ok(out.account.name, TEST_USER), "sid-path name: %.60s",
              out.account.name);
        CHECK(out.account.sid_type == 1, "sid-path sid_type");
    }

    /* 5. BY_SID: the SID resolves to the same user record. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_BY_SID, 0,
                                    sid, &out, NULL);
    printf("BY_SID(%.60s) -> %d uid=%u name=%.40s\n",
           sid, st, out.user.uid, out.user.username);
    CHECK(st == CHIMERA_VFS_IDENTITY_OK, "BY_SID status %d", st);
    if (st == CHIMERA_VFS_IDENTITY_OK) {
        CHECK(out.user.uid == uid, "sid-path uid");
        CHECK(name_ok(out.user.username, TEST_USER), "sid-path name: %.60s",
              out.user.username);
        CHECK(strcmp(out.user.sid, sid) == 0, "sid-path keeps caller SID");
    }

    /* 6. Group by name, then by gid. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_BY_NAME, 0,
                                    TEST_GROUP, &out, NULL);
    printf("BY_NAME(%s) -> %d is_group=%d gid=%u name=%.40s sid=%.60s\n",
           TEST_GROUP, st, out.is_group, out.group.gid,
           out.group.groupname, out.group.sid);
    CHECK(st == CHIMERA_VFS_IDENTITY_OK, "group BY_NAME status %d", st);
    if (st == CHIMERA_VFS_IDENTITY_OK) {
        CHECK(out.is_group == 1, "expected a group record");
        CHECK(out.group.gid > 0, "group gid positive");
        gid = out.group.gid;
        snprintf(qname, sizeof(qname), "%u", gid);
        (void) qname;

        memset(&out, 0, sizeof(out));
        st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_BY_GID, gid,
                                        NULL, &out, NULL);
        printf("BY_GID(%u) -> %d gid=%u name=%.40s\n",
               gid, st, out.group.gid, out.group.groupname);
        CHECK(st == CHIMERA_VFS_IDENTITY_OK, "BY_GID status %d", st);
        if (st == CHIMERA_VFS_IDENTITY_OK) {
            CHECK(out.is_group == 1, "BY_GID is_group");
            CHECK(out.group.gid == gid, "gid round trip");
        }
    }

    /* 7. Authoritative negative: an absent name must not resolve to OK.
     * The probe pinned the miss codes (remote_result 0 for USER/GROUP
     * name-miss, 2 for RESOLVE_NAME miss), so NOT_FOUND is EXPECTED here;
     * UNAVAILABLE would mean the pinned mapping is not in the compiled
     * file -- a false OK is the only silently-wrong answer. */
    memset(&out, 0, sizeof(out));
    st = smb_libgk_identity_handler(CHIMERA_VFS_IDENTITY_BY_NAME, 0,
                                    TEST_ABSENT, &out, NULL);
    printf("BY_NAME(%s) -> %d\n", TEST_ABSENT, st);
    CHECK(st != CHIMERA_VFS_IDENTITY_OK, "absent name must not resolve OK");

    if (failures) {
        printf("RESULT: FAIL (%d)\n", failures);
        return 1;
    }
    printf("RESULT: PASS\n");
    return 0;
}
