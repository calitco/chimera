/* SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 */

/*
 * smb_libgk.c -- libgk-backed identity resolver handler for the SMB server.
 *
 * Maps the chimera_vfs_identity_key space onto the libgk native C ABI
 * (gk/identity_async.h, ABI v1, seven identity-query operations) and drives
 * it the way tests/native/real/consumer.c does: each cache miss owns a
 * private evpl loop + gk client on the resolver worker thread (connect,
 * submit, pump evpl_continue until the deferred callback fires, shutdown,
 * release, destroy) and answers synchronously.  The VFS identity cache sits
 * in front of this handler, so the per-call connection cost is paid only on
 * misses, and one-private-connection-per-query is exactly the model libgk's
 * wire protocol is designed around.
 *
 * Authentication is NOT covered and must not be wired here: libgk defers AD
 * authentication (capability mask 0xfe covers the seven identity queries
 * only); NTLM/Kerberos session setup stays on its existing path.
 *
 * Key mapping (mirrors smb_wbclient_identity_handler semantics):
 *
 *   BY_UID(id)          -> GK_QUERY_USER   {GK_KEY_USER_ID}
 *                          + best-effort GK_QUERY_MAP_IDS {USER_ID} for the
 *                            SID string (winbind's answer always carries one)
 *                          + best-effort GK_QUERY_SUPPLEMENTARY_GROUPS {NAME}
 *   BY_GID(id)          -> GK_QUERY_GROUP  {GK_KEY_GROUP_ID}
 *   BY_NAME(name)       -> GK_QUERY_RESOLVE_NAME {domain="", value=name} to
 *                          learn the raw type, then GK_QUERY_USER or
 *                          GK_QUERY_GROUP by name; a non-user/group type is
 *                          an authoritative NOT_FOUND (as in the wbclient
 *                          handler).
 *   BY_SID(sid string)  -> GK_QUERY_RESOLVE_SID {GK_KEY_SID}, then
 *                          GK_QUERY_USER/GK_QUERY_GROUP by the resolved
 *                          (qualified) name; the cached record keeps the
 *                          caller's SID string, as wbc_fill_user does.
 *   SID_TO_ACCOUNT(sid) -> GK_QUERY_RESOLVE_SID -> account fields
 *   NAME_TO_ACCOUNT(n)  -> GK_QUERY_RESOLVE_NAME {domain[, value]} split on
 *                          '\\' -> account fields
 *
 * Status mapping:
 *   GK_OK                -> OK
 *   GK_REMOTE_REJECTION  -> NOT_FOUND only for the probe-pinned miss codes
 *                           below; any other rejection is an infrastructure
 *                           failure (UNAVAILABLE) -- a false negative would
 *                           be cached for the TTL.
 *   GK_INVALID_INPUT,
 *   GK_UNSUPPORTED       -> PASS (this handler cannot answer the key)
 *   everything else      -> UNAVAILABLE
 *
 * Probe-pinned facts (local Samba winbindd, 2026-12-15):
 *   - A USER query never returns a SID (present = USER_ID|GROUP_ID only),
 *     so the BY_UID/BY_NAME paths fetch the SID via MAP_IDS as a second
 *     query -- this is required, not best-effort decoration.
 *   - Supplementary-groups results include the user's own uid and primary
 *     gid; they are copied as-is, mirroring the wbclient path (whose
 *     wbcLookupUserSids answer has the same shape).
 *   - Unqualified names happen to resolve against this winbindd, but the
 *     libgk contract only honors the domain field for RESOLVE_NAME; other
 *     name keys carry opaque (possibly qualified) values with empty domain.
 *   - GROUP records' member_count is 0 over this pipe; nothing here uses
 *     group membership (and none should be added without a real API).
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <evpl/evpl.h>
#include <gk/identity_async.h>
#include <gk/identity_evpl.h>

#include "smb_libgk.h"

#define SMB_LIBGK_DEFAULT_ENDPOINT   "/run/samba/winbindd/pipe"
#define SMB_LIBGK_DEFAULT_POLICY     "rid-policy"

/* Compiled-in defaults for handlers registered with private_data == NULL.
 * const, so concurrent resolver workers only read it -- no lazy init. */
static const struct smb_libgk_config smb_libgk_default_config = {
    .endpoint  = SMB_LIBGK_DEFAULT_ENDPOINT,
    .authority = "chimera",
    .policy    = SMB_LIBGK_DEFAULT_POLICY,
};

/* Per-query deadline: the gk client's own timeout timer fires the callback
 * with GK_TIMEOUT first; this is only the pump's safety margin. */
#define SMB_LIBGK_TIMEOUT_US         UINT64_C(5000000)
#define SMB_LIBGK_PUMP_MARGIN_US     UINT64_C(2000000)

/*
 * Authoritative-negative remote_result values, PINNED FROM THE LIVE PROBE
 * against the local Samba winbindd (scratch/chimera-libgk/REPORT.md,
 * negative cases j/k, 2026-12-15):
 *   - GK_QUERY_USER/GK_QUERY_GROUP name miss (wire cmd 1):  remote_result 0
 *     (the WBC_ERR_NOT_MAPPED equivalent)
 *   - GK_QUERY_RESOLVE_NAME miss (wire cmd 22):             remote_result 2
 *     (the WBC_ERR_DOMAIN_NOT_FOUND equivalent)
 * Both arrive as GK_REMOTE_REJECTION with present COMMAND|REMOTE_RESULT,
 * os fields 0 and result NULL.  The code is PER-COMMAND, so the set matters:
 * a rejection carrying any other remote_result is not a proven identity
 * miss and must not be cached as one.  RESOLVE_SID/MAP_SIDS misses were not
 * probed; if they surface with other codes they map to UNAVAILABLE until
 * pinned -- conservative, retryable.
 */
#define SMB_LIBGK_REMOTE_NOT_MAPPED        UINT32_C(0)
#define SMB_LIBGK_REMOTE_DOMAIN_NOT_FOUND  UINT32_C(2)

/* Raw remote identity types (SID_NAME_USE / wbcSidType) for the two kinds
 * this handler can turn into a user or group record. */
#define SMB_LIBGK_RAW_TYPE_USER      1
#define SMB_LIBGK_RAW_TYPE_GROUP     2

struct smb_libgk_call {
    int             done;
    uint32_t        kind;           /* gk status kind of the last query */
    uint32_t        remote_result;
    int             have_record;
    uint32_t        present;
    int32_t         raw_type;
    uint32_t        user_id;
    uint32_t        group_id;
    char            name[256];
    char            sid[184];
    char            domain[256];
    uint32_t        sgids[64];      /* supplementary group IDs (copied)   */
    uint32_t        nsgids;
};

static struct gk_text
text(const char *s)
{
    struct gk_text t;

    t.data = s;
    t.size = s ? (uint32_t) strlen(s) : 0;
    return t;
}

/* Bounded copy from a borrowed gk_text; always NUL-terminates. */
static void
copy_text(char *dst, size_t cap, const struct gk_text t)
{
    size_t n;

    if (cap == 0)
        return;
    n = (t.data != NULL && t.size < cap - 1) ? t.size : cap - 1;
    if (t.data != NULL && n > 0)
        memcpy(dst, t.data, n);
    dst[n] = '\0';
}

/* Bounded copy; always NUL-terminates.  (Same discipline as the wbclient
 * helper: deliberately not strncpy -- -Wstringop-truncation fires on
 * constant-bounded strncpy whose source may not be NUL.) */
static void
libgk_copy_string(char *dst, size_t cap, const char *src)
{
    size_t n;

    if (cap == 0)
        return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n > cap - 1)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static uint64_t
now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * UINT64_C(1000000) +
           (uint64_t) ts.tv_nsec / 1000;
}

static void
copy_call_result(struct smb_libgk_call *call, const struct gk_result *res)
{
    struct gk_record rec;

    if (res == NULL || gk_result_count(res) == 0)
        return;
    if (gk_result_record(res, 0, &rec) != GK_OK)
        return;

    call->have_record = 1;
    call->present     = rec.present;
    call->raw_type    = rec.raw_type;
    call->user_id     = rec.user_id;
    call->group_id    = rec.group_id;
    copy_text(call->name,   sizeof(call->name),   rec.name);
    copy_text(call->sid,    sizeof(call->sid),    rec.sid);
    copy_text(call->domain, sizeof(call->domain), rec.domain);

    call->nsgids = 0;
    while (call->nsgids < rec.supplementary_group_count &&
           call->nsgids < sizeof(call->sgids) / sizeof(call->sgids[0])) {
        uint32_t gid = 0;

        if (gk_result_supplementary_group(res, 0, call->nsgids, &gid) != GK_OK)
            break;
        call->sgids[call->nsgids++] = gid;
    }
}

static void
gk_complete(struct gk_request *req, struct gk_status st,
            const struct gk_result *res, void *payload)
{
    struct smb_libgk_call *call = payload;

    call->kind          = st.kind;
    call->remote_result = st.remote_result;
    copy_call_result(call, res);
    call->done = 1;
    /* The consumer contract releases the request from the callback. */
    (void) gk_request_release(req);
}

static void
pump(struct evpl *loop, struct smb_libgk_call *call, uint64_t deadline_us)
{
    while (!call->done) {
        if (now_us() >= deadline_us)
            return;
        if (evpl_continue(loop) == 0)
            usleep(100);   /* idle back-off; the loop has nothing ready */
    }
}

/* Submit one query and pump until its callback fires (or the safety
 * deadline).  Returns the gk status kind; *call holds the deep-copied
 * record.  On a pump overrun the request is cancelled and drained. */
static uint32_t
gk_run_query(struct evpl *loop, struct gk_client *client,
             uint32_t op, const struct gk_key *key, uint32_t key_count,
             struct smb_libgk_call *call, uint64_t deadline_us)
{
    struct gk_query q;
    struct gk_request *req = NULL;
    uint32_t rc;

    memset(call, 0, sizeof(*call));

    memset(&q, 0, sizeof(q));
    q.struct_size = sizeof(q);
    q.abi_version = GK_ABI_VERSION;
    q.operation   = op;
    q.keys        = key;
    q.key_count   = key_count;

    rc = gk_submit(client, &q, gk_complete, call, &req);
    if (rc != GK_OK) {
        call->kind = rc;
        return rc;
    }

    pump(loop, call, deadline_us);
    if (!call->done) {
        /* Safety path only: the client's own timeout timer should always
         * have fired the callback first. */
        (void) gk_request_cancel(req);
        pump(loop, call, deadline_us + SMB_LIBGK_PUMP_MARGIN_US);
    }
    return call->done ? call->kind : GK_TIMEOUT;
}

static void
shutdown_cb(void *payload)
{
    *(int *) payload = 1;
}

static enum chimera_vfs_identity_status
gk_map_status(uint32_t kind, uint32_t remote_result)
{
    switch (kind) {
    case GK_OK:
        return CHIMERA_VFS_IDENTITY_OK;
    case GK_REMOTE_REJECTION:
        /* Authoritative negative only for the probe-pinned miss codes;
         * anything else is an infrastructure failure (UNAVAILABLE) -- a
         * false negative would be cached for the TTL. */
        if (remote_result == SMB_LIBGK_REMOTE_NOT_MAPPED ||
            remote_result == SMB_LIBGK_REMOTE_DOMAIN_NOT_FOUND)
            return CHIMERA_VFS_IDENTITY_NOT_FOUND;
        return CHIMERA_VFS_IDENTITY_UNAVAILABLE;
    case GK_INVALID_INPUT:
    case GK_UNSUPPORTED:
        return CHIMERA_VFS_IDENTITY_PASS;
    default:
        return CHIMERA_VFS_IDENTITY_UNAVAILABLE;
    }
}

/* ---- record fills (mirror wbc_fill_user / wbc_fill_group / wbc_fill_account) ---- */

static void
fill_user_from_call(
    struct smb_libgk_call                *call,
    const char                           *sidstr,     /* caller-held SID, may be NULL */
    const char                           *fallback_name,
    struct chimera_vfs_user              *out)
{
    if (call->present & GK_RECORD_USER_ID)
        out->uid = call->user_id;
    out->gid = (call->present & GK_RECORD_GROUP_ID) ? call->group_id : out->uid;

    /* Keep the record name exactly as the remote reports it (winbindd
     * echoes 'DOMAIN\name'; the wbclient path caches winbind's pw_name,
     * which has the same shape on these DCs). */
    if (call->name[0] != '\0')
        libgk_copy_string(out->username, sizeof(out->username), call->name);
    else if (fallback_name != NULL)
        libgk_copy_string(out->username, sizeof(out->username), fallback_name);
    out->username_len = (int) strlen(out->username);

    if (sidstr != NULL)
        libgk_copy_string(out->sid, sizeof(out->sid), sidstr);
    else if (call->sid[0] != '\0')
        libgk_copy_string(out->sid, sizeof(out->sid), call->sid);

    /* password/smbpasswd stay untouched: libgk carries no credentials. */
}

static void
fill_group_from_call(
    struct smb_libgk_call       *call,
    const char                  *sidstr,
    struct chimera_vfs_group    *out)
{
    if (call->present & GK_RECORD_GROUP_ID)
        out->gid = call->group_id;
    if (call->name[0] != '\0') {
        libgk_copy_string(out->groupname, sizeof(out->groupname), call->name);
        out->groupname_len = (int) strlen(out->groupname);
    }
    if (sidstr != NULL)
        libgk_copy_string(out->sid, sizeof(out->sid), sidstr);
    else if (call->sid[0] != '\0')
        libgk_copy_string(out->sid, sizeof(out->sid), call->sid);
}

/* MAP_IDS a single numeric id to its SID string.  Returns 1 and fills
 * sidbuf on success, 0 otherwise (caller keeps its previous content). */
static int
map_id_to_sid(
    struct evpl          *loop,
    struct gk_client     *client,
    uint32_t              kind,
    uint32_t              id,
    char                 *sidbuf,
    size_t                cap,
    uint64_t              deadline_us)
{
    struct gk_key key;
    struct smb_libgk_call call;

    memset(&key, 0, sizeof(key));
    key.kind = kind;
    key.id   = id;

    if (gk_run_query(loop, client, GK_QUERY_MAP_IDS,
                     &key, 1, &call, deadline_us) != GK_OK)
        return 0;
    if (call.sid[0] == '\0')
        return 0;
    libgk_copy_string(sidbuf, cap, call.sid);
    return 1;
}

/* Best-effort supplementary groups for `name`; failure leaves ngids = 0 and
 * is not an error (mirrors the wbclient path, where the gid<->SID mapping is
 * what callers need). */
static void
fill_supplementary(
    struct evpl          *loop,
    struct gk_client     *client,
    const char           *name,
    struct chimera_vfs_user *out,
    uint64_t              deadline_us)
{
    struct gk_key key;
    struct smb_libgk_call call;
    uint32_t i;

    memset(&key, 0, sizeof(key));
    key.kind = GK_KEY_NAME;
    key.value = text(name);

    if (gk_run_query(loop, client, GK_QUERY_SUPPLEMENTARY_GROUPS,
                     &key, 1, &call, deadline_us) != GK_OK)
        return;

    out->ngids = 0;
    for (i = 0; i < call.nsgids && out->ngids < CHIMERA_VFS_CRED_MAX_GIDS; i++)
        out->gids[out->ngids++] = call.sgids[i];
}

/* Best-effort SID for a user record whose query returned no SID string. */
static void
fill_sid_via_map_ids(
    struct evpl          *loop,
    struct gk_client     *client,
    uint32_t              uid,
    struct chimera_vfs_user *out,
    uint64_t              deadline_us)
{
    if (out->sid[0] != '\0')
        return;
    (void) map_id_to_sid(loop, client, GK_KEY_USER_ID, uid,
                         out->sid, sizeof(out->sid), deadline_us);
}

/* Build "DOMAIN\\name" when a domain is known, else the bare name. */
static void
qualified_name(char *dst, size_t cap, const char *domain, const char *name)
{
    if (domain != NULL && domain[0] != '\0')
        snprintf(dst, cap, "%s\\%s", domain, name);
    else
        snprintf(dst, cap, "%s", name);
}

int
smb_libgk_config_init(struct smb_libgk_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    libgk_copy_string(cfg->endpoint, sizeof(cfg->endpoint),
                    SMB_LIBGK_DEFAULT_ENDPOINT);
    libgk_copy_string(cfg->authority, sizeof(cfg->authority), "chimera");
    libgk_copy_string(cfg->policy, sizeof(cfg->policy), SMB_LIBGK_DEFAULT_POLICY);

    if (cfg->endpoint[0] != '/' ||
        strlen(cfg->endpoint) > GK_MAX_ENDPOINT_BYTES)
        return -1;
    return 0;
}

enum chimera_vfs_identity_status
smb_libgk_identity_handler(
    enum chimera_vfs_identity_key          key,
    uint32_t                               id,
    const char                            *name,
    struct chimera_vfs_identity_result    *out,
    void                                  *private_data)
{
    struct smb_libgk_config *cfg = private_data;
    struct gk_options opts;
    struct gk_key   keyin;
    struct smb_libgk_call call;
    char              qname[512];
    enum chimera_vfs_identity_status st;
    uint32_t rc;
    uint64_t deadline_us;
    struct evpl *loop;
    struct gk_client *client = NULL;
    int    shutdown_done = 0;

    if (out == NULL)
        return CHIMERA_VFS_IDENTITY_UNAVAILABLE;

    /* private_data == NULL => compiled-in defaults (read-only, const). */
    const struct smb_libgk_config *use_cfg =
        (cfg != NULL) ? cfg : &smb_libgk_default_config;

    /* Name-bearing keys require a name; numeric keys do not. */
    if (key == CHIMERA_VFS_IDENTITY_BY_UID || key == CHIMERA_VFS_IDENTITY_BY_GID) {
        /* id validated by the resolver; accept as-is. */
    } else if (name == NULL || name[0] == '\0') {
        return CHIMERA_VFS_IDENTITY_PASS;
    }

    loop = evpl_create(NULL);
    if (loop == NULL)
        return CHIMERA_VFS_IDENTITY_UNAVAILABLE;

    memset(&opts, 0, sizeof(opts));
    opts.struct_size   = sizeof(opts);
    opts.abi_version   = GK_ABI_VERSION;
    opts.endpoint      = text(use_cfg->endpoint);
    opts.authority     = text(use_cfg->authority[0] ? use_cfg->authority : "chimera");
    opts.policy        = text(use_cfg->policy[0] ? use_cfg->policy : SMB_LIBGK_DEFAULT_POLICY);
    opts.timeout_us    = SMB_LIBGK_TIMEOUT_US;
    opts.max_outstanding = GK_DEFAULT_OUTSTANDING;

    rc = gk_client_create_evpl(loop, &opts, &client);
    if (rc != GK_OK || client == NULL) {
        evpl_destroy(loop);
        return CHIMERA_VFS_IDENTITY_UNAVAILABLE;
    }
    /* The handler needs the ABI-v1 identity set (operations 1-7, mask
     * 0xfe).  Newer peers advertise additional operations (e.g. domain
     * info, controller name), so accept any superset: require the
     * identity bits, not exact equality. */
    if ((gk_client_query_capabilities(client) & UINT64_C(0xfe)) != UINT64_C(0xfe)) {
        /* Peer does not speak the ABI-v1 identity set. */
        struct smb_libgk_call dummy;
        int done = 0;

        memset(&dummy, 0, sizeof(dummy));
        (void) gk_client_shutdown(client, shutdown_cb, &done);
        pump(loop, &dummy, now_us() + SMB_LIBGK_PUMP_MARGIN_US);
        (void) gk_client_release(client);
        evpl_destroy(loop);
        return CHIMERA_VFS_IDENTITY_UNAVAILABLE;
    }

    deadline_us = now_us() + SMB_LIBGK_TIMEOUT_US + SMB_LIBGK_PUMP_MARGIN_US;
    st = CHIMERA_VFS_IDENTITY_UNAVAILABLE;

    switch (key) {
    case CHIMERA_VFS_IDENTITY_BY_UID: {
        memset(&keyin, 0, sizeof(keyin));
        keyin.kind = GK_KEY_USER_ID;
        keyin.id   = id;
        rc = gk_run_query(loop, client, GK_QUERY_USER, &keyin, 1,
                          &call, deadline_us);
        st = gk_map_status(rc, call.remote_result);
        if (st == CHIMERA_VFS_IDENTITY_OK) {
            fill_user_from_call(&call, NULL, NULL, &out->user);
            fill_sid_via_map_ids(loop, client, out->user.uid, &out->user,
                                 deadline_us);
            fill_supplementary(loop, client, out->user.username, &out->user,
                               deadline_us);
        }
        break;
    }
    case CHIMERA_VFS_IDENTITY_BY_GID: {
        memset(&keyin, 0, sizeof(keyin));
        keyin.kind = GK_KEY_GROUP_ID;
        keyin.id   = id;
        rc = gk_run_query(loop, client, GK_QUERY_GROUP, &keyin, 1,
                          &call, deadline_us);
        st = gk_map_status(rc, call.remote_result);
        if (st == CHIMERA_VFS_IDENTITY_OK) {
            out->is_group = 1;
            fill_group_from_call(&call, NULL, &out->group);
        }
        break;
    }
    case CHIMERA_VFS_IDENTITY_BY_NAME: {
        /* This winbindd rejects RESOLVE_NAME with an empty domain for every
         * name (probe 2026-12-15: kind=7 cmd=22 remote_result=2 even for
         * existing names), so the user-vs-group decision cannot go through
         * RESOLVE_NAME for unqualified input.  Instead: ask for the USER
         * record first (proven wire path for bare and qualified names);
         * any rejection falls through to the GROUP record, which also
         * handles a name that names a group.  A definitive GROUP miss
         * (remote_result 0) is the authoritative negative; an infrastructure
         * failure stays UNAVAILABLE and is never cached as a miss. */
        struct smb_libgk_call u, g;
        uint32_t rcu, rcg;

        memset(&keyin, 0, sizeof(keyin));
        keyin.kind  = GK_KEY_NAME;
        keyin.value = text(name);
        rcu = gk_run_query(loop, client, GK_QUERY_USER, &keyin, 1,
                           &u, deadline_us);
        if (rcu == GK_OK) {
            fill_user_from_call(&u, NULL, name, &out->user);
            fill_sid_via_map_ids(loop, client, out->user.uid, &out->user,
                                 deadline_us);
            fill_supplementary(loop, client, out->user.username, &out->user,
                               deadline_us);
            st = CHIMERA_VFS_IDENTITY_OK;
            break;
        }
        if (rcu != GK_REMOTE_REJECTION) {
            /* Transport/timeout/etc.: do not compound with a second query. */
            st = gk_map_status(rcu, u.remote_result);
            break;
        }

        memset(&keyin, 0, sizeof(keyin));
        keyin.kind  = GK_KEY_NAME;
        keyin.value = text(name);
        rcg = gk_run_query(loop, client, GK_QUERY_GROUP, &keyin, 1,
                           &g, deadline_us);
        if (rcg == GK_OK) {
            out->is_group = 1;
            fill_group_from_call(&g, NULL, &out->group);
            if (out->group.groupname[0] == '\0' && g.name[0] != '\0') {
                libgk_copy_string(out->group.groupname,
                                  sizeof(out->group.groupname), g.name);
                out->group.groupname_len =
                    (int) strlen(out->group.groupname);
            }
            st = CHIMERA_VFS_IDENTITY_OK;
        } else {
            /* GROUP miss {0} -> NOT_FOUND via the mapping; any other
             * rejection or transport failure -> UNAVAILABLE. */
            st = gk_map_status(rcg, g.remote_result);
        }
        break;
    }
    case CHIMERA_VFS_IDENTITY_BY_SID: {
        struct smb_libgk_call r;
        memset(&keyin, 0, sizeof(keyin));
        keyin.kind  = GK_KEY_SID;
        keyin.value = text(name);
        rc = gk_run_query(loop, client, GK_QUERY_RESOLVE_SID, &keyin, 1,
                          &r, deadline_us);
        st = gk_map_status(rc, r.remote_result);
        if (st == CHIMERA_VFS_IDENTITY_OK && r.have_record) {
            qualified_name(qname, sizeof(qname), r.domain, r.name);
            if (r.raw_type == SMB_LIBGK_RAW_TYPE_GROUP) {
                memset(&keyin, 0, sizeof(keyin));
                keyin.kind  = GK_KEY_NAME;
                keyin.value = text(qname);
                rc = gk_run_query(loop, client, GK_QUERY_GROUP, &keyin, 1,
                                  &call, deadline_us);
                st = gk_map_status(rc, call.remote_result);
                if (st == CHIMERA_VFS_IDENTITY_OK) {
                    out->is_group = 1;
                    /* Keep the caller's SID string on the record. */
                    fill_group_from_call(&call, name, &out->group);
                }
            } else if (r.raw_type == SMB_LIBGK_RAW_TYPE_USER) {
                memset(&keyin, 0, sizeof(keyin));
                keyin.kind  = GK_KEY_NAME;
                keyin.value = text(qname);
                rc = gk_run_query(loop, client, GK_QUERY_USER, &keyin, 1,
                                  &call, deadline_us);
                st = gk_map_status(rc, call.remote_result);
                if (st == CHIMERA_VFS_IDENTITY_OK) {
                    fill_user_from_call(&call, name,
                                        r.name[0] ? r.name : name,
                                        &out->user);
                    fill_supplementary(loop, client, out->user.username,
                                       &out->user, deadline_us);
                }
            } else {
                st = CHIMERA_VFS_IDENTITY_PASS;
            }
        }
        break;
    }
    case CHIMERA_VFS_IDENTITY_SID_TO_ACCOUNT: {
        memset(&keyin, 0, sizeof(keyin));
        keyin.kind  = GK_KEY_SID;
        keyin.value = text(name);
        rc = gk_run_query(loop, client, GK_QUERY_RESOLVE_SID, &keyin, 1,
                          &call, deadline_us);
        st = gk_map_status(rc, call.remote_result);
        if (st == CHIMERA_VFS_IDENTITY_OK && call.have_record) {
            libgk_copy_string(out->account.sid, sizeof(out->account.sid), name);
            libgk_copy_string(out->account.domain,
                            sizeof(out->account.domain), call.domain);
            libgk_copy_string(out->account.name,
                            sizeof(out->account.name), call.name);
            out->account.sid_type = call.raw_type;
        }
        break;
    }
    case CHIMERA_VFS_IDENTITY_NAME_TO_ACCOUNT: {
        const char *backslash = strchr(name, '\\');

        if (backslash != NULL) {
            /* Qualified: RESOLVE_NAME honors the domain field (proven for
             * domain='CALITCO' against this winbindd). */
            char dom[256] = "";
            char val[256];
            size_t n = (size_t) (backslash - name);

            if (n >= sizeof(dom))
                n = sizeof(dom) - 1;
            memcpy(dom, name, n);
            dom[n] = '\0';
            snprintf(val, sizeof(val), "%s", backslash + 1);

            memset(&keyin, 0, sizeof(keyin));
            keyin.kind   = GK_KEY_NAME;
            keyin.domain = text(dom);
            keyin.value  = text(val);
            rc = gk_run_query(loop, client, GK_QUERY_RESOLVE_NAME, &keyin,
                              1, &call, deadline_us);
            st = gk_map_status(rc, call.remote_result);
            if (st == CHIMERA_VFS_IDENTITY_OK && call.have_record) {
                libgk_copy_string(out->account.sid,
                                  sizeof(out->account.sid), call.sid);
                libgk_copy_string(out->account.domain,
                                  sizeof(out->account.domain),
                                  call.domain[0] ? call.domain : dom);
                libgk_copy_string(out->account.name,
                                  sizeof(out->account.name),
                                  call.name[0] ? call.name : val);
                out->account.sid_type = call.raw_type;
            }
            break;
        }

        /* Bare name: this winbindd rejects empty-domain RESOLVE_NAME for
         * every name, so derive the account through the proven USER/GROUP +
         * MAP_IDS paths.  A USER hit is type 1, a GROUP hit type 2; a
         * definitive GROUP miss (remote_result 0) is the authoritative
         * negative. */
        struct smb_libgk_call u, g;
        uint32_t rcu, rcg;
        char     acct_dom[256];
        const char *acct_name;

        memset(&keyin, 0, sizeof(keyin));
        keyin.kind  = GK_KEY_NAME;
        keyin.value = text(name);
        rcu = gk_run_query(loop, client, GK_QUERY_USER, &keyin, 1,
                           &u, deadline_us);
        if (rcu == GK_OK) {
            if (!map_id_to_sid(loop, client, GK_KEY_USER_ID, u.user_id,
                               out->account.sid, sizeof(out->account.sid),
                               deadline_us))
                st = CHIMERA_VFS_IDENTITY_UNAVAILABLE;
            else
                st = CHIMERA_VFS_IDENTITY_OK;
            if (st == CHIMERA_VFS_IDENTITY_OK) {
                acct_name = u.name;
                acct_dom[0] = '\0';
                if (u.domain[0] != '\0')
                    libgk_copy_string(acct_dom, sizeof(acct_dom), u.domain);
                else {
                    const char *bs = strchr(u.name, '\\');
                    size_t dn = bs ? (size_t) (bs - u.name) : 0;
                    if (dn >= sizeof(acct_dom))
                        dn = sizeof(acct_dom) - 1;
                    if (dn > 0) {
                        memcpy(acct_dom, u.name, dn);
                        acct_dom[dn] = '\0';
                    }
                }
                libgk_copy_string(out->account.domain,
                                  sizeof(out->account.domain), acct_dom);
                libgk_copy_string(out->account.name,
                                  sizeof(out->account.name),
                                  u.name[0] ? acct_name : name);
                out->account.sid_type = SMB_LIBGK_RAW_TYPE_USER;
            }
            break;
        }
        if (rcu != GK_REMOTE_REJECTION) {
            st = gk_map_status(rcu, u.remote_result);
            break;
        }

        memset(&keyin, 0, sizeof(keyin));
        keyin.kind  = GK_KEY_NAME;
        keyin.value = text(name);
        rcg = gk_run_query(loop, client, GK_QUERY_GROUP, &keyin, 1,
                           &g, deadline_us);
        if (rcg == GK_OK) {
            if (!map_id_to_sid(loop, client, GK_KEY_GROUP_ID, g.group_id,
                               out->account.sid, sizeof(out->account.sid),
                               deadline_us))
                st = CHIMERA_VFS_IDENTITY_UNAVAILABLE;
            else
                st = CHIMERA_VFS_IDENTITY_OK;
            if (st == CHIMERA_VFS_IDENTITY_OK) {
                acct_name = g.name;
                acct_dom[0] = '\0';
                if (g.domain[0] != '\0')
                    libgk_copy_string(acct_dom, sizeof(acct_dom), g.domain);
                else {
                    const char *bs = strchr(g.name, '\\');
                    size_t dn = bs ? (size_t) (bs - g.name) : 0;
                    if (dn >= sizeof(acct_dom))
                        dn = sizeof(acct_dom) - 1;
                    if (dn > 0) {
                        memcpy(acct_dom, g.name, dn);
                        acct_dom[dn] = '\0';
                    }
                }
                libgk_copy_string(out->account.domain,
                                  sizeof(out->account.domain), acct_dom);
                libgk_copy_string(out->account.name,
                                  sizeof(out->account.name),
                                  g.name[0] ? acct_name : name);
                out->account.sid_type = SMB_LIBGK_RAW_TYPE_GROUP;
            }
        } else {
            /* GROUP miss {0} -> NOT_FOUND via the mapping; anything else
             * -> UNAVAILABLE. */
            st = gk_map_status(rcg, g.remote_result);
        }
        break;
    }
    default:
        st = CHIMERA_VFS_IDENTITY_PASS;
        break;
    }

    /* Drain and destroy: shutdown completes outstanding work, then release. */
    shutdown_done = 0;
    if (gk_client_shutdown(client, shutdown_cb, &shutdown_done) == GK_OK)
        pump(loop, &call, now_us() + SMB_LIBGK_PUMP_MARGIN_US);
    (void) gk_client_release(client);
    evpl_destroy(loop);

    return st;
}
