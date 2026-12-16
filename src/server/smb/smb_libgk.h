/* SPDX-FileCopyrightText: 2026 Chimera-NAS Project Contributors
 *
 * SPDX-License-Identifier: LGPL-2.1-only
 */
#ifndef SMB_LIBGK_H
#define SMB_LIBGK_H

#include <stdint.h>

#include "vfs/vfs_identity.h"

/*
 * libgk-backed identity resolver handler.
 *
 * Implements the chimera_vfs_identity_handler contract on top of the libgk
 * native (libevpl) C ABI (gk/identity_async.h, ABI v1).  Each cache miss
 * runs on a resolver worker thread and owns a private evpl loop + gk client
 * for the duration of the lookup (connect, query, shutdown, destroy), then
 * returns synchronously -- the VFS identity cache sits in front of us, so
 * misses are rare and the per-call connection matches libgk's own
 * one-private-connection-per-query model.
 *
 * Registration mirrors the winbind handler in smb.c (gated on
 * CHIMERA_ENABLE_LIBGK + winbind_enabled).  Authentication is NOT covered:
 * libgk defers AD authentication; NTLM/Kerberos auth stays on its existing
 * path.
 */

/* Handler entry point (same signature family as smb_wbclient_identity_handler). */
enum chimera_vfs_identity_status
smb_libgk_identity_handler(
    enum chimera_vfs_identity_key          key,
    uint32_t                               id,
    const char                            *name,
    struct chimera_vfs_identity_result    *out,
    void                                  *private_data);

/* Per-handler configuration.  private_data passed at registration. */
struct smb_libgk_config {
    char endpoint[108];   /* winbindd pipe path; <= GK_MAX_ENDPOINT_BYTES */
    char authority[64];   /* caller namespace label (e.g. winbind domain)  */
    char policy[64];      /* caller namespace label; "rid-policy"          */
};

/* Fill cfg with defaults: /run/samba/winbindd/pipe, authority/policy
 * placeholders.  Returns 0 on success, -1 if endpoint is invalid. */
int
smb_libgk_config_init(
    struct smb_libgk_config *cfg);

#endif /* SMB_LIBGK_H */
