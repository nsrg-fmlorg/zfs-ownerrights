#!/bin/ksh -p
# SPDX-License-Identifier: CDDL-1.0
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the text of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# https://opensource.org/license/CDDL-1.0.
#

. $STF_SUITE/include/libtest.shlib
. $STF_SUITE/tests/functional/acl/acl_common.kshlib

#
# DESCRIPTION:
#	In a directory whose ACL carries OWNER_RIGHTS@ a member owns the
#	files they create but can change neither their ACL nor their mode.
#	Root still can, and the entry survives root's chmod.
#

verify_runnable "global"

typeset d=$TESTDIR/dir.5

function cleanup
{
	rm -rf $d
	restore_tunable NFS4ACL_LEGACY_EXTENDED
}

log_assert "OWNER_RIGHTS@ takes write_acl and chmod from the owner"
log_onexit cleanup

# nfs4_setfacl writes system.nfs4_acl, which does not take the entry unless
# told to.  nfsv4_006_pos has the default.
tunable_exists NFS4ACL_LEGACY_EXTENDED || \
	log_unsupported "The kernel decides what system.nfs4_acl carries"
log_must save_tunable NFS4ACL_LEGACY_EXTENDED
log_must set_tunable32 NFS4ACL_LEGACY_EXTENDED 1

typeset gid=$(id -g $ZFS_ACL_STAFF1)
typeset uid2=$(id -u $ZFS_ACL_STAFF2)
log_must mkdir $d
log_must chown root:$ZFS_ACL_STAFF_GROUP $d
log_must chmod 770 $d
log_must nfs4_setfacl -a A:fdg:$gid:rwaDdxtTnNcy $d
log_must nfs4_setfacl -a A:fd:OWNER_RIGHTS@:c $d

log_must user_run $ZFS_ACL_STAFF1 "echo data > $d/f"
log_must eval "nfs4_getfacl $d/f | grep -q OWNER_RIGHTS@"
log_must user_run $ZFS_ACL_STAFF1 nfs4_getfacl $d/f
log_mustnot user_run $ZFS_ACL_STAFF1 chmod 600 $d/f
log_mustnot user_run $ZFS_ACL_STAFF1 nfs4_setfacl -a A::$uid2:r $d/f
log_must user_run $ZFS_ACL_STAFF2 "echo more >> $d/f"

log_must chmod 660 $d/f
log_must eval "nfs4_getfacl $d/f | grep -q OWNER_RIGHTS@"
log_mustnot user_run $ZFS_ACL_STAFF1 chmod 600 $d/f

# An entry that grants write_acl is not cancelled.
log_must nfs4_setfacl -a A::OWNER_RIGHTS@:C $d/f
log_must user_run $ZFS_ACL_STAFF1 chmod 664 $d/f

log_must zpool sync $TESTPOOL
log_must test "$(get_pool_prop feature@acl_owner_rights $TESTPOOL)" = active

log_pass "OWNER_RIGHTS@ takes write_acl and chmod from the owner"
