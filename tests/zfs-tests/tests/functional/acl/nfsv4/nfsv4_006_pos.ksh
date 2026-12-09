#!/bin/ksh -p
# SPDX-License-Identifier: CDDL-1.0
#
# This file and its contents are supplied under the terms of the
# Common Development and Distribution License ("CDDL"), version 1.0.
# You may only use this file in accordance with the terms of version
# 1.0 of the CDDL.
#
# A full copy of the CDDL should have accompanied this
# source.  A copy of the CDDL is also available via the Internet at
# https://opensource.org/license/CDDL-1.0.
#

. $STF_SUITE/include/libtest.shlib
. $STF_SUITE/tests/functional/acl/acl_common.kshlib

#
# DESCRIPTION:
#	system.nfs4_acl neither shows nor takes an OWNER_RIGHTS@ entry, and
#	an ACL written through it keeps the entry where it was.
#	system.nfs4_xdacl shows it and sets what it is given.
#

verify_runnable "global"

typeset f=$TESTDIR/file.6

function cleanup
{
	rm -f $f
}

# One nfsace4 (RFC 8881 6.2.1) in hex: type, flag, mask, who.
function ace
{
	typeset who=$4 hex
	typeset -i pad=$(( (4 - ${#who} % 4) % 4 ))

	hex=$(printf '%08x%08x%08x%08x' $1 $2 $3 ${#who})
	hex+=$(printf '%s' "$who" | od -An -tx1 | tr -d ' \n')
	while ((pad-- > 0)); do
		hex+=00
	done
	echo $hex
}

function xdacl
{
	getfattr --absolute-names -e hex -n system.nfs4_xdacl $f | \
	    sed -n 's/^system.nfs4_xdacl=0x//p'
}

log_assert "system.nfs4_acl keeps OWNER_RIGHTS@ from those who do not know it"
log_onexit cleanup

tunable_exists NFS4ACL_LEGACY_EXTENDED || \
	log_unsupported "The kernel decides what system.nfs4_acl carries"

typeset owner=$(ace 0 0 0x1601bf OWNER@)
typeset rights=$(ace 0 0 0x20000 OWNER_RIGHTS@)
typeset every=$(ace 0 0 0x120081 EVERYONE@)
typeset uid=$(id -u $ZFS_ACL_STAFF1)

# The flag word of a dacl (RFC 8881 6.4.3.2), the count, the entries.
typeset whole=0000000000000003$owner$rights$every
# A write by system.nfs4_acl sets ACL_PROTECTED (draft-ietf-nfsv4-acls-update
# 8.2.3): the same entries with that flag.
typeset protected=00000002${whole#00000000}
log_must touch $f
log_must setfattr -n system.nfs4_xdacl -v 0x$whole $f
log_must test "$(xdacl)" = $whole

# The old name shows the other two.
log_must eval "nfs4_getfacl $f | grep -q EVERYONE@"
log_mustnot eval "nfs4_getfacl $f | grep -q OWNER_RIGHTS@"

# What was read goes back, and nothing changes.
typeset acl=$(getfattr --absolute-names -e hex -n system.nfs4_acl $f | \
    sed -n 's/^system.nfs4_acl=//p')
log_must setfattr -n system.nfs4_acl -v $acl $f
log_must test "$(xdacl)" = $protected

# An entry added in front leaves it behind one entry, as it was.
log_must nfs4_setfacl -a A::$uid:r $f
log_must test "$(xdacl)" = \
    0000000200000004$(ace 0 0 0x1 $uid)$rights$owner$every

# Everything else replaced, it is still there.
log_must nfs4_setfacl -s A::EVERYONE@:r $f
log_must eval "xdacl | grep -q $rights"

# The old name does not take the entry.
log_mustnot nfs4_setfacl -a A::OWNER_RIGHTS@:c $f

# The new name removes it.
log_must setfattr -n system.nfs4_xdacl -v 0x0000000000000001$every $f
log_mustnot eval "xdacl | grep -q $rights"

log_pass "system.nfs4_acl keeps OWNER_RIGHTS@ from those who do not know it"
