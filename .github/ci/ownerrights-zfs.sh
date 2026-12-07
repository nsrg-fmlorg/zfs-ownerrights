#!/bin/sh
# OWNER_RIGHTS@ on ZFS with acltype=nfsv4.
#
#   ownerrights-zfs.sh local DIR      on the machine itself; the module is
#                                     loaded and zpool and zfs are on PATH
#   ownerrights-zfs.sh nfs DIR BUILD  inside the VM: load the module from
#                                     BUILD, then nfsd and each NFSv4 version
#   ownerrights-zfs.sh recv DIR BUILD STREAM
#                                     inside a VM whose kernel has the ACL
#                                     operations but not the principal:
#                                     receive a dataset that has the entry
#
# With SAVE set, "nfs" leaves a stream of its dataset there for "recv".
#
# DIR takes the pool images; "local" leaves them there, exported, for the
# job that imports them with the module from before the change.
set -u
MODE=$1
B=$2
. "$(dirname "$0")/ownerrights-lib.sh"
EXPECT=${EXPECT:-1}
uname -r
echo "EXPECT=$EXPECT"

if [ $MODE != local ]; then
	Z=$3
	PATH=$Z:$PATH
	insmod $Z/module/spl.ko || { echo "FAIL: spl"; exit 1; }
	insmod $Z/module/zfs.ko || { echo "FAIL: zfs"; exit 1; }
	mkdir -p $B
	mount -t tmpfs tmpfs $B
fi
# These tables are the ones from before system.nfs4_acl hid the entry: have
# it carry the entry, as RFC 8881 would.  xdacl-zfs.sh has the default.
for s in /proc/sys/fs/nfs4_acl_legacy_extended \
    /sys/module/zfs/parameters/zfs_nfs4acl_legacy_extended; do
	[ ! -e $s ] || echo 1 > $s
done
prep
mkdir -p $B
T=$B/tank
feat() { zpool get -H -o value feature@acl_owner_rights $1; }

truncate -s 512M $B/tank.img
zpool create -f -m $T tank $B/tank.img || { echo "FAIL: pool"; exit 1; }

if [ $MODE = recv ]; then
	LABEL="kernel without the principal"
	zfs recv -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
	    -o xattr=sa tank/r < $4; R=$?; echo "  recv rc=$R"
	want "the stream is received" $R 0
	zpool sync tank; echo "  feature: $(feat tank)"
	d=$T/r/or; f=$d/n
	ls -ln $d
	nfs4_getfacl $d | sed 's/^/    /'
	nfs4_getfacl $f | sed 's/^/    /'
	want "the entry is shown by name" "$(nori $f)" 1
	as m1 "chmod 600 $f"; want "owner chmod" "$(nz $R)" refused
	as m1 "nfs4_setfacl -a A::2003:r $f"; want "owner adds an ACE" "$(nz $R)" refused
	as m2 "echo 2 >> $f"; want "the other member writes" "$(nz $R)" 0
	nfs4_getfacl $f > $W/acl.txt
	as root "nfs4_setfacl -S $W/acl.txt $f"
	want "the copy back is refused, not stored as OWNER@" "$(nz $R)" refused
	want "the entry is still there" "$(nori $f)" 1
	: > $T/r/new
	as root "nfs4_setfacl -a A::OWNER_RIGHTS@:c $T/r/new"
	want "the entry cannot be set" "$(nz $R)" refused
	as root "chmod 660 $f"; want "root chmod" "$(nz $R)" 0
	want "the entry after root's chmod" "$(nori $f)" 1
	as m1 "umask 022; echo a > $d/new"
	nfs4_getfacl $d/new | sed 's/^/    /'
	want "a new file inherits the entry" "$(nori $d/new)" 1
	as m1 "chmod 600 $d/new"; want "owner chmod on the new file" "$(nz $R)" refused
	echo "fails=$fails"
	echo "PASS: the checks ran"
	exit 0
fi

LABEL="feature"
echo "feature after zpool create: $(feat tank)"
want "enabled on a new pool" "$(feat tank)" enabled
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
    -o xattr=sa tank/s
zfs create -o acltype=nfsv4 -o xattr=sa tank/d
zfs get -H -o name,property,value acltype,aclmode,aclinherit tank/s tank/d
chmod 755 $T/s $T/d

area "zfs local or" $T/s/or $T/s/or or
zpool sync tank
if [ -n "${SAVE:-}" ]; then
	zfs snapshot tank/s@or
	zfs send tank/s@or > $SAVE/or.zstream
	ls -l $SAVE/or.zstream
fi
LABEL="feature"
echo "feature after the first OWNER_RIGHTS@: $(feat tank)"
want "active once an ACL has the entry" "$(feat tank)" active

if [ $MODE = local ]; then
	area "zfs local full" $T/s/full $T/s/full full
	area "zfs local stock" $T/s/stock $T/s/stock stock
	area "zfs local default-props or" $T/d/or $T/d/or or

	echo; echo "##### other forms of the entry"
	LABEL="forms"
	mkdir $T/s/x; chown 2001:3000 $T/s/x
	# No entry grants read_acl here, not even the one for EVERYONE@.
	as root "nfs4_setfacl -s A::OWNER_RIGHTS@:y,A::OWNER@:rwaxtTnNy,A::EVERYONE@:rxtny $T/s/x"
	nfs4_getfacl $T/s/x | sed 's/^/    /'
	reads m1 $T/s/x
	want "read_acl is cancelled as well" "$(nz $R)" refused
	as m1 "chmod 700 $T/s/x"
	want "chmod with an entry that grants only synchronize" "$(nz $R)" refused
	as root "nfs4_setfacl -x 1 $T/s/x"
	nfs4_getfacl $T/s/x | sed 's/^/    /'
	reads m1 $T/s/x
	want "the owner reads the ACL once the entry is removed" "$(nz $R)" 0
	as m1 "chmod 700 $T/s/x"
	want "chmod once the entry is removed" "$(nz $R)" 0
	as root "nfs4_setfacl -a D::OWNER_RIGHTS@:C $T/s/x"
	as m1 "chmod 750 $T/s/x"
	want "a deny entry cancels too" "$(nz $R)" refused
	as root "nfs4_setfacl -a A::OWNER_RIGHTS@:cC $T/s/x"
	nfs4_getfacl $T/s/x | sed 's/^/    /'
	as m1 "chmod 755 $T/s/x"
	want "an entry that grants write_acl leaves the chmod" "$(nz $R)" 0
	nfs4_getfacl $T/s/x | sed 's/^/    /'
	echo "--- inherit-only on a directory does not bind the directory"
	mkdir $T/s/y; chown 2001:3000 $T/s/y
	as root "nfs4_setfacl -a A:fdi:OWNER_RIGHTS@:c $T/s/y"
	as m1 "chmod 750 $T/s/y"
	want "the directory itself" "$(nz $R)" 0
	as m1 "echo z > $T/s/y/z; chmod 600 $T/s/y/z"
	want "a file made in it" "$(nz $R)" refused
	nfs4_getfacl $T/s/y/z | sed 's/^/    /'
	echo "--- added to a file whose owner@ entry still grants write_acl"
	rm -f $T/s/e; echo e > $T/s/e; chown 2001:3000 $T/s/e
	as root "nfs4_setfacl -a A::OWNER_RIGHTS@:c $T/s/e"
	nfs4_getfacl $T/s/e | sed 's/^/    /'
	as m1 "chmod 600 $T/s/e"; echo "  first chmod: $(nz $R)"
	nfs4_getfacl $T/s/e | sed 's/^/    /'
	as m1 "chmod 644 $T/s/e"; echo "  second chmod: $(nz $R)"
	want "the chmod after the owner@ entry was remade" "$(nz $R)" refused
	echo "--- S_ISUID by an owner whose write_acl comes from an ACE"
	rm -f $T/s/full/u; as m1 "echo u > $T/s/full/u; chmod 4755 $T/s/full/u"
	echo "  mode $(stat -c %a $T/s/full/u)"

	echo; echo "##### the feature"
	LABEL="feature"
	fresh $T/s/or/f
	zfs snapshot tank/s@1
	zfs send tank/s@1 | zfs recv -o acltype=nfsv4 -o aclmode=passthrough \
	    -o xattr=sa tank/r; R=$?; echo "  send | recv rc=$R"
	want "send and receive in the same pool" $R 0
	zfs get -H -o value acltype,aclmode tank/r | tr '\n' ' '; echo
	nfs4_getfacl $T/r/or/f | sed 's/^/    /'
	want "OWNER_RIGHTS@ in the received file" "$(nori $T/r/or/f)" 1
	as m1 "chmod 600 $T/r/or/f"
	want "owner chmod in the received dataset" "$(nz $R)" refused
	# Linux enforces a ZFS ACL only under acltype=nfsv4.
	zfs set acltype=off tank/r
	as m1 "chmod 640 $T/r/or/f"; echo "  under acltype=off: $(nz $R)"
	want "acltype=off goes by the owner, as for any ACE" "$(nz $R)" 0
	zfs set acltype=nfsv4 tank/r
	nfs4_getfacl $T/r/or/f | sed 's/^/    /'
	want "the entry is still there back under nfsv4" "$(nori $T/r/or/f)" 1
	as m1 "chmod 600 $T/r/or/f"
	want "and cancels again" "$(nz $R)" refused

	truncate -s 256M $B/off.img
	zpool create -f -m $B/off -o feature@acl_owner_rights=disabled off $B/off.img
	echo "  pool off: $(feat off)"
	zfs create -o acltype=nfsv4 -o xattr=sa off/x; : > $B/off/x/f
	as root "nfs4_setfacl -a A::2003:r $B/off/x/f"
	want "disabled: a user entry is taken" "$(nz $R)" 0
	as root "nfs4_setfacl -a A::OWNER_RIGHTS@:c $B/off/x/f"
	want "disabled: the entry is refused" "$(nz $R)" refused
	want "disabled: nothing was stored" "$(nori $B/off/x/f)" 0
	o=$(zfs send tank/s@1 | zfs recv off/r 2>&1); R=$?
	echo "  recv into the pool without the feature rc=$R: $o" | cut -c1-200
	want "disabled: receive is refused" "$(nz $R)" refused
	zpool set feature@acl_owner_rights=enabled off
	as root "nfs4_setfacl -a A::OWNER_RIGHTS@:c $B/off/x/f"
	want "enabled afterwards: the entry is taken" "$(nz $R)" 0
	zpool sync off; echo "  pool off: $(feat off)"
	zpool destroy off; rm -f $B/off.img

	# For the module from before the change: one pool that has used the
	# feature, one that only has it enabled.
	truncate -s 256M $B/unused.img
	zpool create -f -m $B/unused unused $B/unused.img
	zfs create -o acltype=nfsv4 -o xattr=sa unused/x; : > $B/unused/x/f
	nfs4_setfacl -a A::2003:r $B/unused/x/f
	echo "  pool unused: $(feat unused)"
	fresh $T/s/or/f
	zpool export unused; zpool export tank
	ls -ls $B/*.img
	echo "fails=$fails"
	echo "PASS: the OWNER_RIGHTS@ tables were printed"
	[ "$fails" = 0 ]; exit
fi

nfsd_up $T $T/s 1
RAWBACK=${RAWBACK:-1}
for v in 4.0 4.1 4.2; do
	m=$B/m$v; mkdir $m
	if ! timeout 30 mount -t nfs -o vers=$v,nolock,actimeo=0 127.0.0.1:/s $m; then
		echo "FAIL: mount v$v"; continue
	fi
	area "zfs v$v or" $T/s/or$v $m/or$v or
	[ $v != 4.2 ] || {
		area "zfs v$v full" $T/s/full$v $m/full$v full
		area "zfs v$v stock" $T/s/stock$v $m/stock$v stock
	}
done

# The NFSv4.2 client mount, exported again.
mkdir $T/re $B/up
mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/s $T/re || echo "FAIL: mount lower"
exportfs -o rw,sync,no_root_squash,insecure,no_subtree_check,fsid=9 127.0.0.1:$T/re
if timeout 30 mount -t nfs -o vers=4.2,nolock,actimeo=0 127.0.0.1:/re $B/up; then
	area "zfs reexport or" $T/s/orre $B/up/orre or
	area "zfs reexport stock" $T/s/stockre $B/up/stockre stock
else
	echo "FAIL: mount of the re-export"
fi
echo "fails=$fails"
echo "PASS: the OWNER_RIGHTS@ tables were printed"
