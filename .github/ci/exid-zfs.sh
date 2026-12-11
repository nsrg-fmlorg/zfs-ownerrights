#!/bin/sh
# The old and new views of an NFSv4 ACL on ZFS with acltype=nfsv4.
#
#   exid-zfs.sh local DIR      on the machine itself, a kernel without the
#                              ACL operations: the names are ZFS's handlers
#   exid-zfs.sh nfs DIR BUILD  inside the VM, a kernel with them: load the
#                              module from BUILD, then nfsd, and over NFS
#                              the EXCHANGE_ID flag decides the view
#
# The nfs4-acl-tools with --xdacl, pynfs and the nfs-utils that knows
# extwho= are under the build directory.
set -u
MODE=$1
B=$2
Z=${3:-$PWD}
cd $Z
. .github/ci/ownerrights-lib.sh
. .github/ci/exid-lib.sh
EXPECT=1; DACL=0; FS=zfs
# With the NFSv4 ACL operations ZFS has the dacl and the sacl too.
[ $MODE = nfs ] && DACL=1
XPY=$Z/.github/ci/xdacl.py
uname -r
if [ $MODE = nfs ]; then
	# exportfs and rpc.mountd from the nfs-utils that knows extwho=; the
	# rest, rpc.nfsd among them, as distributed (master's leaves 4.0 off).
	mkdir -p /run/nubin
	for t in exportfs rpc.mountd; do ln -sf $Z/.nfsutils/usr/sbin/$t /run/nubin/$t; done
	PATH=$Z:/run/nubin:$PATH
	insmod $Z/module/spl.ko || { echo "FAIL: spl"; exit 1; }
	insmod $Z/module/zfs.ko || { echo "FAIL: zfs"; exit 1; }
	mkdir -p $B
	mount -t tmpfs tmpfs $B
fi
prep
[ -x $XT/nfs4_getfacl ] || echo "FAIL: no nfs4-acl-tools with --xdacl in $XT"
SW=/proc/sys/fs/nfs4_acl_legacy_extended
[ -e $SW ] || SW=/sys/module/zfs/parameters/zfs_nfs4acl_legacy_extended
echo "switch: $SW"
echo 0 > $SW

mkdir -p $B
T=$B/tank
truncate -s 512M $B/tank.img
zpool create -f -m $T tank $B/tank.img || { echo "FAIL: pool"; exit 1; }
for d in s t; do
	zfs create -o acltype=nfsv4 -o aclmode=passthrough \
	    -o aclinherit=passthrough -o xattr=sa tank/$d
	chmod 755 $T/$d
done
S=$T/s
said() { dmesg | grep -c "$1: an ACL was set through system.nfs4_acl"; }
N0=$(said tank/s)

local_suite $S/l

LABEL="zfs local log"
dmesg | grep 'an ACL was set through' | tail -2 | sed 's/^/  /'
want "it was said once for the dataset" "$(($(said tank/s) - N0))" 1
N1=$(said tank/t)
echo a > $T/t/f; nfs4_setfacl -s "$A1,$A3" $T/t/f
nfs4_setfacl -a A::2003:r $T/t/f
want "nothing is said where nothing was kept" "$(($(said tank/t) - N1))" 0
$XS -s "$(shape first)" $T/t/f; nfs4_setfacl -a A::2003:r $T/t/f
nfs4_setfacl -a A::2003:w $T/t/f
want "and once for another dataset" "$(($(said tank/t) - N1))" 1

# A group area: the member cannot see what holds them, nor undo it.
LABEL="zfs local area"
d=$S/ar; mkdir $d; chown 0:3000 $d; chmod 770 $d
$XS -s "A::OWNER@:$FULL,A:fdg:3000:$GRP,A:fd:$OR:c" $d
want "the area is set by the xdacl" $? 0
$(who m1) sh -c "umask 022; echo a > $d/f"
echo "  whole:"; full $d/f | sed 's/^/    /'
echo "  old port:"; old $d/f | sed 's/^/    /'
want "the new file has the entry" "$(full $d/f | count)" 1
want "the old port does not show it" "$(old $d/f | count)" 0
as m1 "chmod 600 $d/f"; want "the owner's chmod" "$(nz $R)" refused
as m1 "nfs4_setfacl -s A::OWNER@:rwatTnNcCy $d/f"
want "the owner's ACL by the old port" "$(nz $R)" refused
as m1 "$XS -s A::OWNER@:rwatTnNcCy $d/f"
want "the owner's ACL by the xdacl" "$(nz $R)" refused
as root "nfs4_setfacl -s A::EVERYONE@:r $d/f"
# The inherited entry stands between the others: decided 2026-12-11 (b).
want "root replaces the ACL by the old port: refused" "$(nz $R)" refused
want "and the entry stays" "$(full $d/f | count)" 1
as m1 "chmod 600 $d/f"; want "the owner's chmod after that" "$(nz $R)" refused

# old-client-design 11.2: the mode comes from the whole ACL, so it can differ
# from what the entries an old port shows would give.  For the record.
echo a > $S/mo; $XS -s "A::$OR:rwxc,A::EVERYONE@:rtncy" $S/mo
echo "NOTE: zfs local: an entry with rwx: mode $(stat -c %a $S/mo), old port: $(old $S/mo | tr '\n' ' ')"

copies "zfs local" $S/cp

if [ $MODE = local ]; then
	echo 1 > $SW
	LABEL="zfs local, the old port carrying it"
	echo a > $S/both; $XS -s "$(shape mid)" $S/both
	want "the old port shows it" "$(old $S/both | count)" 1
	nfs4_setfacl -a A::2003:r $S/both
	want "and writes it back" "$(full $S/both | count)" 1
	nfs4_setfacl -s "$A1,$E1" $S/both
	want "and sets it" "$(full $S/both | count)" 1
	nfs4_setfacl -s "$A1" $S/both
	want "and removes it" "$(full $S/both | count)" 0
	echo 0 > $SW
	zpool destroy tank
	echo "fails=$fails"
	echo "PASS: the exid tables were printed"
	exit 0
fi

mkdir $B/lo $B/up $B/m4.0 $B/m4.1 $B/m4.2
# The fsid=0 root is B, as for tmpfs, so that the re-export of B/lo
# is /lo under it.
nfsd_up $B $S 1
EX=tank/s
( sleep 1500; echo "WATCHDOG: 25 minutes"; for p in /proc/[0-9]*; do
	st=$(awk '/^State:/ {print $2}' $p/status 2>/dev/null)
	[ "$st" = D ] || [ "$(cat $p/comm 2>/dev/null)" = nfs4_getfacl ] || continue
	echo "WATCHDOG: $(cat $p/comm) $st $(tr '\0' ' ' < $p/cmdline)"; sed 's/^/WATCHDOG:   /' $p/stack 2>/dev/null
done; dmesg | tail -40 | sed 's/^/WATCHDOG: dmesg /' ) &
WD=$!
nfs_suite
kill $WD 2>/dev/null
LABEL="zfs nfs log"
dmesg | grep 'an ACL was set through' | sed 's/^/  /'
echo "fails=$fails"
echo "PASS: the exid tables were printed"
