#!/bin/sh
# Inside the VM: ZFS, nfsd and two group areas for a client outside the VM.
#
#   ownerrights-serve.sh DIR BUILD FLAGS
#
# Touches FLAGS/ready when the export is up, waits for FLAGS/done, and then
# prints every file of the areas as the server has it.
set -u
B=$1
Z=$2
FLAGS=$3
cd $Z
. .github/ci/ownerrights-lib.sh
. .github/ci/exid-lib.sh
uname -r
PATH=$Z:$PATH
insmod $Z/module/spl.ko || { echo "FAIL: spl"; exit 1; }
insmod $Z/module/zfs.ko || { echo "FAIL: zfs"; exit 1; }

# The address QEMU's user network expects of its guest.
for i in /sys/class/net/*; do
	n=${i##*/}
	[ $n != lo ] || continue
	ip link set $n up
	ip addr add 10.0.2.15/24 dev $n
done
ip route add default via 10.0.2.2
ip -br addr

mkdir -p $B
mount -t tmpfs tmpfs $B
T=$B/tank
truncate -s 512M $B/tank.img
zpool create -f -m $T tank $B/tank.img || { echo "FAIL: pool"; exit 1; }
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
    -o xattr=sa tank/s
chmod 755 $T/s

for d in or stock; do
	mkdir $T/s/$d; chown 0:3000 $T/s/$d; chmod 770 $T/s/$d
	aces="A::OWNER@:$FULL,A:fdg:3000:$GRP"
	[ $d = stock ] || aces="$aces,A:fd:OWNER_RIGHTS@:c"
	# The clients are old ones; the entry goes in by the xdacl.
	$XS -s "$aces" $T/s/$d; echo "nfs4_setfacl --xdacl $d rc=$?"
	full $T/s/$d | sed 's/^/    /'
done
echo "exchid_extwho=$(cat /sys/module/nfsd/parameters/exchid_extwho) legacy_extended=$(cat /proc/sys/fs/nfs4_acl_legacy_extended)"

NFSCLIENT='*'
nfsd_up $T $T/s 1
exportfs -v
: > $FLAGS/ready

i=0
while [ ! -e $FLAGS/done ] && [ $i -lt 360 ]; do
	sleep 5
	i=$((i + 1))
done
echo "waited $((i * 5))s"

echo "##### as the server has it"
all=0; with=0
for d in or stock; do
	for f in $T/s/$d $T/s/$d/* $T/s/$d/*/*; do
		[ -e "$f" ] || continue
		echo "== ${f#$T/s/} $(stat -c '%a %u:%g' $f)"
		full $f | sed 's/^/    /'
		[ $d = or ] || continue
		all=$((all + 1))
		[ "$(full $f | count)" = 0 ] || with=$((with + 1))
	done
done
dmesg | grep 'an ACL was set through' | sed 's/^/  /'
echo "in the area: $all, with OWNER_RIGHTS@: $with"
if [ $all = $with ]; then echo "PASS: every one still has the entry"
else echo "FAIL: $((all - with)) lost the entry"; fi
echo "PASS: served"
