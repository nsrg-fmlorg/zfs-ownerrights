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
. "$(dirname "$0")/ownerrights-lib.sh"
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
	nfs4_setfacl -s "$aces" $T/s/$d; echo "nfs4_setfacl $d rc=$?"
	nfs4_getfacl $T/s/$d | sed 's/^/    /'
done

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
for d in or stock; do
	for f in $T/s/$d $T/s/$d/*; do
		echo "== ${f#$T/s/} $(stat -c '%a %u:%g' $f)"
		nfs4_getfacl $f | sed 's/^/    /'
	done
done
echo "PASS: served"
