#!/bin/sh
# Where a hidden ACE goes when an old client writes an ACL back: the 104
# cases of xorder.py on ZFS, over NFS, with the given zfs module.
#
#   xorder-zfs.sh DIR BUILD RULE
#
# RULE is what nfsd is set to: k, as before 2026-12-11 (nfsd's
# keep_hidden_in_place=N leaves it to ZFS), or b (Y, the default).
set -u
B=$1; Z=$2; RULE=$3; M=$Z/module
cd $Z
. .github/ci/ownerrights-lib.sh
mkdir -p /run/nubin
for t in exportfs rpc.mountd; do ln -sf $Z/.nfsutils/usr/sbin/$t /run/nubin/$t; done
PATH=$Z:/run/nubin:$PATH
uname -r
insmod $M/spl.ko || { echo "FAIL: spl"; exit 1; }
insmod $M/zfs.ko || { echo "FAIL: zfs"; exit 1; }
mkdir -p $B; mount -t tmpfs tmpfs $B
truncate -s 512M $B/tank.img
zpool create -f -m $B/tank tank $B/tank.img || { echo "FAIL: pool"; exit 1; }
zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough \
    -o xattr=sa tank/x
chmod 777 $B/tank/x
members
# 2000 owns the directories, in the group as the others; without it in
# passwd, rpc.mountd's manage-gids leaves it no group.
grep -q '^o0:' /run/or.passwd || echo 'o0:x:2000:3000::/run:/bin/sh' >> /run/or.passwd
# In place: /etc/group is a bind of this very file.
sed 's/^proj:x:3000:m1,m2.*/proj:x:3000:m1,m2,o0/' /run/or.group > /run/or.group.new
cat /run/or.group.new > /run/or.group
echo 0x800 > /sys/module/nfsd/parameters/exchid_extwho
[ $RULE = k ] && echo N > /sys/module/nfsd/parameters/keep_hidden_in_place
echo "keep_hidden_in_place=$(cat /sys/module/nfsd/parameters/keep_hidden_in_place)"
nfsd_up $B $B/tank/x 1
cp .github/ci/xorder.py .pynfs/nfs4.1/
(cd .pynfs/nfs4.1 && timeout 1800 python3 xorder.py tank/x $RULE 0x800) > $B/xorder.txt 2>&1
echo "rc=$?"
grep -E '^### |FAILED' $B/xorder.txt | head -40
sed -n '/^what kind cases mismatched/,$p' $B/xorder.txt
n=$(sed -n 's/^mismatched: //p' $B/xorder.txt)
if [ "$n" = 0 ]; then echo "PASS: xorder rule $RULE"; else echo "FAIL: xorder rule $RULE: ${n:-no result}"; tail -20 $B/xorder.txt; fi
