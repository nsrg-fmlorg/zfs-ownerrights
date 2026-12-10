#!/bin/sh
# draft-ietf-nfsv4-acls-update-06 on ZFS with acltype=nfsv4.
#
#   draft06-zfs.sh local DIR        on the runner's own kernel, as root: what
#                                   ZFS does by itself
#   draft06-zfs.sh nfs DIR BUILD    inside the VM, a kernel with the NFSv4
#                                   ACL operations: the same, then nfsd
#
# Every check prints PASS: or FAIL:; NOTE: lines are measurements that are
# printed and not judged.  The script ends with "PASS: draft06 done" only if
# it got to the end.
set -u
MODE=$1
B=$2
Z=${3:-$PWD}
cd $Z
C=$Z/.github/ci
A6="python3 $C/acl6.py"
XT=${XT:-$Z/.xdtools/bin}
fails=0
LABEL=draft06
uname -r

want() { # description, got, wanted
	if [ "$2" = "$3" ]; then echo "PASS: $LABEL: $1"
	else echo "FAIL: $LABEL: $1 (got '$2', want '$3')"; fails=$((fails + 1)); fi
}
has() { # description, haystack, needle
	case "$2" in *"$3"*) echo "PASS: $LABEL: $1" ;;
	*) echo "FAIL: $LABEL: $1 ('$3' not in '$2')"; fails=$((fails + 1)) ;; esac
}
hasnt() {
	case "$2" in *"$3"*) echo "FAIL: $LABEL: $1 ('$3' in '$2')"; fails=$((fails + 1)) ;;
	*) echo "PASS: $LABEL: $1" ;; esac
}
as() { u=$1; shift; setpriv --reuid $u --regid $u --clear-groups "$@"; }
ok() { "$@" >/dev/null 2>&1 && echo ok || echo no; }
P=/sys/module/zfs/parameters
param() { echo $2 > $P/zfs_$1; }
acl() { $A6 get "$1" ${2:-system.nfs4_xdacl} 2>&1 | tr '\n' ';'; }

if [ $MODE = nfs ]; then
	PATH=$Z:$PATH
	insmod $Z/module/spl.ko || { echo "FAIL: spl"; exit 1; }
	insmod $Z/module/zfs.ko || { echo "FAIL: zfs"; exit 1; }
	mkdir -p $B
	mount -t tmpfs tmpfs $B
fi
mkdir -p $B
T=$B/tank
truncate -s 512M $B/d6.img
zpool create -f -m $T tank $B/d6.img || { echo "FAIL: pool"; exit 1; }
zfs create -o acltype=nfsv4 -o xattr=sa tank/d
zfs create -o acltype=nfsv4 -o xattr=sa -o aclmode=passthrough \
    -o aclinherit=passthrough tank/p
zfs create -o acltype=nfsv4 -o xattr=sa -o aclmode=full tank/f
chmod 777 $T/d $T/p $T/f
D=$T/d

# 10.7.1, R18: the property value.
LABEL="aclmode=full"
want "zfs get" "$(zfs get -H -o value aclmode tank/f)" full

# 6.3, R4: the ACEs a mode makes.
LABEL="6.3 trivial"
echo a > $D/t; chmod 644 $D/t
a=$(acl $D/t)
echo "  $a"
mk() { $A6 mask $1 system.nfs4_xdacl $2; }
want "owner@: read_ext_attrs, write_ext_attrs" $(($(mk $D/t OWNER@) & 0x600000)) $((0x600000))
want "everyone@ with o+r: read_ext_attrs" $(($(mk $D/t EVERYONE@) & 0x600000)) $((0x200000))
want "no DELETE in owner@ (DELETE is in defall)" $(($(mk $D/t OWNER@) & 0x10000)) 0
param acl_trivial_old 1
echo a > $D/t0; chmod 644 $D/t0
echo "  old: $(acl $D/t0)"
want "acl_trivial_old=1: none" $(($(mk $D/t0 OWNER@) & 0x600000)) 0
param acl_trivial_old 0

# 10.10, R21: DEFAULTED on what is made with nothing to inherit.
LABEL="10.10 DEFAULTED"
has "a new file's flag" "$a" "flag 0x4"
$A6 set $D/t system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x120081:EVERYONE@"
has "after a write of the acl: PROTECTED, no DEFAULTED" "$(acl $D/t)" "flag 0x2;"

# 5.2, R1: an empty ACL.
LABEL="5.2 empty"
echo a > $D/e; chmod 640 $D/e
$A6 set $D/e system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x1:2003,0:0:0x120081:EVERYONE@"
m0=$(stat -c %a $D/e)
$A6 set $D/e system.nfs4_acl ""; want "an empty acl is taken" $? 0
a=$(acl $D/e system.nfs4_acl); echo "  $a"
hasnt "the named ACE is gone" "$a" "2003"
has "the mode's ACEs are there" "$a" "EVERYONE@"
want "the mode stays" "$(stat -c %a $D/e)" $m0

# 8.4.1, R12 and R13: flags.
LABEL="8.4.1 flags"
for f in 0x1 0x2 0x4 0x8; do
	want "flag $f on a file" "$(ok $A6 set $D/e system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:$f:1:2003")" no
done
mkdir $D/fi
want "INHERIT_ONLY alone on a directory" "$(ok $A6 set $D/fi system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0x8:1:2003")" no
$A6 set $D/fi system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x1200a7:EVERYONE@,0:0x1:0x1:2003"
mkdir $D/fi/sub
a=$(acl $D/fi/sub); echo "  $a"
has "FILE_INHERIT only goes to a directory as INHERIT_ONLY (10.11)" "$a" "0 0x89 0x1 2003"

# 8.3.1, R6: the new mask bits and the user xattrs.
LABEL="8.3.7-8 ext_attrs"
echo a > $D/x; chmod 666 $D/x; setfattr -n user.k -v 1 $D/x
$A6 set $D/x system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x120083:2001"
want "read_data without read_ext_attrs" "$(ok as 2001 getfattr -n user.k $D/x)" no
want "write_data without write_ext_attrs" "$(ok as 2001 setfattr -n user.k -v 2 $D/x)" no
$A6 set $D/x system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x720083:2001"
want "with read_ext_attrs" "$(ok as 2001 getfattr -n user.k $D/x)" ok
want "with write_ext_attrs" "$(ok as 2001 setfattr -n user.k -v 2 $D/x)" ok
$A6 set $D/x system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x120083:2001"
param acl_ext_attrs_old 1
want "acl_ext_attrs_old=1: read_data is enough" "$(ok as 2001 getfattr -n user.k $D/x)" ok
param acl_ext_attrs_old 0
has "kept as given" "$(acl $D/x system.nfs4_acl)" "0x120083 2001"
want "SACL_ACCESS in an ALLOW" "$(ok $A6 set $D/x system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x800000:2001")" no
want "SACL_ACCESS in an AUDIT" "$(ok $A6 set $D/x system.nfs4_acl "0:0:0x1f01ff:OWNER@,2:0x10:0x800000:2001")" ok
want "WRITE_RETENTION" "$(ok $A6 set $D/x system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x200:2001")" no

# 8.3.20, R5: delete needs the directory and the target.
LABEL="8.3.20 delete"
del() { # dir ACE for 2001, file ACE for 2001, expected new, expected old
	rm -rf $D/dl; mkdir $D/dl; echo a > $D/dl/f
	$A6 set $D/dl system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:$1:2001,0:0:0x1200a1:EVERYONE@"
	$A6 set $D/dl/f system.nfs4_acl "0:0:0x1f01ff:OWNER@${2:+,$2},0:0:0x120081:EVERYONE@"
	want "dir $1 file '$2'" "$(ok as 2001 rm -f $D/dl/f)" $3
	param acl_delete_old 1
	[ -e $D/dl/f ] || echo a > $D/dl/f
	$A6 set $D/dl/f system.nfs4_acl "0:0:0x1f01ff:OWNER@${2:+,$2},0:0:0x120081:EVERYONE@"
	want "dir $1 file '$2', acl_delete_old=1" "$(ok as 2001 rm -f $D/dl/f)" $4
	param acl_delete_old 0
}
# add_subdirectory+execute, the file allows delete: the directory decides now
del 0x120024 "0:0:0x10000:2001" no ok
# delete_child, the file denies delete: no either way
del 0x120060 "1:0:0x10000:2001" no no
# delete_child, the file says nothing: yes either way
del 0x120060 "" ok ok

# 8.3.6, R8: append-only, on the machine.
LABEL="8.3.6 append"
echo 0123456789 > $D/ap
$A6 set $D/ap system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x120085:2001,0:0:0x120081:EVERYONE@"
want "O_APPEND with append_data" "$(ok as 2001 sh -c "echo x >> $D/ap")" ok
want "O_WRONLY without write_data" "$(ok as 2001 dd if=/dev/zero of=$D/ap bs=1 count=1 conv=notrunc)" no

# 8.4.3, R15: CREATOR_OWNER@ and CREATOR_GROUP@.
LABEL="8.4.3 creator"
mkdir $D/cr
want "CREATOR_OWNER@ in effect" "$(ok $A6 set $D/cr system.nfs4_xdacl "0:0:0x1f01ff:OWNER@,0:0x3:0x3:CREATOR_OWNER@")" no
want "CREATOR_OWNER@ in the old port" "$(ok $A6 set $D/cr system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0xb:0x3:CREATOR_OWNER@")" no
$A6 set $D/cr system.nfs4_xdacl "0:0:0x1f01ff:OWNER@,0:0x3:0x1200a7:EVERYONE@,0:0xb:0x3:CREATOR_OWNER@,0:0xb:0x1:CREATOR_GROUP@"
want "set by the xdacl" $? 0
want "the old port does not show them" "$(acl $D/cr system.nfs4_acl | grep -c CREATOR)" 0
as 2001 sh -c "echo a > $D/cr/f"; as 2001 mkdir $D/cr/d
a=$(acl $D/cr/f); echo "  file: $a"
has "the file has the creator's ACE" "$a" "0 0x80 0x3 2001;"
has "and the group's" "$a" "0 0xc0 0x1 2001;"
hasnt "and no CREATOR_OWNER@" "$a" "CREATOR_OWNER@"
a=$(acl $D/cr/d); echo "  dir: $a"
has "the directory has the creator's ACE" "$a" "0 0x80 0x3 2001;"
has "and CREATOR_OWNER@ to hand on" "$a" "0 0x8b 0x3 CREATOR_OWNER@"

# 10.7.1, R20 and R18: what chmod leaves.
LABEL="10.7.1 chmod"
echo a > $T/p/or
$A6 set $T/p/or system.nfs4_xdacl "0:0:0x27:OWNER_RIGHTS@,0:0:0x1f01ff:OWNER@,0:0:0x120081:EVERYONE@"
chmod 600 $T/p/or
has "OWNER_RIGHTS@ left as it was" "$(acl $T/p/or)" "0 0x0 0x27 OWNER_RIGHTS@"
want "and the mode is what was set" "$(stat -c %a $T/p/or)" 600
param acl_mode_old 1
chmod 640 $T/p/or
a=$(acl $T/p/or); echo "  old: $a"
hasnt "acl_mode_old=1: rwx taken from it" "$a" "0 0x0 0x27 OWNER_RIGHTS@"
param acl_mode_old 0
F=$T/f/d; mkdir $F
# The xdacl carries no AUDIT ACE: that goes by the old port, which keeps
# OWNER_RIGHTS@ where it is.
$A6 set $F system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x3:2001,0:0x3:0x1:2002,0:0xb:0x1:2003,2:0x10:0x1:2004,0:0:0x120081:EVERYONE@"
want "the ACL for aclmode=full is set" $? 0
$A6 set $F system.nfs4_xdacl "0:0:0x20000:OWNER_RIGHTS@,0:0:0x1f01ff:OWNER@,0:0:0x3:2001,0:0x3:0x1:2002,0:0xb:0x1:2003,0:0:0x120081:EVERYONE@"
want "and OWNER_RIGHTS@ by the xdacl" $? 0
echo "  before: $(acl $F)"
chmod 750 $F
a=$(acl $F); echo "  full: $a"
hasnt "aclmode=full: the named ACE goes" "$a" " 2001;"
has "the inheritable one becomes inherit-only" "$a" "0 0xb 0x1 2002"
has "the inherit-only one stays" "$a" "0 0xb 0x1 2003"
has "AUDIT stays" "$(acl $F system.nfs4_acl)" "2 0x10 0x1 2004"
has "OWNER_RIGHTS@ stays" "$a" "0 0x0 0x20000 OWNER_RIGHTS@"
want "the mode" "$(stat -c %a $F)" 750

# 10.5, R17: the mode from the ACL.  0 (the default) computes it so when an
# ACL is set, and a chmod or a chown keeps the mode; 1 is the old way; 2
# computes by 10.5 after a chmod too.
LABEL="10.5 mode"
# rt <file> <label>: chmod to each of the 512 modes; $bad is how many differ
rt() {
	bad=0; list=
	for m in $(seq 0 511); do
		o=$(printf %o $m); chmod $o $1
		g=$(stat -c %a $1)
		[ "$(printf %o 0$g)" = "$o" ] || { bad=$((bad + 1)); [ $bad -le 8 ] && list="$list $o->$g"; }
	done
	echo "NOTE: $LABEL: $2: $bad of 512 modes come back different:$list"
}
# chowns <file> <label>: a chown after a chmod keeps the mode
chowns() {
	for o in 70 457 407 1 754 640; do
		chmod $o $1; chown 2001:2002 $1
		want "$2: chown after chmod $o" "$(stat -c %a $1)" $o
		chown 0:0 $1
	done
}
# setmode <file> <label> <want>: the mode of an ACL set (10.8)
setmode() {
	$A6 set $1 system.nfs4_acl "0:0:0x1:OWNER@,0:0:0x23:GROUP@,0:0:0x1:EVERYONE@"
	want "$2: the mode of an ACL set" "$(stat -c %a $1)" $3
}
echo a > $D/m
echo a > $T/p/mn
want "acl_mode_old is 0 by default" "$(cat $P/zfs_acl_mode_old)" 0
for old in 0 1 2; do
	param acl_mode_old $old
	rt $D/m "acl_mode_old=$old"
	[ $old = 2 ] || want "acl_mode_old=$old: every chmod comes back" $bad 0
	for o in 644 755 600 700 750 640 444 777 711; do
		chmod $o $D/m
		want "acl_mode_old=$old chmod $o" "$(stat -c %a $D/m)" $o
	done
	[ $old = 2 ] || chowns $D/m "acl_mode_old=$old"
	# named ACEs, which aclmode=passthrough keeps through each chmod
	$A6 set $T/p/mn system.nfs4_acl "0:0:0x1f01ff:OWNER@,0:0:0x3:2001,1:0:0x2:2002,0:0:0x120081:EVERYONE@"
	rt $T/p/mn "acl_mode_old=$old, named ACEs"
	[ $old = 2 ] || want "acl_mode_old=$old: with named ACEs too" $bad 0
	has "acl_mode_old=$old: the named ACEs stay" "$(acl $T/p/mn system.nfs4_acl)" "2002"
	# OWNER@ r, GROUP@ rwx, EVERYONE@ r: 10.5 gives 774, the old way 474
	[ $old = 1 ] && w=474 || w=774
	setmode $D/m "acl_mode_old=$old" $w
done
param acl_mode_old 0

if [ $MODE = local ]; then
	zpool destroy tank
	echo "fails=$fails"
	[ $fails = 0 ] && echo "PASS: draft06 done" || echo "FAIL: draft06: $fails"
	exit 0
fi

# Over NFS.  pynfs talks to nfsd; the kernel's own client mounts it.
mount -t tmpfs tmpfs /var/lib/nfs
mkdir -p /var/lib/nfs/rpc_pipefs /var/lib/nfs/v4recovery
touch /var/lib/nfs/etab /var/lib/nfs/rmtab
mount -t rpc_pipefs sunrpc /var/lib/nfs/rpc_pipefs
mount -t nfsd nfsd /proc/fs/nfsd
rpcbind -w 2>/dev/null || true
opts=rw,sync,no_root_squash,insecure,no_subtree_check
exportfs -o $opts,fsid=0,crossmnt 127.0.0.1:$T
exportfs -o $opts,fsid=1 127.0.0.1:$T/d
mkdir -p $D/py; chmod 777 $D/py
rpc.mountd
echo 10 > /proc/fs/nfsd/nfsv4leasetime
echo 10 > /proc/fs/nfsd/nfsv4gracetime
NP=/sys/module/nfsd/parameters
LABEL="10.10 exclusive"
want "excl_create_acl is off by default" "$(cat $NP/excl_create_acl)" N
server() { # acl_choice the-flag excl_create_acl
	rpc.nfsd 0
	echo $1 > $NP/acl_choice
	[ $2 = Y ] && echo 0x800 > $NP/exchid_extwho || echo 0 > $NP/exchid_extwho
	echo $3 > $NP/excl_create_acl
	rpc.nfsd 8
	sleep 12
	echo "== acl_choice=$1 exchid_extwho=$(cat $NP/exchid_extwho) excl_create_acl=$3"
}
# pynfs <label> <codes> with D6_* in the environment
pynfs() {
	l=$1; shift
	(cd .pynfs/nfs4.1 && env -u D6_IDNAME ${D6I:+D6_IDNAME=$D6I} timeout 600 ./testserver.py 127.0.0.1:/d/py \
	    --maketree --nocleanup --minorversion=1 --uid=0 --gid=0 "$@") > $B/d6py.txt 2>&1
	grep -E '^D6[A-Z0-9]+ ' -A1 $B/d6py.txt | grep -v '^--' | paste - - |
	    cut -c1-400 | sed "s/^/  $l: /"
	grep '^D6' $B/d6py.txt | grep -v ': PASS\|: FAIL\|: WARN\|: OMIT' | head -20 | sed "s/^/  $l: /"
	grep -E '^D6[A-Z0-9]+ (bits|file|dir|acl|new|status)' $B/d6py.txt | head
	n=$(grep -c ': PASS$' $B/d6py.txt); x=$(grep -Ec ': (FAILURE|WARNING)$' $B/d6py.txt)
	LABEL="pynfs $l"; want "tests that did not pass" "$x" 0
	[ "$n" != 0 ] || { echo "FAIL: pynfs $l ran nothing"; tail -20 $B/d6py.txt; fails=$((fails + 1)); }
}
[ -d .pynfs/nfs4.1 ] || echo "FAIL: no pynfs"

server Y Y Y
D6_FS=zfs D6_CHOICE=1 D6_EXTWHO=0x800 D6_EXCLACL=1 pynfs "all" \
    D6CH1 D6CH2 D6CH3 D6ER1 D6ER2 D6E1 D6D1 D6M1 D6F1 D6F2 D6W1 D6W2 D6W3 \
    D6W4 D6S1 D6X1 D6T1 D6A1 D6DA
server N Y Y
D6_FS=zfs D6_CHOICE=0 D6_EXTWHO=0x800 pynfs "no ACL_Choice" D6CH1 D6ER1 D6ER2 D6W2
server Y Y N
D6_FS=zfs D6_CHOICE=1 D6_EXTWHO=0x800 D6_EXCLACL=0 pynfs "excl_create_acl=N" D6X1
param acl_delete_old 1
server Y Y Y
D6_FS=zfs D6_CHOICE=1 D6_EXTWHO=0x800 D6_DELOLD=1 pynfs "acl_delete_old=1" D6CH2 D6DA
param acl_delete_old 0
zfs set aclmode=full tank/d
D6_FS=zfs D6_CHOICE=1 D6_EXTWHO=0x800 D6_SMBIT=10 pynfs "aclmode=full" D6CH2
zfs set aclmode=passthrough tank/d
D6_FS=zfs D6_CHOICE=1 D6_EXTWHO=0x800 D6_SMBIT=9 pynfs "aclmode=passthrough" D6CH2
zfs inherit aclmode tank/d

# 8.4.1, R10: a user name with IDENTIFIER_GROUP, where idmapd answers.
if [ -n "${D6_IDNAME:-}" ] && command -v rpc.idmapd >/dev/null; then
	echo N > $NP/nfs4_disable_idmapping
	# In the foreground, so that why it stops shows.
	rpc.idmapd -f -vvv -S > $B/idmapd.log 2>&1 &
	sleep 3
	sed 's/^/  idmapd.log: /' $B/idmapd.log | head -20
	# What nfsd looked up before idmapd ran is cached.
	for c in nametoid idtoname; do
		date +%s > /proc/net/rpc/nfs4.$c/flush
	done
	echo "  idmapd: $(pgrep -l rpc.idmapd)"
	D6_FS=zfs D6I=$D6_IDNAME pynfs "idmapd" D6I1
	a=$(acl $(find $D/py -name 'D6I1*' | head -1) system.nfs4_acl)
	echo "  on the server: $a"
	LABEL="8.4.1 identifier group"
	has "kept as the user" "$a" "0 0x0 0x1 $(id -u ${D6_IDNAME%@*})"
	echo Y > $NP/nfs4_disable_idmapping
else
	echo "NOTE: 8.4.1 identifier group: no idmapd, not run"
fi

# The kernel's client reads ACL_Choice; the tools show it.  It sets the
# flag, so system.nfs4_xdacl is the dacl and shows CREATOR_OWNER@.
LABEL="client"
echo 0x800 > /sys/module/nfs/parameters/exchid_extwho
server Y Y Y
for v in 4.0 4.2; do
	mkdir -p $B/m$v
	mount -t nfs -o vers=$v,nolock,actimeo=0 127.0.0.1:/d $B/m$v || echo "FAIL: mount $v"
done
c=$($A6 choice $B/m4.2/t 2>&1 | tr '\n' ';'); echo "  4.2: $c"
has "4.2: the bits" "$c" "bits 0x"
has "4.2: TSUPP" "$c" "TSUPP 0xf;"
want "4.0: no ACL_Choice" "$(ok getfattr -n system.nfs4_acl_choice $B/m4.0/t)" no
if [ -x $XT/nfs4_getfacl ]; then
	o=$($XT/nfs4_getfacl --choice $B/m4.2/t 2>&1); echo "$o" | sed 's/^/  tool: /'
	has "nfs4_getfacl --choice" "$o" "ORIGHTSWHO"
	o=$($XT/nfs4_getfacl --xdacl $B/m4.2/cr/d 2>&1); echo "$o" | sed 's/^/  tool: /'
	has "nfs4_getfacl shows CREATOR_OWNER@" "$o" "CREATOR_OWNER@"
fi
# 10.5 over NFS: chmod and chown keep the mode, an ACL set has 10.5's.
LABEL="10.5 mode, nfs"
echo a > $B/m4.2/nm
rt $B/m4.2/nm "nfs 4.2"
want "nfs: every chmod comes back" $bad 0
chowns $B/m4.2/nm "nfs"
echo a > $B/m4.2/ns
$A6 set $B/m4.2/ns system.nfs4_acl "0:0:0x1:OWNER@,0:0:0x23:GROUP@,0:0:0x1:EVERYONE@"
want "nfs: the mode of an ACL set" "$(stat -c %a $B/m4.2/ns)" 774
umount $B/m4.0 $B/m4.2
server N Y Y
mount -t nfs -o vers=4.2,nolock 127.0.0.1:/d $B/m4.2
want "acl_choice=N: no ACL_Choice" "$(ok getfattr -n system.nfs4_acl_choice $B/m4.2/t)" no
umount $B/m4.2

echo "fails=$fails"
[ $fails = 0 ] && echo "PASS: draft06 done" || echo "FAIL: draft06: $fails"
