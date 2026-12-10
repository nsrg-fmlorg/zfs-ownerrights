#!/bin/sh
# The tools that read and write ACLs on the server itself, on ZFS with
# acltype=nfsv4 on the runner's own kernel (the names are ZFS's handlers):
# Samba's vfs_nfs4acl_xattr built from zakinko/samba (SAMBA) beside the
# distribution's, cp and ls of coreutils with zakinko/gnulib (CU) beside
# the distribution's, and bsdtar, GNU tar and rsync as they are.  The ACL
# is read through system.nfs4_xdacl every time.  The last line is
# "unexpected: N".
#
#   tools-zfs.sh DIR SAMBA CU
set -u
B=$1; SAMBA=$2; CU=$3
. .github/ci/ownerrights-lib.sh
. .github/ci/xdacl-lib.sh
FS=zfs
U=0
ck() {
	if [ "$2" = "$3" ]; then echo "  ok: $1 ($2)"
	else echo "  UNEXPECTED: $1: got $2, want $3"; U=$((U + 1)); fi
}
run() { echo "\$ $*"; o=$("$@" 2>&1); r=$?; [ -z "$o" ] || printf '%s\n' "$o" | head -8 | sed 's/^/    /'; echo "    rc=$r"; return $r; }
line() { full "$1" | tr '\n' ' '; }
n() { full "$1" | grep -c -E 'OWNER_RIGHTS@|CREATOR_(OWNER|GROUP)@'; }
uname -r
prep
members
SW=/sys/module/zfs/parameters/zfs_nfs4acl_legacy_extended
echo "switch $(cat $SW)"
mkdir -p $B
truncate -s 512M $B/tank.img
zpool create -f -m $B/tank tank $B/tank.img || { echo "unexpected: pool"; exit 1; }
for d in s s2; do
	zfs create -o acltype=nfsv4 -o aclmode=passthrough -o aclinherit=passthrough -o xattr=sa tank/$d
	chmod 777 $B/tank/$d
done
mkdir -p $B/tmpfs; mount -t tmpfs tmpfs $B/tmpfs
S=$B/tank/s
F1="A::OWNER_RIGHTS@:c,A:g:3000:rwaxtncy,A::2003:rtncy,A::OWNER@:rwatTnNcCy,A::EVERYONE@:rtncy"
D1="A:fi:CREATOR_OWNER@:rwtncy,A:di:CREATOR_GROUP@:rtncy,A:fd:OWNER_RIGHTS@:c,A::OWNER@:$FULL,A::EVERYONE@:rxtncy"
F0="A:g:3000:rwaxtncy,A::OWNER@:rwatTnNcCy,A::EVERYONE@:rtncy"
src() {
	mkdir -p $1; rm -rf $1/f1 $1/d1 $1/f0
	echo f1 > $1/f1; chown 2001:3000 $1/f1; $XS -s "$F1" $1/f1
	mkdir $1/d1; chown 2001:3000 $1/d1; $XS -s "$D1" $1/d1 || echo "  (CREATOR_* not taken: $?)"
	echo f0 > $1/f0; chown 2001:3000 $1/f0; $XS -s "$F0" $1/f0
}
src $S/src
echo "  f1: $(line $S/src/f1)"
echo "  d1: $(line $S/src/d1)"
echo "  names listed: $(getfattr -m - -d $S/src/f1 2>/dev/null | grep -o '^system[^=]*' | tr '\n' ' ')"
ND1=$(n $S/src/d1)

echo; echo "### coreutils cp -p and ls -l"
for c in /usr/bin $CU; do
	for t in $B/tank/s2 $B/tmpfs; do
		D=$t/cp-$(echo $c | tr / _); rm -rf $D; mkdir -p $D
		run $c/cp -p $S/src/f1 $D/f1; r=$?; echo "    $(line $D/f1)"
		run $c/cp -pR $S/src/d1 $D/d1; echo "    $(line $D/d1)"
		if [ $t = $B/tank/s2 ]; then
			if [ $c = $CU ]; then ck "cp -p f1 (gnulib branch): entries" $(n $D/f1) 1
				ck "cp -pR d1 (gnulib branch): entries" $(n $D/d1) $ND1
			else ck "cp -p f1 (distribution): entries" $(n $D/f1) 0; fi
		fi
	done
done
L=$S/lsf; rm -f $L; echo l > $L; chmod 644 $L; $XS -a "A::OWNER_RIGHTS@:c" $L
echo "    $(line $L)"
echo "  distribution: $(ls -l $L | cut -c1-12)  branch: $($CU/ls -l $L | cut -c1-12)"
ck "ls -l (gnulib branch) shows +" "$($CU/ls -l $L | cut -c11)" "+"

echo; echo "### bsdtar, GNU tar, rsync as they are (no NFSv4 ACL code on Linux)"
X=$W/x; rm -rf $X; mkdir -p $X
run bsdtar -cf $X/b.tar -C $S/src f1; strings $X/b.tar | grep -a -o 'SCHILY.xattr.system[^=]*' | sort -u | sed 's/^/    /'
D=$B/tank/s2/bt; rm -rf $D; mkdir -p $D; run bsdtar -xpf $X/b.tar -C $D; echo "    $(line $D/f1)"
run tar --xattrs --xattrs-include='system.nfs4_*' -cf $X/g.tar -C $S/src f1
D=$B/tank/s2/gt; rm -rf $D; mkdir -p $D
run tar --xattrs --xattrs-include='system.nfs4_*' -xpf $X/g.tar -C $D; echo "    $(line $D/f1)"
D=$B/tank/s2/rs; rm -rf $D; mkdir -p $D
run rsync -aAX $S/src/f1 $D/; echo "    $(line $D/f1)"

echo; echo "### Samba vfs_nfs4acl_xattr"
SM=$W/samba
mkdir -p $SM
share() { # name xattr extra-line
	cat <<C
[$1]
	path = $S
	read only = no
	vfs objects = nfs4acl_xattr
	nfs4acl_xattr:encoding = nfs
	nfs4acl_xattr:version = 41
	nfs4acl_xattr:xattr_name = $2
	nfs4acl_xattr:nfs4_id_numeric = yes
	nfs4:mode = simple
	admin users = root
	$3
C
}
conf() {
	rm -rf $SM/*; mkdir -p $SM/priv $SM/lock $SM/state $SM/cache $SM/pid $SM/log
	{
	cat <<C
[global]
	server role = standalone server
	workgroup = WG
	netbios name = OR
	passdb backend = tdbsam
	private dir = $SM/priv
	lock directory = $SM/lock
	state directory = $SM/state
	cache directory = $SM/cache
	pid directory = $SM/pid
	ncalrpc dir = $SM/lock/ncalrpc
	log file = $SM/log/log.%m
	log level = 3 vfs:10
	interfaces = lo
	bind interfaces only = yes
	smb ports = 445
	disable spoolss = yes
	load printers = no
C
	share x system.nfs4_xdacl ''
	share o system.nfs4_acl ''
	share cn system.nfs4_xdacl 'nfs4:creator who = no'
	} > $SM/smb.conf
}
start() { # SBIN BIN
	conf
	printf 'pw\npw\n' | $2/smbpasswd -c $SM/smb.conf -s -a root >/dev/null
	printf 'pw\npw\n' | $2/smbpasswd -c $SM/smb.conf -s -a m1 >/dev/null
	$1/smbd -s $SM/smb.conf -D; sleep 3
	pgrep -a smbd | head -1
}
stop() { kill $(cat $SM/pid/smbd.pid) 2>/dev/null; sleep 2; }
reset() {
	rm -rf $S/f $S/d
	echo f > $S/f; chown 2001:3000 $S/f; $XS -s "$F1" $S/f
	mkdir $S/d; chown 2001:3000 $S/d; $XS -s "$D1" $S/d 2>/dev/null
}
# smb BIN SHARE LABEL: sets nsid na ns ng nco ncg nm
smb() {
	c="$1/smbcacls -U root%pw --numeric"
	echo; echo "##### $3: share $2"
	reset; echo "  f: $(line $S/f)"
	run $c //127.0.0.1/$2 f
	nsid=$($c //127.0.0.1/$2 f 2>/dev/null | grep -c '^ACL:S-1-3-4:')
	run $c -a 'ACL:S-1-22-1-2003:ALLOWED/0x0/R' //127.0.0.1/$2 f
	echo "  after -a: $(line $S/f)"; na=$(full $S/f | count)
	reset
	sd=$($c //127.0.0.1/$2 f 2>/dev/null | grep '^ACL:' | tr '\n' ',' | sed 's/,$//')
	run $c -S "$sd,ACL:S-1-22-1-2002:ALLOWED/0x0/R" //127.0.0.1/$2 f
	echo "  after -S: $(line $S/f)"; ns=$(full $S/f | count)
	rm -f $S/g; echo g > $S/g; chown 2001:3000 $S/g; $XS -s "$F0" $S/g
	run $c -a 'ACL:S-1-3-4:ALLOWED/0x0/0x00020000' //127.0.0.1/$2 g
	echo "  g: $(line $S/g)"; ng=$(full $S/g | count)
	run $c //127.0.0.1/$2 d
	sd=$($c //127.0.0.1/$2 d 2>/dev/null | grep '^ACL:' | tr '\n' ',' | sed 's/,$//')
	run $c -S "$sd" //127.0.0.1/$2 d
	echo "  d after -S as read: $(line $S/d)"
	nco=$(full $S/d | grep -c CREATOR_OWNER@); ncg=$(full $S/d | grep -c CREATOR_GROUP@)
	reset
	# F1 has an entry for 2003 already: count what the attempt adds.
	b=$(full $S/f | grep -c ':2003:')
	run $1/smbcacls -U m1%pw --numeric -a 'ACL:S-1-22-1-2003:ALLOWED/0x0/R' //127.0.0.1/$2 f
	nm=$(($(full $S/f | grep -c ':2003:') - b))
	echo "  counts: seen=$nsid add=$na set=$ns added=$ng creator_owner=$nco creator_group=$ncg owner_change=$nm"
}
echo "--- the distribution's Samba"
/usr/sbin/smbd --version
start /usr/sbin /usr/bin
smb /usr/bin o 'distribution, system.nfs4_acl'
ck "distribution o: not seen" $nsid 0
ck "distribution o: -a keeps it" $na 1
ck "distribution o: -S keeps it" $ns 1
smb /usr/bin x 'distribution, system.nfs4_xdacl (a share set up wrongly)'
ck "distribution x: written back without it" $ns 0
stop
echo "--- the branch's Samba"
$SAMBA/sbin/smbd --version
start $SAMBA/sbin $SAMBA/bin
smb $SAMBA/bin x 'branch, system.nfs4_xdacl'
ck "x: seen" $nsid 1
ck "x: -a keeps it" $na 1
ck "x: -S keeps it" $ns 1
ck "x: added from SMB" $ng 1
ck "x: the owner cannot change it" $nm 0
[ $ND1 = 3 ] && ck "x: CREATOR_OWNER@ kept (creator who = yes)" $nco 1
[ $ND1 = 3 ] && ck "x: CREATOR_GROUP@ kept (creator who = yes)" $ncg 1
smb $SAMBA/bin o 'branch, system.nfs4_acl'
ck "o: not seen" $nsid 0
ck "o: -S keeps it" $ns 1
ck "o: not added from SMB" $ng 0
smb $SAMBA/bin cn 'branch, system.nfs4_xdacl, nfs4:creator who = no'
[ $ND1 = 3 ] && ck "cn: CREATOR OWNER stored as OWNER@" $nco 0
[ $ND1 = 3 ] && ck "cn: CREATOR GROUP stored as GROUP@" $ncg 0
stop
echo "--- smbd log lines about the ACL"
grep -h -i -E 'special|unknown|owner rights|creator' $SM/log/log.* 2>/dev/null | sort | uniq -c | sort -rn | head -20
umount $B/tmpfs; zpool destroy tank
echo; echo "unexpected: $U"
