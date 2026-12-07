#!/bin/sh
# A Linux NFSv4 client as distributed: the runner's own kernel and its
# nfs4-acl-tools, neither of which knows of the xdacl.  As root, everything
# an administrator there might do to an ACL in the area.
#
#   xdacl-linux-client.sh VERS PORT
V=$1
PORT=$2
m=/mnt/xs$V
w=$(mktemp -d)
uname -r
dpkg-query -W nfs4-acl-tools 2>/dev/null
mkdir -p $m
mount -t nfs -o vers=$V,port=$PORT,nolock,actimeo=0 127.0.0.1:/s $m || {
	echo "FAIL: mount $V"; exit 1; }
d=$m/or; n=0
echo "##### Linux $V client as distributed"
nfs4_getfacl $d
if nfs4_getfacl $d | grep -q OWNER_RIGHTS@; then
	echo "FAIL: linux $V: the directory shows the entry"
else
	echo "PASS: linux $V: the directory does not show the entry"
fi
# op <description> <command with @F for the file>
op() {
	n=$((n + 1)); f=$d/l$V-$n
	echo a > $f
	if nfs4_getfacl $f | grep -q OWNER_RIGHTS@; then
		echo "FAIL: linux $V: $1: the entry is shown"
	fi
	sh -c "$(echo "$2" | sed -e "s#@F#$f#g" -e "s#@W#$w#g")" > $w/out 2>&1; r=$?
	echo "  rc=$r $1"
	head -3 $w/out | sed 's/^/    /'
}
op "text copy back" "nfs4_getfacl @F > @W/a.txt; nfs4_setfacl -S @W/a.txt @F"
op "raw copy back" 'v=$(getfattr -e hex -n system.nfs4_acl @F | sed -n "s/^system.nfs4_acl=//p"); setfattr -n system.nfs4_acl -v $v @F'
op "add in front" "nfs4_setfacl -a A::2003:r @F"
op "remove the first" "nfs4_setfacl -x 1 @F"
op "replace" "nfs4_setfacl -s A::EVERYONE@:r @F"
op "empty" "setfattr -n system.nfs4_acl -v 0x00000000 @F"
op "chmod" "chmod 600 @F"
op "cp -a to the area" "cp -a @F @F.copy"
op "set the entry" "nfs4_setfacl -a A::OWNER_RIGHTS@:c @F"
[ $r != 0 ] && echo "PASS: linux $V: the entry cannot be set" ||
	echo "FAIL: linux $V: the entry was set"
getfattr -n system.nfs4_xdacl $d 2>&1 | head -2 | sed 's/^/    /'
umount $m
rm -rf $w
