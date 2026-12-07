#!/bin/sh
# A FreeBSD NFSv4 client on the group areas the Linux server made.
#
#   ownerrights-fbsd-client.sh MINOR PORT
#
# Each action gets a file of its own, f<MINOR>-<n>, so that the server can
# show afterwards what became of it.
V=$1
PORT=$2
m=/mnt/or
uname -a

pw groupshow proj >/dev/null 2>&1 || {
	pw groupadd proj -g 3000
	pw groupadd solo -g 3001
	pw groupadd m1 -g 2001
	pw groupadd m2 -g 2002
	pw groupadd out -g 2003
	pw useradd m1 -u 2001 -g 2001 -G proj,solo -d /nonexistent -s /bin/sh
	pw useradd m2 -u 2002 -g 2002 -G proj -d /nonexistent -s /bin/sh
	pw useradd out -u 2003 -g 2003 -d /nonexistent -s /bin/sh
	printf 'xx\n' > /var/tmp/src; chmod 644 /var/tmp/src
	mkdir -p /var/tmp/tt; cp -p /var/tmp/src /var/tmp/tt/f
	tar -cf /var/tmp/t.tar -C /var/tmp/tt f
}
# Without nfsuserd the names are the numbers, both ways.
sysctl vfs.nfs.enable_uidtostring=1

mkdir -p $m
mount -t nfs -o nfsv4,minorversion=$V,port=$PORT,tcp 127.0.0.1:/s $m || {
	echo "FAIL: mount 4.$V"; exit 1; }
mount | grep " $m "

as() {
	o=$(timeout 60 su -m $1 -c "$2" 2>&1 </dev/null); r=$?
	echo "  rc=$r $1: $2"
	[ -z "$o" ] || echo "$o" | head -6 | sed 's/^/    out: /' | cut -c1-150
}
# op <user> <command with @F for the file>
op() {
	u=$1; shift
	n=$((n + 1)); f=$d/f$V-$n
	su -m m1 -c "umask 022; echo a > $f"
	as $u "$(echo "$*" | sed "s#@F#$f#g")"
	ls -l $f 2>&1 | sed 's/^/    /'
}

for a in or stock; do
	d=$m/$a; n=0
	echo; echo "##### FreeBSD 4.$V client, area $a"
	as root "getfacl $d"
	op m1 "getfacl @F"
	op root "getfacl @F"
	op m1 "chmod 600 @F"
	op m1 "chmod 666 @F"
	op m2 "chmod 666 @F"
	op m1 "setfacl -m u:2003:rw::allow @F"
	op root "setfacl -m u:2003:r::allow @F"
	op root "getfacl -q @F > /var/tmp/acl.txt; setfacl -b -M /var/tmp/acl.txt @F"
	op root "setfacl -b @F"
	op m1 "chgrp solo @F"
	op m1 "echo 1 >> @F"
	op m2 "echo 2 >> @F"
	op m1 "cp /var/tmp/src @F"
	op m1 "cp -p /var/tmp/src @F"
	op m1 "install -m 640 /var/tmp/src @F"
	op m1 "sed -i '' s/a/b/ @F"
	op m1 "echo new > $d/t$V && mv $d/t$V @F"
	op m2 "echo new > $d/t$V && mv $d/t$V @F"
	op root "chmod 660 @F"
	as m1 "tar -xpf /var/tmp/t.tar -C $d"; ls -l $d/f | sed 's/^/    /'
	as m1 "mktemp $d/x$V.XXXXXX"; ls -l $d/x$V.* | sed 's/^/    /'
	as m1 "mkdir $d/sub$V && echo s > $d/sub$V/s && chmod 600 $d/sub$V/s"
done
umount $m
