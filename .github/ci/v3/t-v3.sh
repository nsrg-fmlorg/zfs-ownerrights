#!/bin/sh
# t-v3.sh MNT LABEL [nfsacl]: the members on an NFSv3 mount, in the areas
# v3or-LABEL (OWNER_RIGHTS@ read_acl only) and v3st-LABEL (the same
# without it) that sareas.sh made on the server.  Every action has a file
# of its own, so the ACL the server holds afterwards (sdump.sh) is the
# ACL after that action.  Run as root; the members are m1 (owner, proj),
# m2 (proj) and out (not in proj), by number as AUTH_SYS carries them.
# With nfsacl, the POSIX ACL tools are tried as well (the Linux client's
# NFSACL side band, or its absence).
M=$1; L=$2; NA=${3:-}
as() { # user command
	o=$(timeout 60 su -m "$1" -c "$2" 2>&1 </dev/null); r=$?
	echo "  rc=$r $1: $2" | cut -c1-140
	[ -z "$o" ] || echo "$o" | head -3 | sed 's/^/    out: /' | cut -c1-150
}
st() { # path: as the client sees it
	if [ -e "$1" ]; then
		echo "    client: $(ls -ldn "$1" | awk '{print $1, $3":"$4}')"
	else echo "    client: $1 is not there"; fi
}
mk() { as m1 "umask 002; echo a > $1"; }
act() { # area name user command (with F for the file)
	f=$1/$2; mk $f
	c=$(echo "$4" | sed "s|F|$f|g")
	as $3 "$c"; st $f
}
uname -sr
mount | grep " $M " || mount | grep "$M"
for A in $M/v3or-$L $M/v3st-$L; do
	echo; echo "##### $A"
	st $A
	act $A chmod-m1-600 m1 'chmod 600 F'
	act $A chmod-m1-660 m1 'chmod 660 F'
	act $A chmod-m1-777 m1 'chmod 777 F'
	act $A chmod-m2-666 m2 'chmod 666 F'
	act $A chmod-out-666 out 'chmod 666 F'
	act $A chmod-root-640 root 'chmod 640 F'
	act $A chgrp-m1-solo m1 'chgrp 3001 F'
	act $A chgrp-m1-proj m1 'chgrp 3000 F'
	act $A chown-m1-m2 m1 'chown 2002 F'
	act $A utime-m1 m1 'touch -t 202001010000 F'
	act $A utime-m2 m2 'touch -t 202001010000 F'
	act $A utime-out out 'touch -t 202001010000 F'
	act $A touch-m2 m2 'touch F'
	act $A trunc-m1 m1 ': > F'
	act $A trunc-m2 m2 ': > F'
	act $A trunc-out out ': > F'
	echo "--- reading and writing"
	f=$A/rw; mk $f
	for u in m1 m2 out; do
		as $u "test -r $f && echo access-r; test -w $f && echo access-w; test -x $f && echo access-x; true"
		as $u "cat $f"
		as $u "echo $u >> $f"
	done
	as root "cat $f"
	echo "--- creating"
	as m1 "umask 022; echo n > $A/new-022"
	as m1 "umask 077; echo n > $A/new-077"
	as m1 "umask 022; mkdir $A/dir-022"
	as m2 "umask 022; echo s > $A/dir-022/sub"
	as m1 "umask 022; set -C; echo x > $A/excl-022"
	as m1 "umask 077; set -C; echo x > $A/excl-077"
	as m1 "set -C; echo x > $A/excl-022"
	as out "umask 022; echo n > $A/new-out"
	for x in new-022 new-077 dir-022 dir-022/sub excl-022 excl-077 new-out; do st $A/$x; done
	as m1 "chmod 600 $A/new-022"
	as m1 "chmod 600 $A/excl-022"
	if [ -n "$NA" ]; then
		echo "--- POSIX ACL tools"
		mk $A/pacl
		echo "    getfacl (GETACL) as m1:"
		su -m m1 -c "getfacl -n $A/pacl" 2>&1 | sed 's/^/      /'
		act $A pacl-m1-m m1 'setfacl -m u:2003:rw F'
		act $A pacl-m1-b m1 'setfacl -b F'
		act $A pacl-m1-k m1 'setfacl -k F'
		act $A pacl-m2-m m2 'setfacl -m u:2003:rw F'
		act $A pacl-root-m root 'setfacl -m u:2003:r F'
		act $A pacl-root-b root 'setfacl -b F'
		as m1 "setfacl -d -m u:2003:rwx $A/dir-022"
		su -m m1 -c "getfacl -n $A/dir-022" 2>&1 | sed 's/^/      /'
	fi
done
echo "t-v3 done"
