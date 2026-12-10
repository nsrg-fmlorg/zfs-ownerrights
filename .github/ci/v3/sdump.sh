#!/bin/sh
# sdump.sh ROOT GETACL: every file of the v3 areas as the server holds it,
# with the number of OWNER_RIGHTS@ and proj (3000) entries.  GETACL is the
# command that prints a file's NFSv4 ACL on this system.
R=$1; G=$2
for d in $R/v3or-* $R/v3st-*; do
	[ -d "$d" ] || continue
	for f in $d $d/* $d/*/*; do
		[ -e "$f" ] || continue
		a=$($G "$f" 2>&1)
		o=$(echo "$a" | grep -ci 'owner_rights')
		p=$(echo "$a" | grep -cE '(:|@)(proj|3000)(:|@)|:g?3000:')
		echo "== ${f#$R/} $(ls -ldn "$f" | awk '{print $1, $3":"$4}') or=$o proj=$p"
		echo "$a" | grep -v '^#' | sed 's/^/    /'
	done
done
