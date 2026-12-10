#!/bin/sh
# win-host.sh START|WAIT ADDR EXPORT OUT: boot Windows Server 2022 in
# dockur/windows on this runner (KVM), with win-v3.ps1 run at the end of
# setup against the NFSv3 server ADDR:EXPORT.  WAIT copies the log to OUT.
here=$(cd "$(dirname "$0")" && pwd)
W=$HOME/win
case $1 in
START)
	mkdir -p $W/oem $W/shared $W/storage
	cp "$here/install.bat" "$here/win-v3.ps1" "$here/nfsattr.ps1" $W/oem/
	echo "$2 $3" > $W/oem/target.txt
	df -h / | tail -1
	docker run -d --name win -e VERSION=2022 -e DISK_SIZE=40G -e RAM_SIZE=4G -e CPU_CORES=2 \
	    --device=/dev/kvm --device=/dev/net/tun --cap-add NET_ADMIN \
	    -v $W/oem:/oem -v $W/shared:/shared -v $W/storage:/storage \
	    --stop-timeout 30 docker.io/dockurr/windows
	;;
WAIT)
	# What the server's mapped ports answer at the address Windows uses.
	a=$(cat $W/oem/target.txt | cut -d' ' -f1)
	for t in -u -t; do rpcinfo $t $a 100005 3; rpcinfo $t $a 100003 3; done 2>&1
	showmount -e $a 2>&1 | head -5
	i=0
	while [ $i -lt ${WINWAIT:-150} ]; do
		[ -e $W/shared/done.txt ] && break
		i=$((i + 1)); sleep 20
		[ $((i % 15)) -eq 0 ] && { date +%T; docker logs --tail 3 win 2>&1; }
	done
	ls -l $W/shared
	mkdir -p "$4"
	cp $W/shared/win-v3.log "$4/" 2>/dev/null || echo "no log"; cp $W/shared/win-v3-progress.log "$4/" 2>/dev/null || true
	docker logs win > "$4/win-docker.log" 2>&1
	[ -e $W/shared/done.txt ]
	;;
esac
