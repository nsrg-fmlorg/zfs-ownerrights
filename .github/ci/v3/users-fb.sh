#!/bin/sh
# users-fb.sh: the members on a FreeBSD client, by the same numbers.
pw groupadd orusers -g 2000; pw groupadd proj -g 3000; pw groupadd solo -g 3001
pw useradd m1 -u 2001 -g orusers -G proj,solo -m -s /bin/sh
pw useradd m2 -u 2002 -g orusers -G proj -m -s /bin/sh
pw useradd out -u 2003 -g orusers -m -s /bin/sh
id m1; id m2; id out
