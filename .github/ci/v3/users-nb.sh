#!/bin/sh
# users-nb.sh: the members on a NetBSD client, by the same numbers.
groupadd -g 2000 orusers; groupadd -g 3000 proj; groupadd -g 3001 solo
useradd -u 2001 -g orusers -G proj,solo -m -s /bin/sh m1
useradd -u 2002 -g orusers -G proj -m -s /bin/sh m2
useradd -u 2003 -g orusers -m -s /bin/sh out
id m1; id m2; id out
