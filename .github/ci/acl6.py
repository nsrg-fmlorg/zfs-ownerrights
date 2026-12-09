#!/usr/bin/env python3
"""NFSv4 ACL xattrs in numbers, for the draft-06 tests.

  acl6.py get FILE [NAME]            one ACE a line: type flag mask who
                                     (NAME defaults to system.nfs4_acl; the
                                     xdacl, dacl and sacl start with a flag
                                     word, printed as "flag 0x..")
  acl6.py set FILE NAME ACES [FLAG]  ACES is "type:flag:mask:who,..." in
                                     numbers (0x... allowed); empty for none
  acl6.py choice FILE                system.nfs4_acl_choice decoded
  acl6.py mask FILE NAME WHO         the mask of the first ALLOW for WHO
"""
import os
import struct
import sys


def has_flag(name):
    return name != 'system.nfs4_acl'


def get(path, name):
    v = os.getxattr(path, name)
    p = 0
    out = []
    if has_flag(name):
        out.append('flag %#x' % struct.unpack_from('>I', v, p))
        p += 4
    n, = struct.unpack_from('>I', v, p)
    p += 4
    for _ in range(n):
        t, f, m, ln = struct.unpack_from('>4I', v, p)
        p += 16
        who = v[p:p + ln].decode()
        p += (ln + 3) & ~3
        out.append('%d %#x %#x %s' % (t, f, m, who))
    return out


def setacl(path, name, aces, flag=0):
    b = b''
    if has_flag(name):
        b += struct.pack('>I', flag)
    items = [a for a in aces.split(',') if a]
    b += struct.pack('>I', len(items))
    for a in items:
        t, f, m, who = a.split(':', 3)
        w = who.encode()
        b += struct.pack('>4I', int(t, 0), int(f, 0), int(m, 0), len(w))
        b += w + b'\0' * (-len(w) & 3)
    os.setxattr(path, name, b)


def choice(path):
    v = os.getxattr(path, 'system.nfs4_acl_choice')
    p = 0
    nb, = struct.unpack_from('>I', v, p)
    p += 4
    bits = struct.unpack_from('>%dI' % nb, v, p)
    p += 4 * nb
    ni, = struct.unpack_from('>I', v, p)
    p += 4
    items = [struct.unpack_from('>2I', v, p + 8 * i) for i in range(ni)]
    p += 8 * ni
    plen, = struct.unpack_from('>I', v, p)
    p += 4
    pool = v[p:p + plen]
    print('bits %s' % ' '.join('%#x' % b for b in bits))
    names = ['INFMB', 'ODDMB', 'STOREUA', 'TSUPP', 'WINSA', 'ASLIM']
    for i, (off, ln) in enumerate(items):
        w = struct.unpack_from('>%dI' % (ln // 4), pool, off) if ln else ()
        print('%s %s' % (names[i] if i < 6 else i,
                         ' '.join('%#x' % x for x in w) or '-'))


def main():
    a = sys.argv
    try:
        if a[1] == 'get':
            for line in get(a[2], a[3] if len(a) > 3 else 'system.nfs4_acl'):
                print(line)
        elif a[1] == 'set':
            setacl(a[2], a[3], a[4], int(a[5], 0) if len(a) > 5 else 0)
        elif a[1] == 'choice':
            choice(a[2])
        elif a[1] == 'mask':
            for line in get(a[2], a[3]):
                w = line.split()
                if len(w) == 4 and w[0] == '0' and w[3] == a[4]:
                    print('%d' % int(w[2], 16))
                    break
            else:
                print('-1')
    except OSError as e:
        print('error %s' % os.strerror(e.errno), file=sys.stderr)
        sys.exit(1)


main()
