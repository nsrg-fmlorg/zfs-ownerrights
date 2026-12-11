#!/usr/bin/env python3
"""Where an ACE that the acl and the dacl do not show ends up when a client
of those writes an ACL back, and what that does to who may write: measured
against a model of the evaluation, ACE by ACE.

From pynfs's nfs4.1 directory, with the server answering on 127.0.0.1:2049
and knowing the EXCHANGE_ID flag FLAG:
    xorder.py BASE RULE [FLAG]
BASE is a directory on a ZFS dataset with aclinherit=passthrough and
aclmode=passthrough, as a path from the server's root, that root may write.
A session that set the flag reads and sets the whole ACL by the dacl (the
"xdacl" below); one that did not is the old client.  RULE is the server's
rule for where a hidden ACE goes when the old client writes: "k" behind as
many as stood before it (before 2026-12-11), "b" the head stays at the head,
the tail at the tail, and between the others the write is refused unless it
is what was shown (decided 2026-12-11).  The cases are the same 104 either
way.

For each case: root sets S through the xdacl on a directory (or a file),
a file is made in the directory by the creator and ACCESS asked by each of
four users; root then writes N through the dacl (or the acl), reads the
result back through the xdacl, and the same is done again.  The model says
what the result and the answers of ACCESS should be; each line compares.
Users: 2000 owns the directory, 2001 makes the file, 2002 is in the group
3000 as well, 2003 is not.
"""
import itertools, os, random, sys
import nfs_ops, nfs4client, nfs4lib
from xdrdef.nfs4_const import *
from xdrdef.nfs4_type import *
from rpc.security import AuthSys
from server41tests.environment import create_file, close_file, use_obj
op = nfs_ops.NFS4ops()

base = sys.argv[1].strip('/').encode().split(b'/')
RULE = sys.argv[2]
FLAG = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x800
XDACL = -1	# the dacl of the session that set the flag
stamp = b'%d' % os.getpid()
ZERO = stateid4(0, b'\0' * 12)

def session(tag, uid, gid, gids, flags=0):
    c = nfs4client.NFS4Client(b'127.0.0.1', 2049, 1)
    c.set_cred(AuthSys().init_cred(uid=uid, gid=gid, name=b'x', gids=gids))
    return c.new_client_session(b'xorder-' + tag + stamp, flags=flags)
G = 3000
USERS = {'p': (2000, [G]), 'c': (2001, [G]), 'm': (2002, [G]), 'o': (2003, [2003])}
root = session(b'root', 0, 0, [])
rootx = session(b'rootx', 0, 0, [], FLAG)
S = {k: session(k.encode(), u, g[0], g) for k, (u, g) in USERS.items()}

# The model's ACE: (who, type, mask, inh).  mask 'w' is WRITE_DATA and
# APPEND_DATA, '-' READ_DATA.  inh N none, F file_inherit, I file_inherit
# and inherit_only.
W = ACE4_WRITE_DATA | ACE4_APPEND_DATA
# What G0 gives everyone on the directory, for the creator to make a file:
# all but WRITE_ACL and WRITE_OWNER, as the group's ACE of xdacl.py's area.
GM = 0x1f01ff & ~(ACE4_WRITE_ACL | ACE4_WRITE_OWNER)
EXT = ('CREATOR_OWNER@', 'CREATOR_GROUP@', 'OWNER_RIGHTS@')
def to_ace(a):
    who, t, m, i = a
    flag = {'N': 0, 'F': ACE4_FILE_INHERIT_ACE,
            'I': ACE4_FILE_INHERIT_ACE | ACE4_INHERIT_ONLY_ACE}[i]
    if who == '3000':
        flag |= ACE4_IDENTIFIER_GROUP
    mask = {'w': W, '-': ACE4_READ_DATA, 'g': GM}[m]
    typ = ACE4_ACCESS_ALLOWED_ACE_TYPE if t == 'A' else ACE4_ACCESS_DENIED_ACE_TYPE
    return nfsace4(typ, flag, mask, who.encode())
def from_ace(e):
    i = 'N'
    if e.flag & ACE4_FILE_INHERIT_ACE:
        i = 'I' if e.flag & ACE4_INHERIT_ONLY_ACE else 'F'
    m = e.access_mask & GM
    m = {W: 'w', ACE4_READ_DATA: '-', GM: 'g'}.get(m, hex(m))
    t = 'A' if e.type == ACE4_ACCESS_ALLOWED_ACE_TYPE else 'D'
    return (e.who.decode(), t, m, i)
def fmt(l):
    return '[' + ', '.join('%s:%s:%s%s' % (t, w, m, '' if i == 'N' else '(%s)' % i.lower())
                           for w, t, m, i in l) + ']'
def is_ext(a):
    return a[0] in EXT

def keep(S0, N):
    new, j = [], 0
    for a in S0:
        if is_ext(a):
            new.append(a)
        elif j < len(N):
            new.append(N[j]); j += 1
    return new + N[j:]

def keep_b(S0, N):
    """None where the write is refused."""
    shown = [a for a in S0 if not is_ext(a)]
    head, tail, mid = [], [], False
    k = 0
    for a in S0:
        if not is_ext(a):
            k += 1
        elif k == 0:
            head.append(a)
        elif k == len(shown):
            tail.append(a)
        else:
            mid = True
    if mid and N != shown:
        return None
    if mid:
        return list(S0)
    return head + list(N) + tail

def keep_rule(S0, N):
    return keep(S0, N) if RULE == 'k' else keep_b(S0, N)

# Evaluation of w, first match, as zfs_zaccess_aces_check().  'U': nothing
# decides, which no ACE grants and so is refused.
def member(pr, grp):
    return grp in USERS[pr][1]
def evaluate(acl, owner, isdir):
    out = {}
    for pr in USERS:
        r = 'U'
        for who, t, m, i in acl:
            if m not in ('w', 'g') or (isdir and i == 'I'):
                continue
            if who in ('CREATOR_OWNER@', 'CREATOR_GROUP@'):
                continue
            hit = {'OWNER@': pr == owner, 'OWNER_RIGHTS@': pr == owner,
                   'GROUP@': member(pr, G), 'EVERYONE@': True,
                   '2002': pr == 'm', '2001': pr == 'c',
                   '3000': member(pr, G)}[who]
            if hit:
                r = t
                break
        out[pr] = r
    return out
def inherit(acl):
    ch = []
    for who, t, m, i in acl:
        if i == 'N':
            continue
        who = {'CREATOR_OWNER@': '2001', 'CREATOR_GROUP@': '3000'}.get(who, who)
        ch.append((who, t, m, 'N'))
    return ch

# What the server says.
def fh_of(path):
    r = root.compound(use_obj(path) + [op.getfh()])
    return r.resarray[-1].object if r.status == NFS4_OK else None
def getacl(fh, attr):
    s = rootx if attr == XDACL else root
    attr = FATTR4_DACL if attr == XDACL else attr
    r = s.compound([op.putfh(fh), op.getattr(nfs4lib.list2bitmap([attr]))])
    if r.status != NFS4_OK:
        return r.status
    v = r.resarray[-1].obj_attributes.get(attr)
    if v is None:
        return None
    return [from_ace(e) for e in (v if attr == FATTR4_ACL else v.na41_aces)]
def setacl(fh, attr, l):
    s = rootx if attr == XDACL else root
    attr = FATTR4_DACL if attr == XDACL else attr
    aces = [to_ace(a) for a in l]
    v = aces if attr == FATTR4_ACL else nfsacl41(0, aces)
    return s.compound([op.putfh(fh), op.setattr(ZERO, {attr: v})]).status
def chown(fh, owner, group):
    return root.compound([op.putfh(fh), op.setattr(ZERO,
        {FATTR4_OWNER: owner, FATTR4_OWNER_GROUP: group})]).status
def access(fh):
    out = {}
    for pr, s in S.items():
        r = s.compound([op.putfh(fh), op.access(ACCESS4_MODIFY)])
        if r.status != NFS4_OK:
            out[pr] = 'E%d' % r.status
        else:
            out[pr] = 'A' if r.resarray[-1].access & ACCESS4_MODIFY else 'D'
    return out
n = [0]
def mkdir(d, name):
    r = root.compound(use_obj(d) + [op.create(createtype4(NF4DIR), name, {FATTR4_MODE: 0o777})])
    return d + [name] if r.status == NFS4_OK else r.status
def mkfile(s, d, tag):
    n[0] += 1
    p = d + [b'%s-%d' % (tag, n[0])]
    r = create_file(s, p[-1], path=p, attrs={}, mode=GUARDED4)
    if r.status != NFS4_OK:
        return r.status
    fh, sid = r.resarray[-1].object, r.resarray[-2].stateid
    close_file(s, fh, sid)
    return fh

counts = {}
def count(k, ok):
    a = counts.setdefault(k, [0, 0])
    a[0] += 1
    a[1] += not ok
def said(what, got, want):
    ok = got == want
    print('  %s %s: got %s, want %s' % ('ok    ' if ok else 'FAILED', what, got, want))
    sys.stdout.flush()
    return ok
def answers(got, want):
    """'U' is wanted as a refusal; told apart in the line."""
    w2 = {k: ('D' if v == 'U' else v) for k, v in want.items()}
    return got == w2

G0 = ('EVERYONE@', 'A', 'g', 'N')
def run_case(top, label, kind, Sx, N, mouth, changed, pos='example'):
    """Sx: the ACL set through the xdacl; N: what the old client writes,
    None for 'nothing', the list otherwise ([] for clear)."""
    print('### %s %s (model: %s)' % (label, kind, changed))
    print('  S %s' % fmt(Sx))
    obj_dir = G0 in Sx
    if obj_dir:
        n[0] += 1
        d = mkdir(top, b'c-%d' % n[0])
        fh = fh_of(d) if isinstance(d, list) else None
        if fh is None:
            said('mkdir', d, NFS4_OK)
            count(('set', kind), False)
            return
        chown(fh, b'2000', b'3000')
    else:
        d = top
        fh = mkfile(S['p'], top, b'or')
        if not isinstance(fh, bytes):
            said('the owner makes the file', fh, NFS4_OK)
            count(('set', kind), False)
            return
        chown(fh, b'2000', b'3000')
    st = setacl(fh, XDACL, Sx)
    ok = said('S through the xdacl', st, NFS4_OK)
    got_S = getacl(fh, XDACL)
    ok &= said('read back', fmt(got_S) if isinstance(got_S, list) else got_S, fmt(Sx))
    count(('set', kind), ok)
    if not ok:
        return
    def measure(acl, when):
        if obj_dir:
            child = mkfile(S['c'], d, b'f')
            if not isinstance(child, bytes):
                said('%s: the creator makes a file' % when, child, NFS4_OK)
                return None
            want = evaluate(inherit(acl), 'c', False)
            got = access(child)
            r = root.compound([op.putfh(child), op.getattr(nfs4lib.list2bitmap(
                [FATTR4_OWNER, FATTR4_OWNER_GROUP]))])
            if r.status == NFS4_OK:
                a = r.resarray[-1].obj_attributes
                print('  the file: owner %s, group %s' % (a.get(FATTR4_OWNER),
                      a.get(FATTR4_OWNER_GROUP)))
        else:
            want = evaluate(acl, 'p', False)
            got = access(fh)
        good = answers(got, want)
        print('  %s %s: ACCESS %s, model %s' % ('ok    ' if good else 'FAILED', when,
              ' '.join('%s=%s' % kv for kv in sorted(got.items())),
              ' '.join('%s=%s' % kv for kv in sorted(want.items()))))
        return good, got, want
    r0 = measure(Sx, 'before')
    if r0 is None:
        count(('before', kind), False); return
    count(('before', kind), r0[0])
    st = setacl(fh, mouth, N)
    # The model takes what the old port showed for the cleared ACL too.
    refuse = keep_rule(Sx, N) is None if N else (RULE == 'b' and pos == 'mid')
    if refuse:
        ok = said('N through the %s %s refused' % ({FATTR4_DACL: 'dacl', FATTR4_ACL: 'acl'}[mouth], fmt(N)), st, NFS4ERR_ACCESS)
        whole = getacl(fh, XDACL)
        ok &= said('the whole ACL is as it was', fmt(whole) if isinstance(whole, list) else whole, fmt(Sx))
        count(('refused', pos), ok)
        return
    ok = said('N through the %s %s' % ({FATTR4_DACL: 'dacl', FATTR4_ACL: 'acl'}[mouth], fmt(N)), st, NFS4_OK)
    # What the old client is shown now: the N the server took.  For an
    # empty one, the ACL the mode makes.
    shown = getacl(fh, FATTR4_DACL)
    whole = getacl(fh, XDACL)
    if mouth == FATTR4_ACL:
        # The acl sets ACL4_PROTECTED and nothing else differs here.
        pass
    if not ok or not isinstance(shown, list) or not isinstance(whole, list):
        count(('write', kind), False); return
    if N:
        ok &= said('the old port shows N', fmt(shown), fmt(N))
    want_whole = keep_rule(Sx, shown)
    if want_whole is None:	# cleared: what the mode made is not what was shown
        ok &= said('cleared between the others', 'set', 'refused')
        count(('write', kind), False); return
    ok &= said('the whole ACL is keep(S, N)', fmt(whole), fmt(want_whole))
    print('  whole %s' % fmt(whole))
    count(('write', kind), ok)
    r1 = measure(want_whole, 'after')
    if r1 is None:
        count(('after', kind), False); return
    count(('after', kind), r1[0])
    moved = r0[1] != r1[1]
    print('  the answers %s' % ('changed' if moved else 'stayed'))
    count(('answers-changed' if moved else 'answers-stayed', kind), True)
    count(('answers-changed' if moved else 'answers-stayed', pos), True)

# The cases.  Model of enum.py: the result differs from both ways of
# following the ACE by its content (changed) or not.
def ideal(S0, N_ids, extra, succ):
    res = [('n', x) for x in N_ids]
    exts = [k for k, a in enumerate(S0) if is_ext(a)]
    for e in (reversed(exts) if succ else exts):
        rng = range(e + 1, len(S0)) if succ else range(e - 1, -1, -1)
        anchor = next((q for q in rng if not is_ext(S0[q]) and q in N_ids), None)
        if anchor is None:
            pos = len(res) if succ else 0
        else:
            pos = [k for k, r in enumerate(res) if r == ('n', anchor)][0] + (0 if succ else 1)
        if succ:
            while pos > 0 and res[pos - 1][0] == 'e':
                pos -= 1
        else:
            while pos < len(res) and res[pos][0] == 'e':
                pos += 1
        res.insert(pos, ('e', e))
    return [S0[x] if k == 'e' or x >= 0 else extra[x] for k, x in res]
def outcome(acl, obj_dir):
    return evaluate(inherit(acl), 'c', False) if obj_dir else evaluate(acl, 'p', False)

def edits(S0, obj_dir, alphabet):
    V = [k for k, a in enumerate(S0) if not is_ext(a)]
    for x in alphabet:
        yield 'prepend', [-1] + V, {-1: x}
        yield 'append', V + [-1], {-1: x}
    for j in range(len(V)):
        if obj_dir and S0[V[j]] == G0:
            continue
        yield 'delete', V[:j] + V[j + 1:], {}
    for p in itertools.permutations(V):
        if list(p) != V:
            yield 'permute', list(p), {}
    yield 'same', list(V), {}

def can_create(acl):
    return evaluate(acl, 'p', True)['c'] == 'A'

def pick(obj_dir, ext_aces, normals, per=2, seed=1):
    rnd = random.Random(seed)
    pool = {}
    for e in ext_aces:
        for vs in itertools.product(normals, repeat=2):
            pre = [G0] if obj_dir else []
            V = pre + list(vs)
            for k in range(len(V) + 1):
                S0 = V[:k] + [e] + V[k:]
                for kind, N_ids, extra in edits(S0, obj_dir, normals):
                    N = [S0[x] if x >= 0 else extra[x] for x in N_ids]
                    got = keep(S0, N)
                    if obj_dir and not (can_create(S0) and can_create(got)):
                        continue
                    og = outcome(got, obj_dir)
                    ch = og != outcome(ideal(S0, N_ids, extra, False), obj_dir) and \
                         og != outcome(ideal(S0, N_ids, extra, True), obj_dir)
                    pos = 'head' if k == 0 else 'tail' if k == len(V) else 'mid'
                    pool.setdefault((e[0] + ':' + e[1], kind, ch), []).append((S0, N, pos))
    out = []
    for key in sorted(pool):
        l = pool[key]
        rnd.shuffle(l)
        # One of each place where there is one, up to per.
        seen, chosen = set(), []
        for c in l:
            if c[2] not in seen:
                seen.add(c[2]); chosen.append(c)
        out += [(key, c) for c in chosen[:per]]
    return out

DIRN = [(w, t, 'w', i) for w in ('OWNER@', 'GROUP@', 'EVERYONE@', '2002')
        for t in 'AD' for i in 'FI'] + [('EVERYONE@', 'A', '-', 'N')]
FILEN = [(w, t, 'w', 'N') for w in ('OWNER@', 'GROUP@', 'EVERYONE@', '2002')
         for t in 'AD'] + [('EVERYONE@', 'A', '-', 'N')]
CREATORS = [(w, t, 'w', 'I') for w in ('CREATOR_OWNER@', 'CREATOR_GROUP@') for t in 'AD']
ORS = [('OWNER_RIGHTS@', t, 'w', 'N') for t in 'AD']

top = mkdir(base, b'xorder-' + stamp)
if not isinstance(top, list):
    print('FAILED mkdir: %s' % top); sys.exit(0)
setacl(fh_of(top), XDACL, [('EVERYONE@', 'A', 'g', 'F'), ('EVERYONE@', 'A', 'g', 'N')])

# The two examples of the report, with G0 in front for the creator to
# be able to make the file: it is no ACE of the file's.
EX = [
    ('example 1', 'prepend',
     [G0, ('EVERYONE@', 'D', 'w', 'F'), ('CREATOR_OWNER@', 'A', 'w', 'I'), ('EVERYONE@', 'A', 'w', 'F')],
     [('2003', 'A', '-', 'N'), G0, ('EVERYONE@', 'D', 'w', 'F'), ('EVERYONE@', 'A', 'w', 'F')]),
    ('example 2', 'delete',
     [G0, ('OWNER@', 'A', 'w', 'N'), ('CREATOR_OWNER@', 'A', 'w', 'I'), ('EVERYONE@', 'D', 'w', 'F')],
     [G0, ('EVERYONE@', 'D', 'w', 'F')]),
]
for label, kind, Sx, N in EX:
    for mouth in (FATTR4_DACL, FATTR4_ACL):
        run_case(top, label, kind, Sx, N, mouth, 'changed')

for obj_dir, exts, normals in ((True, CREATORS, DIRN), (False, ORS, FILEN)):
    for (key, (S0, N, pos)) in pick(obj_dir, exts, normals):
        e, kind, ch = key
        run_case(top, '%s %s' % (e, pos), kind, S0, N, FATTR4_DACL,
                 'changed' if ch else 'unchanged', pos)
    # Clear: the server puts the ACL of the mode in; the model takes what
    # the old port shows afterwards as N.
    for e in exts:
        for k in (0, 1, 2):
            V = ([G0] if obj_dir else []) + [normals[0], normals[3]]
            S0 = V[:k] + [e] + V[k:]
            run_case(top, '%s k=%d' % (e[0] + ':' + e[1], k), 'clear', S0, [], FATTR4_DACL,
                     'mode ACL', 'head' if k == 0 else 'tail' if k == len(V) else 'mid')

print()
print('what kind cases mismatched')
for k in sorted(counts):
    print('%-16s %-8s %4d %4d' % (k[0], k[1], counts[k][0], counts[k][1]))
bad = sum(v[1] for k, v in counts.items() if not k[0].startswith('answers'))
print('rule %s' % RULE)
print('mismatched: %d' % bad)
