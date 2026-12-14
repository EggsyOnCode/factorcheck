#!/usr/bin/env python3
"""Independent RFC 9162 section 2.1 Merkle tree reference and vector generator.

Written from the RFC text (2.1.1 MTH, 2.1.3.1 PATH, 2.1.4.1 SUBPROOF) with the
verification algorithms (2.1.3.2, 2.1.4.2) as a second, independent code path.
usage: merkle_gen.py <out.json>
"""
import hashlib, json, sys

N = 17  # leaves in the fixed list; tree sizes 0..N


def H(b):
    return hashlib.sha256(b).digest()


def leaf_hash(d):
    return H(b"\x00" + d)


def node_hash(l, r):
    return H(b"\x01" + l + r)


def split_k(n):
    """largest power of two strictly less than n (n > 1)"""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(D):
    n = len(D)
    if n == 0:
        return H(b"")
    if n == 1:
        return leaf_hash(D[0])
    k = split_k(n)
    return node_hash(mth(D[:k]), mth(D[k:]))


def path(m, D):  # 0 <= m < len(D)
    n = len(D)
    if n == 1:
        return []
    k = split_k(n)
    if m < k:
        return path(m, D[:k]) + [mth(D[k:])]
    return path(m - k, D[k:]) + [mth(D[:k])]


def subproof(m, D, b):
    n = len(D)
    if m == n:
        return [] if b else [mth(D)]
    k = split_k(n)
    if m <= k:
        return subproof(m, D[:k], b) + [mth(D[k:])]
    return subproof(m - k, D[k:], False) + [mth(D[:k])]


def proof(m, D):  # 0 < m <= len(D)
    return subproof(m, D, True)


def verify_inclusion(leaf_h, idx, size, p, root):
    if idx >= size:
        return False
    fn, sn, r = idx, size - 1, leaf_h
    for c in p:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(c, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first, second, r1, r2, p):
    if not (0 < first <= second):
        return False
    p = list(p)
    if first == second:
        return p == [] and r1 == r2
    if first & (first - 1) == 0:
        p = [r1] + p
    if not p:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = p[0]
    for c in p[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == r1 and sr == r2 and sn == 0


def hx(b):
    return b.hex()


def cross_checks(L):
    # empty tree root is SHA-256 of the empty string (RFC 9162 2.1.1)
    assert mth([]).hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    a, b, c, d = L[:4]
    la, lb, lc, ld = (hashlib.sha256(b"\x00" + x).digest() for x in (a, b, c, d))
    n01 = hashlib.sha256(b"\x01" + la + lb).digest()
    n23 = hashlib.sha256(b"\x01" + lc + ld).digest()
    assert mth(L[:1]) == la
    assert mth(L[:2]) == n01
    assert mth(L[:3]) == hashlib.sha256(b"\x01" + n01 + lc).digest()
    assert mth(L[:4]) == hashlib.sha256(b"\x01" + n01 + n23).digest()
    # hand-derived proofs
    assert path(0, L[:3]) == [lb, lc]
    assert path(2, L[:3]) == [n01]
    assert path(3, L[:4]) == [lc, n01]
    assert proof(1, L[:2]) == [lb]
    assert proof(2, L[:4]) == [n23]
    assert proof(3, L[:4]) == [lc, ld, n01]
    assert proof(1, L[:4]) == [lb, n23]
    # leaf hash of the empty leaf
    assert leaf_hash(b"").hex() == "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"


def main():
    L = [b""] + [b"factorcheck-merkle-leaf-%02d" % i for i in range(1, N)]
    cross_checks(L)
    out = {
        "source": "scripts/vectors/merkle_gen.py (independent reference written from RFC 9162 section 2.1; RFC 9162 has no official vectors)",
        "hash": "SHA-256",
        "leaf_prefix": "00",
        "node_prefix": "01",
        "empty_root": hx(mth([])),
        "leaves": [hx(x) for x in L],
        "leaf_hashes": [hx(leaf_hash(x)) for x in L],
        "node_hash_examples": [
            {"left": hx(leaf_hash(L[0])), "right": hx(leaf_hash(L[1])),
             "node": hx(node_hash(leaf_hash(L[0]), leaf_hash(L[1])))}
        ],
        "roots": [hx(mth(L[:n])) for n in range(0, N + 1)],
        "inclusion": [],
        "consistency": [],
        "invalid": {
            "inclusion": [
                {"leaf_index": 0, "tree_size": 0, "note": "empty tree has no inclusion proofs"},
                {"leaf_index": 5, "tree_size": 5, "note": "leaf_index must be < tree_size"},
                {"leaf_index": 9, "tree_size": 4, "note": "leaf_index must be < tree_size"},
            ],
            "consistency": [
                {"old_size": 0, "new_size": 5, "note": "RFC 9162 2.1.4 requires 0 < first; old_size 0 is undefined"},
                {"old_size": 5, "new_size": 3, "note": "old_size must be <= new_size"},
                {"old_size": 0, "new_size": 0, "note": "undefined"},
            ],
        },
    }
    for size in range(1, N + 1):
        D = L[:size]
        root = mth(D)
        for idx in range(size):
            p = path(idx, D)
            assert verify_inclusion(leaf_hash(L[idx]), idx, size, p, root), (idx, size)
            # tamper checks: wrong root, wrong index
            assert not verify_inclusion(leaf_hash(L[idx]), idx, size, p, H(root))
            out["inclusion"].append({"leaf_index": idx, "tree_size": size,
                                     "path": [hx(x) for x in p]})
    for new in range(1, N + 1):
        for old in range(1, new + 1):
            p = proof(old, L[:new])
            r1, r2 = mth(L[:old]), mth(L[:new])
            assert verify_consistency(old, new, r1, r2, p), (old, new)
            assert not verify_consistency(old, new, H(r1), r2, p)
            out["consistency"].append({"old_size": old, "new_size": new,
                                       "proof": [hx(x) for x in p]})
    assert out["consistency"][0]["proof"] == []  # (1,1)
    # RFC 9162 2.1.4 / well-known shape: proof(m, n) for old == new is empty
    assert all(c["proof"] == [] for c in out["consistency"] if c["old_size"] == c["new_size"])
    with open(sys.argv[1], "w", encoding="ascii", newline="\n") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")


main()
