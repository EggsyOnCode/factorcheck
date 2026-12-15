#!/usr/bin/env python3
"""Extract RFC 9497 Appendix A.1.2 (ristretto255-SHA512, VOPRF mode 0x01) vectors.

usage: voprf_extract.py <rfc9497.txt> <out.json>
Input is untrusted text; it is only parsed, never executed. Run with python3 -I.
"""
import json, re, sys

FIELDS = ["Input", "Blind", "BlindedElement", "EvaluationElement", "Proof",
          "ProofRandomScalar", "Output"]
HEX = re.compile(r"^[0-9a-f,]*$")


def section_lines(text):
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("A.1.2.  VOPRF Mode"))
    end = next(i for i, l in enumerate(lines) if l.startswith("A.1.3.  POPRF Mode"))
    out = []
    for l in lines[start:end]:
        # drop RFC page furniture
        if l.startswith("\x0c") or l.startswith("RFC 9497") or l.startswith("Davidson"):
            continue
        out.append(l.rstrip())
    return out


def parse_blocks(lines):
    """Return list of (header, {field: joined string}) split by 'A.1.2.N.' headers."""
    blocks, cur, key = [], None, None
    for l in lines:
        m = re.match(r"^A\.1\.2(\.\d+)?\.\s+(.*)$", l)
        if m:
            cur = {"header": m.group(2), "f": {}}
            blocks.append(cur)
            key = None
            continue
        if not l.strip():
            key = None
            continue
        m = re.match(r"^   (\w+) = (\S*)$", l)
        if m:
            key = m.group(1)
            cur["f"][key] = m.group(2)
            continue
        m = re.match(r"^   (\S+)$", l)
        if m and key:
            cur["f"][key] += m.group(1)
            continue
        raise SystemExit("unparsed line: %r" % l)
    return blocks


def split(v):
    return v.split(",")


def main():
    text = open(sys.argv[1], encoding="utf-8-sig").read()
    blocks = parse_blocks(section_lines(text))
    top = blocks[0]["f"]  # the "VOPRF Mode" block holds Seed/KeyInfo/skSm/pkSm
    for k in ("Seed", "KeyInfo", "skSm", "pkSm"):
        assert k in top, k
    out = {
        "source": "RFC 9497 Appendix A.1.2",
        "suite": "ristretto255-SHA512",
        "mode": "VOPRF",
        "mode_byte": "01",
        "context_string": (b"OPRFV1-\x01-ristretto255-SHA512").hex(),
        "seed": top["Seed"],
        "key_info": top["KeyInfo"],
        "sk_sm": top["skSm"],
        "pk_sm": top["pkSm"],
        "vectors": [],
    }
    for b in blocks[1:]:
        m = re.match(r"Test Vector (\d+), Batch Size (\d+)", b["header"])
        assert m, b["header"]
        n = int(m.group(2))
        v = {"name": "A.1.2.%s" % m.group(1), "batch_size": n}
        for f in FIELDS:
            val = b["f"][f]
            assert HEX.match(val), (f, val)
            items = split(val)
            if f in ("Proof", "ProofRandomScalar"):
                assert len(items) == 1
                v[re.sub(r"(?<!^)([A-Z])", r"_\1", f).lower()] = items[0]
            else:
                assert len(items) == n, (f, len(items), n)
                v[re.sub(r"(?<!^)([A-Z])", r"_\1", f).lower() + "s"] = items
        out["vectors"].append(v)
    for k in ("seed", "sk_sm", "pk_sm"):
        assert len(out[k]) == 64, k
    for v in out["vectors"]:
        for k in ("blinds", "blinded_elements", "evaluation_elements"):
            assert all(len(x) == 64 for x in v[k]), k
        assert len(v["proof"]) == 128 and len(v["proof_random_scalar"]) == 64
        assert all(len(x) == 128 for x in v["outputs"])
    assert [v["batch_size"] for v in out["vectors"]] == [1, 1, 2]
    with open(sys.argv[2], "w", encoding="ascii", newline="\n") as fh:
        json.dump(out, fh, indent=2)
        fh.write("\n")


main()
