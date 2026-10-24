"""Canonicalizes XML documents with libxml2 (through lxml), for
TestLibxml2.

Reads a JSON list of base64-encoded documents from stdin and writes a
JSON list with one entry per document: whether libxml2 parses it ("ok",
or "err" with the message), and if so, base64-encoded exclusive
canonical forms (exc-c14n 1.0, without comments) of the document
("doc"), of the subtree of each element with an Id attribute ("ids"),
and, if the root has an XMLDSig Signature child, of the document without
it ("enveloped"). A canonical form libxml2 refuses to produce is "error:"
and the message instead.
"""

import base64
import json
import sys

from lxml import etree

DS = "http://www.w3.org/2000/09/xmldsig#"


def c14n(node):
    try:
        b = etree.tostring(node, method="c14n", exclusive=True, with_comments=False)
    except etree.C14NError as e:
        return "error: " + str(e)
    return base64.b64encode(b).decode()


def run(data):
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        remove_comments=False,
        remove_pis=False,
        huge_tree=False,
    )
    try:
        tree = etree.ElementTree(etree.fromstring(data, parser))
    except Exception as e:  # noqa: BLE001 - every parse error is a verdict
        return {"ok": False, "err": str(e)[:200]}
    out = {"ok": True, "doc": c14n(tree), "ids": {}}
    root = tree.getroot()
    for e in root.iter():
        if not isinstance(e.tag, str):
            continue
        v = e.get("Id")
        if v is not None and v not in out["ids"]:
            out["ids"][v] = c14n(e)
    sig = root.find("{%s}Signature" % DS)
    if sig is not None:
        tail, prev = sig.tail, sig.getprevious()
        root.remove(sig)
        if tail:
            if prev is not None:
                prev.tail = (prev.tail or "") + tail
            else:
                root.text = (root.text or "") + tail
        out["enveloped"] = c14n(tree)
    return out


def main():
    docs = json.load(sys.stdin)
    json.dump([run(base64.b64decode(d)) for d in docs], sys.stdout)


if __name__ == "__main__":
    main()
