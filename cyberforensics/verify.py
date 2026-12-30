"""Offline verification of a report and explicitly supplied evidence copies."""
import argparse
import hashlib
import json
from pathlib import Path
from .ledger import verify_report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("report",type=Path)
    p.add_argument("--head",help="Trusted previously recorded journal head for this exact snapshot")
    p.add_argument("--evidence",action="append",default=[],metavar="ID=PATH",help="Compare an evidence file you provide; repeat as needed")
    a=p.parse_args()
    try:
        r=json.loads(a.report.read_text(encoding="utf-8"))
        errors=verify_report(r)
        if errors:
            for err in errors: print("FAIL:",err)
            return 1
        if a.head and a.head.lower()!=r["head"]:
            print("FAIL: trusted head mismatch");return 1
        items={str(e["id"]):e for e in r["evidence"]}
        checked=set()
        for arg in a.evidence:
            ident,sep,path=arg.partition("=")
            if not sep or ident not in items or ident in checked:
                print("FAIL: invalid or repeated evidence mapping");return 1
            h=hashlib.sha256();size=0
            with Path(path).open("rb") as f:
                for block in iter(lambda:f.read(1024*1024),b""):
                    h.update(block);size+=len(block)
            e=items[ident]
            if h.hexdigest()!=e["sha256"] or size!=e["size"]:
                print("FAIL: evidence mismatch",ident);return 1
            checked.add(ident);print("MATCH: evidence",ident)
        print("PASS: report internally consistent; head",r["head"])
        print(f"Checked {len(checked)} of {len(items)} evidence files.")
        if not a.head:print("No independent trusted head supplied; authenticity is not established.")
        return 0
    except (OSError,ValueError,TypeError,KeyError) as ex:
        print("FAIL:",ex);return 1

if __name__=="__main__":raise SystemExit(main())
