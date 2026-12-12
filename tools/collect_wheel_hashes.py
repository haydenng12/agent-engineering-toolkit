"""Collect candidate wheel hashes for explicit human/toolkit review, not runtime trust."""
import hashlib
import json
from pathlib import Path
import sys

def main():
    root=Path(sys.argv[1])
    records=[]
    for path in sorted(root.glob("*.whl")):
        distribution, version, *_=path.name.split("-")
        records.append({"name":distribution.replace("_","-").lower(),"version":version,
                        "filename":path.name,"sha256":hashlib.sha256(path.read_bytes()).hexdigest()})
    if not records:
        raise SystemExit("No wheels downloaded")
    print("AET_WHEEL_RECORDS="+json.dumps({"python":".".join(map(str,sys.version_info[:3])),
                                           "wheels":records},separators=(",",":")),flush=True)
if __name__=="__main__":
    main()
