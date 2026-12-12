"""Explicit public CI acquisition; integrity checked again by parser."""
import base64
import hashlib
from pathlib import Path
import urllib.request
from aet.dependency_analysis import TS_INTEGRITY
url="https://registry.npmjs.org/typescript/-/typescript-5.8.3.tgz"
with urllib.request.urlopen(url,timeout=30) as response:
    if response.geturl()!=url:raise SystemExit("Unexpected archive redirect")
    raw=response.read(8*1024*1024+1)
if len(raw)>8*1024*1024 or base64.b64encode(hashlib.sha512(raw).digest()).decode()!=TS_INTEGRITY:
    raise SystemExit("Unapproved compiler archive")
Path("typescript-5.8.3.tgz").write_bytes(raw)
