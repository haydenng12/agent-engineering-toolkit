"""Create a tiny deterministic local test wheel (no registry/API calls)."""
from pathlib import Path
import base64
import hashlib
import zipfile
files={"fixture_dep.py":b"VALUE = 42\n",
       "fixture_dep-1.0.0.dist-info/METADATA":b"Metadata-Version: 2.1\nName: fixture-dep\nVersion: 1.0.0\n",
       "fixture_dep-1.0.0.dist-info/WHEEL":b"Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
record=[]
for name,data in files.items():
    h=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
    record.append(f"{name},sha256={h},{len(data)}")
name="fixture_dep-1.0.0.dist-info/RECORD"
files[name]=("\n".join(record+[name+",,"])+"\n").encode()
with zipfile.ZipFile(Path(__file__).parent/"fixture_dep-1.0.0-py3-none-any.whl","w") as z:
    for name,data in sorted(files.items()):
        z.writestr(zipfile.ZipInfo(name),data)
