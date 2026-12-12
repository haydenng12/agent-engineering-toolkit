"""Real Python manager compatibility in isolated CI fixture environments."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

from aet.adapters import resolve

def run(args,root,env,expect=True):
    p=subprocess.run(args,cwd=root,env=env,timeout=180,text=True,capture_output=True)
    if (p.returncode==0)!=expect:
        raise AssertionError(f"{args}: {p.returncode}\n{p.stdout[-4000:]}\n{p.stderr[-4000:]}")
    print(f"{args[-3:]} => {p.returncode}",flush=True)
    return p.stdout

def main():
    import argparse
    a=argparse.ArgumentParser()
    a.add_argument("--manager",choices=["pip","uv","poetry"],required=True)
    args=a.parse_args()
    version={"pip":"25.1.1","uv":"0.7.22","poetry":"2.1.3"}[args.manager]
    python_version=".".join(map(str,sys.version_info[:3]))
    lock={"pip":"requirements.txt","uv":"uv.lock","poetry":"poetry.lock"}[args.manager]
    print("Actual Python runtime:",python_version,flush=True)
    plan=resolve({"id":"python","kind":"python","version":python_version,
                  "package_manager":{"name":args.manager,"version":version,"lockfile":lock}})
    env=dict(os.environ,PIP_DISABLE_PIP_VERSION_CHECK="1",PIP_NO_INDEX="1",UV_OFFLINE="1",
             UV_PYTHON_DOWNLOADS="never",POETRY_VIRTUALENVS_IN_PROJECT="true",
             POETRY_NO_INTERACTION="1")
    with tempfile.TemporaryDirectory(prefix="aet python & ") as tmp:
        root=Path(tmp).resolve()
        if args.manager=="pip":
            import venv
            venv.EnvBuilder(with_pip=True).create(root/".venv")
            py=root/".venv"/("Scripts/python.exe" if os.name=="nt" else "bin/python")
            wheel=root/"aet_fixture-1.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel,"w") as z:
                z.writestr("aet_fixture.py","VALUE=42\n")
                z.writestr("aet_fixture-1.0.0.dist-info/METADATA","Metadata-Version: 2.1\nName: aet-fixture\nVersion: 1.0.0\n")
                z.writestr("aet_fixture-1.0.0.dist-info/WHEEL","Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
                z.writestr("aet_fixture-1.0.0.dist-info/RECORD","aet_fixture.py,,\naet_fixture-1.0.0.dist-info/METADATA,,\naet_fixture-1.0.0.dist-info/WHEEL,,\naet_fixture-1.0.0.dist-info/RECORD,,\n")
            # Install the exact pip build into the fixture from the local wheel
            # prepared by the CI job, not a network fetch inside the test.
            wheelhouse=Path(os.environ["AET_WHEELHOUSE"]).resolve()
            run([str(py),"-m","pip","install","--no-index","--find-links",str(wheelhouse),"pip=="+version],root,env)
            assert version in run([str(py),"-m","pip","--version"],root,env)
            digest=hashlib.sha256(wheel.read_bytes()).hexdigest()
            (root/lock).write_text(f"./{wheel.name} --hash=sha256:{digest}\n")
            cmd=[str(py),*plan["install"]["argv"][1:]]
            run(cmd,root,env)
            run([str(py),"-c","import aet_fixture; assert aet_fixture.VALUE==42"],root,env)
            (root/lock).write_text(f"./{wheel.name} --hash=sha256:"+("0"*64)+"\n")
            run(cmd+["--force-reinstall"],root,env,False)
        else:
            tool=args.manager
            assert version in run([tool,"--version"],root,env)
            if tool=="uv":
                (root/"pyproject.toml").write_text('[project]\nname="aet-fixture"\nversion="1.0.0"\nrequires-python=">=3.10"\ndependencies=[]\n')
                run(["uv","lock","--offline"],root,env)
            else:
                (root/"pyproject.toml").write_text('[tool.poetry]\nname="aet-fixture"\nversion="1.0.0"\ndescription="fixture"\nauthors=[]\npackage-mode=false\n[tool.poetry.dependencies]\npython=">=3.10,<4"\n')
                run(["poetry","lock"],root,env)
            before=(root/lock).read_bytes()
            run(plan["install"]["argv"],root,env)
            assert (root/lock).read_bytes()==before
            run([tool,"run","python","-c","assert 6*7==42"],root,env)
            run([tool,"run","python","-c","raise SystemExit(9)"],root,env,False)
            with (root/"pyproject.toml").open("a") as f:
                f.write('\n[tool.uv]\nconstraint-dependencies=["aet-missing-package==0.0.1"]\n' if tool=="uv" else '\naet-missing-package="0.0.1"\n')
            # Lock deletion is unambiguously invalid for locked execution.
            if tool=="poetry":
                run(["poetry","check","--lock"],root,env,False)
            else:
                (root/lock).unlink()
                run(plan["install"]["argv"],root,env,False)
    print("PASS",args.manager,version,flush=True)

if __name__=="__main__":
    main()
