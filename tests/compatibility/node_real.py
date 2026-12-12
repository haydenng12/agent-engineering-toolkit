"""Real package manager integration; run only in trusted disposable CI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from aet.adapters import MATRIX, resolve, node_invocation

def run(argv,cwd,env,expect=True):
    p=subprocess.run(argv,cwd=cwd,env=env,timeout=180,text=True,capture_output=True)
    print(f"{argv[0]} {argv[-3:]} => {p.returncode}",flush=True)
    if (p.returncode==0)!=expect:
        raise AssertionError(f"Unexpected exit {p.returncode}\n{p.stdout[-4000:]}\n{p.stderr[-4000:]}")
    return p.stdout.strip()

def write_json(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data,indent=2)+"\n",encoding="utf-8")

def fixture(root,key,version,workspace):
    name="yarn" if key.startswith("yarn-") else key
    pkg={"name":"aet-fixture","version":"1.0.0","private":True,"packageManager":f"{name}@{version}",
         "scripts":{"good":"node check.cjs","bad":"node -e \"process.exit(7)\""}}
    if workspace:
        pkg["workspaces"]=["packages/*"]
        child=root/"packages"/"child"
        child.mkdir(parents=True)
        write_json(child/"package.json",{"name":"aet-local","version":"1.0.0","main":"index.cjs",
                                         "scripts":{"good":"node -e \"process.exit(0)\""}})
        if key=="pnpm":
            (root/"pnpm-workspace.yaml").write_text("packages:\n  - 'packages/*'\n")
        pkg["dependencies"]={"aet-local":"workspace:*" if key in ("pnpm","yarn-modern") else "1.0.0"}
    else:
        child=root/"vendor"/"local"
        child.mkdir(parents=True)
        write_json(child/"package.json",{"name":"aet-local","version":"1.0.0","main":"index.cjs"})
        pkg["dependencies"]={"aet-local":"file:vendor/local"}
    (child/"index.cjs").write_text("module.exports = 42;\n")
    (root/"check.cjs").write_text("if(require('aet-local')!==42) process.exit(1);\n")
    write_json(root/"package.json",pkg)

def check_manager(key,version,node,modules,base,node_version):
    entry=MATRIX["node"]["managers"][key]
    env=dict(os.environ,CI="true",YARN_ENABLE_NETWORK="0",YARN_ENABLE_TELEMETRY="0",
             npm_config_audit="false",npm_config_fund="false",COREPACK_ENABLE_AUTO_PIN="0")
    def call(args,root,expect=True):
        return run(node_invocation(key,node,modules,args),root,env,expect)
    assert call(["--version"],base).splitlines()[-1]==version
    for workspace in (False,True):
        root=base/("workspace with spaces & chars" if workspace else "single with spaces & chars")
        root.mkdir()
        fixture(root,key,version,workspace)
        bootstrap={"npm":["install","--ignore-scripts","--offline","--no-audit","--no-fund"],
                   "pnpm":["install","--no-frozen-lockfile","--ignore-scripts","--offline"],
                   "yarn-classic":["install","--ignore-scripts","--offline","--non-interactive"],
                   "yarn-modern":["install","--mode=skip-build"]}[key]
        if key=="yarn-modern":
            env["YARN_ENABLE_IMMUTABLE_INSTALLS"]="false"
        call(bootstrap,root)
        if key=="yarn-modern":
            env["YARN_ENABLE_IMMUTABLE_INSTALLS"]="true"
        lock=root/entry["lockfiles"][0]
        assert lock.is_file(),f"missing {lock.name}"
        before=hashlib.sha256(lock.read_bytes()).hexdigest()
        if (root/"node_modules").exists():
            shutil.rmtree(root/"node_modules")
        runtime={"id":"node","kind":"node","version":node_version,
                 "package_manager":{"name":"yarn" if key.startswith("yarn-") else key,"version":version,"lockfile":lock.name}}
        args=resolve(runtime)["install"]["argv"][1:]
        if key!="yarn-modern":
            args.append("--offline")
        call(args,root)
        assert hashlib.sha256(lock.read_bytes()).hexdigest()==before
        call(["run","good"],root)
        call(["run","bad"],root,False)
        if workspace:
            call(["run","good"],root/"packages"/"child")
        # A missing dependency cannot be silently installed from the network.
        pkg=json.loads((root/"package.json").read_text())
        pkg["dependencies"]["aet-missing-test-package"]="file:vendor/does-not-exist"
        write_json(root/"package.json",pkg)
        call(args,root,False)
        assert hashlib.sha256(lock.read_bytes()).hexdigest()==before

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--node-version",required=True)
    p.add_argument("--manager",required=True)
    p.add_argument("--version",required=True)
    args=p.parse_args()
    node=shutil.which("node")
    npm=shutil.which("npm")
    if not node or not npm:
        raise RuntimeError("Node and npm required")
    assert subprocess.check_output([node,"--version"],text=True).strip()=="v"+args.node_version
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp).resolve()
        tools=base/"tools"
        tools.mkdir()
        # Use the installed Node npm CLI to provision exact versions. No project scripts.
        npm_cli=Path(node).parent/"node_modules/npm/bin/npm-cli.js"
        if not npm_cli.is_file():
            npm_cli=Path(npm).resolve()
        if not npm_cli.is_file() or npm_cli.suffix.lower() in {".cmd",".bat"}:
            raise RuntimeError("Cannot locate trusted npm CLI")
        spec=MATRIX["node"]["managers"][args.manager]["package"]+"@"+args.version
        run([node,str(npm_cli),"install","--prefix",str(tools),"--ignore-scripts","--no-audit","--no-fund",spec],base,os.environ.copy())
        check_manager(args.manager,args.version,node,tools/"node_modules",base,args.node_version)
    print(f"PASS {args.manager} {args.version}",flush=True)

if __name__=="__main__":
    main()
