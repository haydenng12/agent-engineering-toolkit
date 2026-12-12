"""Generate trusted synthetic lockfiles, offline, in the disposable CI image."""
import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

manager=sys.argv[1]
root=Path("/tmp/manager-fixture")
root.mkdir()
os.chdir(root)
env=dict(os.environ,HOME="/tmp",CI="true",UV_OFFLINE="1",UV_PYTHON_DOWNLOADS="never",
         YARN_ENABLE_NETWORK="0",YARN_ENABLE_IMMUTABLE_INSTALLS="false",
         YARN_ENABLE_TELEMETRY="0",POETRY_VIRTUALENVS_IN_PROJECT="true")
def run(args):
    subprocess.run(args,env=env,check=True,stdout=sys.stderr,stderr=sys.stderr,timeout=60)
if manager in ("pnpm","yarn-classic","yarn-modern"):
    child=root/"packages/local"
    child.mkdir(parents=True)
    (child/"package.json").write_text('{"name":"fixture-local","version":"1.0.0","main":"index.js"}')
    (child/"index.js").write_text("module.exports=42;")
    (root/"package.json").write_text(json.dumps({"name":"fixture-root","version":"1.0.0","private":True,
            "workspaces":["packages/*"],"dependencies":{"fixture-local":"workspace:*" if manager!="yarn-classic" else "1.0.0"}}))
    if manager=="pnpm":
        (root/"pnpm-workspace.yaml").write_text("packages:\n  - 'packages/*'\n")
        run(["node","/opt/aet/managers/pnpm/bin/pnpm.cjs","install","--offline","--no-frozen-lockfile","--ignore-scripts"])
    elif manager=="yarn-classic":
        run(["node","/opt/aet/managers/yarn/bin/yarn.js","install","--offline","--ignore-scripts","--non-interactive"])
    else:
        (root/".yarnrc.yml").write_text("nodeLinker: node-modules\n")
        run(["node","/opt/aet/managers/@yarnpkg/cli-dist/bin/yarn.js","install","--mode=skip-build"])
    names=["package.json","packages/local/package.json","packages/local/index.js",
           "pnpm-lock.yaml" if manager=="pnpm" else "yarn.lock"]
    if manager=="pnpm":names.append("pnpm-workspace.yaml")
    if manager=="yarn-modern":names.append(".yarnrc.yml")
else:
    wheel="fixture_dep-1.0.0-py3-none-any.whl"
    shutil.copyfile("/opt/aet/wheels/"+wheel,root/wheel)
    if manager=="uv":
        (root/"pyproject.toml").write_text('[project]\nname="fixture-root"\nversion="1.0.0"\nrequires-python=">=3.12"\ndependencies=["fixture-dep"]\n[tool.uv.sources]\nfixture-dep={path="'+wheel+'"}\n')
        run(["uv","lock","--offline"])
        lock="uv.lock"
    elif manager=="poetry":
        (root/"pyproject.toml").write_text('[tool.poetry]\nname="fixture-root"\nversion="1.0.0"\ndescription="fixture"\nauthors=[]\npackage-mode=false\n[tool.poetry.dependencies]\npython=">=3.12,<4"\nfixture-dep={path="'+wheel+'"}\n')
        run(["poetry","lock"])
        lock="poetry.lock"
    else:raise RuntimeError(manager)
    names=["pyproject.toml",wheel,lock]
print(json.dumps({name:base64.b64encode((root/name).read_bytes()).decode() for name in names}))
