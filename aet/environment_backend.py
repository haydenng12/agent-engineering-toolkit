"""Trusted composition root for the current Docker backend.

Other backends implement the same capability/execute contract; no fallback.
"""
import base64
import json
from importlib.resources import files
from . import sandbox
from .harness import Role
from .environment_contract import Capabilities

class DockerBackend:
    def capabilities(self):
        return Capabilities("docker-linux-v1",("runc","runsc"),("local","sidecars"),unsupported_pairs=(("runsc","sidecars"),))

    def validate(self,spec,grant):
        if spec["topology"]=="sidecars":
            from .environment_sidecars import allocation,ports
            allocation(grant,spec["services"])
            ports(spec["services"])

    def execute(self,root,state,grant,spec,diagnostic_sink=None,*,stream_sink=None,run_deadline=None,expected_runtime_sha256=None):
        runner=files("aet").joinpath("environment_mock_worker.py").read_text(encoding="utf-8")+"\n"+files("aet").joinpath("environment_worker.py").read_text(encoding="utf-8")
        def make_argv(descriptors):
            payload=base64.b64encode((runner+"\nmain("+repr(json.dumps({**spec,"sidecar_connections":descriptors},ensure_ascii=True))+")\n").encode()).decode()
            argv=["/usr/local/bin/python","-I","-S","-c",
                  "import base64,sys;exec(compile(base64.b64decode(''.join(sys.argv[1:])), '<aet-environment>', 'exec'))"]
            argv.extend(payload[i:i+4000] for i in range(0,len(payload),4000))
            return argv
        extra={}
        if run_deadline is not None:extra["run_deadline"]=run_deadline
        if expected_runtime_sha256 is not None:extra["expected_runtime_sha256"]=expected_runtime_sha256
        if stream_sink is not None:extra["stream_sink"]=stream_sink
        if diagnostic_sink is not None:extra["diagnostic_sink"]=diagnostic_sink
        if spec["topology"]=="sidecars" and any(s["adapter"]!="sqlite" for s in spec["services"]):
            extra.update(sidecars=spec["services"],argv_factory=make_argv)
        return sandbox.execute(root,state,grant,Role.IMPLEMENTER,make_argv([]),expected_manifest=spec["manifest_sha256"],expected_grant=spec["grant_sha256"],expected_snapshot=spec["snapshot_sha256"],environment_lock=spec["environment_lock"],**extra)
