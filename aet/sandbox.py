"""Offline Docker sandbox supervisor. Linux only, no host fallback.

Trusted controller and local daemon are outside the candidate. No agent process
is started until the exact container configuration has been inspected.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time
import uuid

from filelock import FileLock, Timeout
from contracts import res
from . import project, sandbox_policy as policy
from .harness import Role
from .harness_contract import require_text

LABEL="org.aet.sandbox"
UID=65532
# Trusted image must contain Python at this exact path. No shell interpretation.
ENTRY="/usr/local/bin/python"
BOOTSTRAP=r"""
import json,os,shutil,sys
from pathlib import Path
config=json.loads(sys.argv[1])
for name in config["writable"]:
    source=Path("/input")/name
    target=Path("/workspace")/name
    for directory,dirs,files in os.walk(source):
        relative=Path(directory).relative_to(source)
        dest=target/relative
        dest.mkdir(exist_ok=True)
        for file in files:
            src=Path(directory)/file
            dst=dest/file
            shutil.copyfile(src,dst)
            dst.chmod(0o700 if src.stat().st_mode&0o111 else 0o600)
os.chdir("/workspace")
# Python process is replaced by workload; Docker owns the entire PID namespace.
os.execvpe(sys.argv[2],sys.argv[2:],{"PATH":"/usr/local/bin:/usr/bin:/bin",
 "HOME":"/tmp","TMPDIR":"/tmp","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"})
"""

def command(argv):
    if not isinstance(argv,(list,tuple)) or not 1<=len(argv)<=64:
        raise res.ContractError("Expected explicit workload argv")
    for arg in argv:
        require_text(arg,"workload argument",4096)
    if argv[0].startswith("-"):
        raise res.ContractError("Invalid executable")
    return list(argv)

def create_args(name,grant,snapshot,argv):
    # Split total writable tmpfs budget; /dev/shm and /tmp also count.
    disk=grant.disk_mib*policy.MIB
    shm=4*policy.MIB
    tmp=(disk-shm)//(len(grant.writable)+1)
    args=["create","--name",name,"--label",LABEL+"="+name,
          "--pull=never","--runtime",grant.runtime,"--network=none","--ipc=private",
          "--cgroupns=private","--user",f"{UID}:{UID}","--read-only",
          "--cap-drop=ALL","--security-opt=no-new-privileges:true","--init",
          "--memory",str(grant.memory_mib*policy.MIB),"--memory-swap",str(grant.memory_mib*policy.MIB),
          "--cpus",f"{grant.cpu_millicores/1000:.3f}","--pids-limit",str(grant.pids),
          "--ulimit","nofile=256:256","--ulimit","core=0:0",
          "--shm-size",str(shm),"--log-driver=none","--no-healthcheck",
          "--restart=no","--hostname=aet-workload","--workdir=/workspace",
          "--entrypoint",ENTRY]
    if "," in str(snapshot):
        raise res.ContractError("Unsupported snapshot mount path")
    for dest in ("/input","/workspace"):
        args.extend(["--mount",f"type=bind,src={snapshot},dst={dest},readonly,bind-propagation=rprivate"])
    def tmpfs(dest):
        return f"{dest}:rw,nosuid,nodev,size={tmp},uid={UID},gid={UID},mode=0700"
    args.extend(["--tmpfs",tmpfs("/tmp")])
    for path in grant.writable:
        args.extend(["--tmpfs",tmpfs("/workspace/"+path)])
    return args+[grant.image,"-I","-S","-c",BOOTSTRAP,json.dumps({"writable":grant.writable}),*command(argv)]

class Docker:
    """Trusted local CLI; do not inherit Docker contexts or credential environment."""
    def __init__(self,state):
        if sys.platform!="linux":
            raise res.ContractError("Sandbox execution currently requires Linux (including a compatible WSL Linux host)")
        exe=shutil.which("docker",path="/usr/bin:/usr/local/bin:/bin")
        if not exe:
            raise res.ContractError("Docker CLI unavailable")
        self.config=state/"docker-config"
        self.config.mkdir(mode=0o700,exist_ok=True)
        self.base=[exe,"--config",str(self.config),"--host","unix:///var/run/docker.sock"]
        self.env={"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(self.config),"LANG":"C.UTF-8"}
    def call(self,args,timeout=15):
        return subprocess.run(self.base+args,env=self.env,cwd=self.config,stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=False)
    def require(self,args,timeout=15):
        result=self.call(args,timeout)
        if result.returncode:
            raise res.ContractError("Docker control operation failed: "+args[0])
        return result.stdout
    def info(self,grant):
        info=json.loads(self.require(["info","--format","{{json .}}"]))
        if info.get("OSType")!="linux" or str(info.get("CgroupVersion"))!="2" or info.get("CgroupDriver") not in {"systemd","cgroupfs"}:
            raise res.ContractError("Linux Docker cgroup v2 enforcement required")
        if not all(info.get(k) is True for k in ("MemoryLimit","SwapLimit","CpuCfsQuota","PidsLimit")):
            raise res.ContractError("Required kernel resource controls unavailable")
        security=info.get("SecurityOptions",[])
        if not any("name=seccomp" in option and "profile=builtin" in option for option in security):
            raise res.ContractError("Built-in Docker seccomp profile required")
        if grant.runtime not in info.get("Runtimes",{}):
            raise res.ContractError("Approved runtime unavailable")
        image=json.loads(self.require(["image","inspect",grant.image]))[0]
        if image.get("Id")!=grant.image or image.get("Os")!="linux" or image["Config"].get("Volumes"):
            raise res.ContractError("Image mismatch or implicit writable volumes")
        # Trusted image supply chain remains separate; no inherited image healthcheck.
        return {"runtime":grant.runtime,"image":grant.image,"server":info.get("ServerVersion"),"cgroup":"2"}
    def start(self,name):
        return subprocess.Popen(self.base+["start","--attach",name],env=self.env,cwd=self.config,
                                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                start_new_session=True)
    def inspect(self,name,timeout=10):
        return json.loads(self.require(["container","inspect",name],timeout))[0]
    def cleanup(self,name,seconds):
        deadline=time.monotonic()+seconds
        try:
            def remaining():
                return max(0.1,deadline-time.monotonic())
            # Only remove our uniquely named, labeled workload.
            ids=self.require(["ps","-aq","--filter","name=^/"+name+"$",
                              "--filter","label="+LABEL+"="+name],remaining()).decode().split()
            for ident in ids:
                self.require(["rm","-f","-v",ident],remaining())
            left=self.require(["ps","-aq","--filter","name=^/"+name+"$"],remaining()).strip()
            return not left
        except (OSError,ValueError,subprocess.TimeoutExpired):
            return False

def assert_config(info,grant,snapshot):
    """Inspect effective Docker configuration before starting any workload."""
    h,c=info["HostConfig"],info["Config"]
    if (info.get("Image")!=grant.image or c.get("User")!=f"{UID}:{UID}" or
        h.get("Privileged") is not False or h.get("ReadonlyRootfs") is not True or
        h.get("NetworkMode")!="none" or h.get("PidMode") not in ("", "private") or
        h.get("IpcMode")!="private" or h.get("CgroupnsMode")!="private" or
        h.get("Runtime")!=grant.runtime or h.get("CapAdd") or
        set(h.get("CapDrop") or [])!={"ALL"} or "no-new-privileges:true" not in (h.get("SecurityOpt") or []) or
        h.get("Memory")!=grant.memory_mib*policy.MIB or h.get("MemorySwap")!=grant.memory_mib*policy.MIB or
        h.get("NanoCpus")!=grant.cpu_millicores*1000000 or h.get("PidsLimit")!=grant.pids or
        h.get("ShmSize")!=4*policy.MIB or h.get("LogConfig",{}).get("Type")!="none" or
        h.get("RestartPolicy",{}).get("Name")!="no" or h.get("Init") is not True or
        h.get("Devices") or h.get("DeviceRequests") or h.get("Binds") or h.get("PortBindings")):
        raise res.ContractError("Docker configuration did not match approved isolation")
    expected={"/tmp",*("/workspace/"+w for w in grant.writable)}
    if set(h.get("Tmpfs") or {})!=expected:
        raise res.ContractError("Unexpected writable mounts")
    mounts=[m for m in info.get("Mounts",[]) if m.get("Type")!="tmpfs"]
    if len(mounts)!=2 or {m.get("Destination") for m in mounts}!={"/input","/workspace"} or any(
        m.get("Type")!="bind" or m.get("RW") is not False or m.get("Source")!=str(snapshot)
        or m.get("Propagation")!="rprivate" for m in mounts):
        raise res.ContractError("Unexpected host mount")
    if c.get("Entrypoint")!=[ENTRY] or c.get("WorkingDir")!="/workspace":
        raise res.ContractError("Unexpected entrypoint")

def init_state(root,path):
    state=policy.external_path(path,root)
    state.mkdir(mode=0o700,parents=True,exist_ok=True)
    if state.stat().st_mode&0o077 or state.stat().st_uid!=os.getuid():
        raise res.ContractError("Sandbox state must be private and operator-owned (0700)")
    return state

def remove_snapshot(path):
    if path.exists():
        path.chmod(0o700)
        for p in path.rglob("*"):
            if p.is_dir():
                p.chmod(0o700)
        shutil.rmtree(path)

def save(path,record):
    project.atomic_write(path,project.json_bytes(record),path.read_bytes() if path.exists() else None)

def drain(proc,deadline,limit,cancelled):
    """Bound bytes, not lines; no raw candidate output is persisted or returned."""
    count=0
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout,selectors.EVENT_READ)
        while True:
            if cancelled():
                return "cancelled",count
            if time.monotonic()>=deadline:
                return "timed_out",count
            for key,_ in selector.select(min(0.1,max(0,deadline-time.monotonic()))):
                data=os.read(key.fileobj.fileno(),min(65536,limit-count+1))
                if not data:
                    return "exited",count
                count+=len(data)
                if count>limit:
                    return "output_limit",count

def execute(root,state_path,grant,role,argv,*,cancelled=lambda:False,docker_factory=Docker):
    root=project.root_path(root)
    argv=command(argv)
    grant=policy.effective(grant,project.load(root),role)
    state=init_state(root,state_path)
    name="aet-"+uuid.uuid4().hex
    run=state/name
    run.mkdir(mode=0o700)
    record={"version":1,"name":name,"state":"preparing","role":role.value,
            "outcome":"blocked","cleanup_confirmed":False,"exit_code":None,
            "output_bytes":0,"authorized":False}
    journal=run/"run.json"
    save(journal,record)
    snapshot=run/"source"
    proc=None
    backend=None
    started=time.monotonic()
    with FileLock(str(run/"active.lock"),timeout=0):
        try:
            record["snapshot"]=policy.snapshot(root,grant,snapshot)["sha256"]
            record["grant_sha256"]="sha256:"+project.digest(project.json_bytes(asdict(grant)))
            backend=docker_factory(state)
            record["backend"]=backend.info(grant)
            record["state"]="creating"
            save(journal,record)
            backend.require(create_args(name,grant,snapshot,argv),timeout=grant.cleanup_seconds)
            assert_config(backend.inspect(name),grant,snapshot)
            if cancelled():
                record["outcome"]="cancelled"
            elif time.monotonic()-started>=grant.seconds:
                record["outcome"]="timed_out"
            else:
                record["state"]="running"
                save(journal,record)
                proc=backend.start(name)
                status,count=drain(proc,started+grant.seconds,grant.log_mib*policy.MIB,cancelled)
                record["output_bytes"]=count
                record["outcome"]=status
                if status=="exited":
                    proc.wait(timeout=max(0.1,started+grant.seconds-time.monotonic()))
                    observation=backend.inspect(name)["State"]
                    if observation.get("Running") is not False:
                        raise res.ContractError("Container did not terminate")
                    code=observation["ExitCode"]
                    if type(code) is not int:
                        raise res.ContractError("Invalid exit status")
                    record["exit_code"]=code
                    record["outcome"]="oom" if observation.get("OOMKilled") else ("completed" if code==0 else "failed")
        except (OSError,ValueError,KeyError,TypeError,subprocess.TimeoutExpired) as exc:
            record["outcome"]="error"
            record["error_type"]=type(exc).__name__
        except KeyboardInterrupt:
            record["outcome"]="cancelled"
        finally:
            # Daemon-owned cleanup terminates every process in the workload,
            # not merely the attached Docker CLI.
            record["state"]="cleaning"
            save(journal,record)
            if backend is not None:
                record["cleanup_confirmed"]=backend.cleanup(name,grant.cleanup_seconds)
            else:
                record["cleanup_confirmed"]=True  # no backend was constructed
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    record["cleanup_confirmed"]=False
                if proc.stdout:
                    proc.stdout.close()
            if record["cleanup_confirmed"]:
                remove_snapshot(snapshot)
            record["state"]="closed" if record["cleanup_confirmed"] else "cleanup_pending"
            record["duration_seconds"]=round(time.monotonic()-started,3)
            save(journal,record)
    return record

def recover(root,state_path,*,apply=False,docker_factory=Docker):
    root=project.root_path(root)
    state=init_state(root,state_path)
    results=[]
    for run in sorted(state.iterdir()):
        if not re.fullmatch(r"aet-[a-f0-9]{32}",run.name):
            continue
        if run.is_symlink() or not run.is_dir():
            raise res.ContractError("Invalid run directory")
        try:
            with FileLock(str(run/"active.lock"),timeout=0):
                journal=run/"run.json"
                record=json.loads(journal.read_bytes())
                if record.get("name")!=run.name or record.get("version")!=1:
                    raise res.ContractError("Invalid recovery journal")
                if record.get("state")=="closed":
                    continue
                if apply:
                    backend=docker_factory(state)
                    clean=backend.cleanup(run.name,30)
                    record.update(outcome="interrupted",cleanup_confirmed=clean,
                                  state="closed" if clean else "cleanup_pending")
                    if clean:
                        remove_snapshot(run/"source")
                    save(journal,record)
                results.append({"name":run.name,"state":record["state"],"cleanup_confirmed":record["cleanup_confirmed"]})
        except Timeout:
            results.append({"name":run.name,"state":"active","cleanup_confirmed":False})
    return {"runs":results,"applied":apply,"authorized":False}
