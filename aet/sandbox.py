"""Offline Docker sandbox supervisor. Linux only, no host fallback.

Trusted controller and local daemon are outside the candidate. No agent process
is started until the exact container configuration has been inspected.
"""
from dataclasses import asdict
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import queue
import threading
import subprocess
import sys
import time
import uuid

from filelock import FileLock, Timeout
from contracts import res
from . import project, sandbox_policy as policy
from .transactions import fsync_dir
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

def create_args(name,grant,snapshot,argv,interactive=False,export=False,network="none",entrypoint=ENTRY,environment=None):
    # Split total writable tmpfs budget; /dev/shm and /tmp also count.
    disk=grant.disk_mib*policy.MIB
    shm=4*policy.MIB
    tmp=(disk-shm)//(len(grant.writable)+1)
    args=["create","--name",name,"--label",LABEL+"="+name,
          "--pull=never","--runtime",grant.runtime,"--network="+network,"--ipc=private",
          "--cgroupns=private","--user",f"{UID}:{UID}","--read-only",
          "--cap-drop=ALL","--security-opt=no-new-privileges:true","--init",
          "--memory",str(grant.memory_mib*policy.MIB),"--memory-swap",str(grant.memory_mib*policy.MIB),
          "--cpus",f"{grant.cpu_millicores/1000:.3f}","--pids-limit",str(grant.pids),
          "--ulimit","nofile=256:256","--ulimit","core=0:0",
          "--shm-size",str(shm),"--log-driver=none","--no-healthcheck",
          "--restart=no","--workdir=/workspace" if snapshot is not None else "--workdir=/tmp",
          "--entrypoint",entrypoint]
    for key,value in sorted((environment or {}).items()):args.extend(["--env",key+"="+value])
    if network=="none":args.append("--hostname=aet-workload")
    if interactive:
        args.append("--interactive")
    if snapshot is not None and "," in str(snapshot):
        raise res.ContractError("Unsupported snapshot mount path")
    for dest in (("/input","/workspace") if snapshot is not None else ()):
        args.extend(["--mount",f"type=bind,src={snapshot},dst={dest},readonly,bind-propagation=rprivate"])
    def tmpfs(dest):
        return f"{dest}:rw,nosuid,nodev,size={tmp},uid={UID},gid={UID},mode=0700"
    args.extend(["--tmpfs",tmpfs("/tmp")])
    for path in grant.writable:
        args.extend(["--tmpfs",tmpfs("/workspace/"+path)])
    if snapshot is None:
        return args+[grant.image,*command(argv)[1:]]
    bootstrap=BOOTSTRAP
    if export:
        from .sandbox_export import COLLECTOR
        bootstrap=BOOTSTRAP[:BOOTSTRAP.index("# Python process is replaced")]+COLLECTOR
    return args+[grant.image,"-I","-S","-c",bootstrap,json.dumps({"writable":grant.writable}),*command(argv)]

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
    def info(self,grant,timeout=15):
        started=time.monotonic()
        info=json.loads(self.require(["info","--format","{{json .}}"],timeout))
        if info.get("OSType")!="linux" or str(info.get("CgroupVersion"))!="2" or info.get("CgroupDriver") not in {"systemd","cgroupfs"}:
            raise res.ContractError("Linux Docker cgroup v2 enforcement required")
        if not all(info.get(k) is True for k in ("MemoryLimit","SwapLimit","CpuCfsQuota","PidsLimit")):
            raise res.ContractError("Required kernel resource controls unavailable")
        security=info.get("SecurityOptions",[])
        if not any("name=seccomp" in option and "profile=builtin" in option for option in security):
            raise res.ContractError("Built-in Docker seccomp profile required")
        if grant.runtime not in info.get("Runtimes",{}):
            raise res.ContractError("Approved runtime unavailable")
        image=json.loads(self.require(["image","inspect",grant.image],max(0.1,timeout-(time.monotonic()-started))))[0]
        if image.get("Id")!=grant.image or image.get("Os")!="linux" or image["Config"].get("Volumes"):
            raise res.ContractError("Image mismatch or implicit writable volumes")
        # Trusted image supply chain remains separate; no inherited image healthcheck.
        observed = {"runtime":grant.runtime,"image":grant.image,"server":info.get("ServerVersion"),"cgroup":"2"}
        if grant.runtime == "runsc":
            runtime = info["Runtimes"]["runsc"]
            path = runtime.get("path") if isinstance(runtime, dict) else None
            if not isinstance(path, str) or not Path(path).is_absolute() or not Path(path).is_file():
                raise res.ContractError("Docker must identify the local runsc executable")
            identity = hashlib.sha256()
            with Path(path).open("rb") as binary:
                for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                    identity.update(chunk)
            observed["runtime_sha256"] = "sha256:" + identity.hexdigest()
        return observed
    def probe(self,name,argv,timeout):
        # Fixed operator probe inside the existing nonroot sandbox; discard raw output.
        return subprocess.run(self.base+["exec","--user",f"{UID}:{UID}",name,*command(argv)],
                              env=self.env,cwd=self.config,stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=timeout,check=False).returncode==0
    def start(self,name,interactive=False):
        args=["start","--attach"]+(["--interactive"] if interactive else [])+[name]
        return subprocess.Popen(self.base+args,env=self.env,cwd=self.config,
                                stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    def inspect(self,name,timeout=10):
        return json.loads(self.require(["container","inspect",name],timeout))[0]
    def cleanup(self,name,seconds):
        deadline=time.monotonic()+seconds
        try:
            def remaining():
                return max(0.1,deadline-time.monotonic())
            while time.monotonic()<deadline:
                # Never remove an unrelated container with a colliding name.
                left=self.require(["ps","-aq","--filter","name=^/"+name+"$"],remaining()).decode().split()
                if not left:
                    return True
                ids=self.require(["ps","-aq","--filter","name=^/"+name+"$",
                                  "--filter","label="+LABEL+"="+name],remaining()).decode().split()
                if set(ids)!=set(left):
                    # A simultaneous removal can change listings. Retry only
                    # if there is no unmatched live ID; never delete by name.
                    if ids:
                        return False
                    time.sleep(0.05)
                    continue
                for ident in ids:
                    self.call(["rm","-f","-v",ident],remaining())
                time.sleep(0.05)
            return False
        except (OSError,ValueError,subprocess.TimeoutExpired):
            return False

def assert_config(info,grant,snapshot,interactive=False,network="none",entrypoint=ENTRY,environment=None):
    """Inspect effective Docker configuration before starting any workload."""
    h,c=info["HostConfig"],info["Config"]
    if (info.get("Image")!=grant.image or c.get("User")!=f"{UID}:{UID}" or
        h.get("Privileged") is not False or h.get("ReadonlyRootfs") is not True or
        h.get("NetworkMode")!=network or h.get("PidMode") not in ("", "private") or
        h.get("IpcMode")!="private" or h.get("CgroupnsMode")!="private" or
        h.get("Runtime")!=grant.runtime or h.get("CapAdd") or
        set(h.get("CapDrop") or [])!={"ALL"} or "no-new-privileges:true" not in (h.get("SecurityOpt") or []) or
        h.get("Memory")!=grant.memory_mib*policy.MIB or h.get("MemorySwap")!=grant.memory_mib*policy.MIB or
        h.get("NanoCpus")!=grant.cpu_millicores*1000000 or h.get("PidsLimit")!=grant.pids or
        h.get("ShmSize")!=4*policy.MIB or h.get("LogConfig",{}).get("Type")!="none" or
        h.get("RestartPolicy",{}).get("Name")!="no" or h.get("Init") is not True or
        h.get("Devices") or h.get("DeviceRequests") or h.get("Binds") or h.get("PortBindings") or
        h.get("PublishAllPorts") or h.get("VolumesFrom") or h.get("GroupAdd") or h.get("Links") or
        h.get("UTSMode") not in ("", "private") or c.get("OpenStdin") is not interactive):
        raise res.ContractError("Docker configuration did not match approved isolation")
    observed_env=set(c.get("Env") or [])
    if any(key+"="+value not in observed_env for key,value in (environment or {}).items()):
        raise res.ContractError("Unexpected service environment")
    expected={"/tmp",*("/workspace/"+w for w in grant.writable)}
    tmpfs=h.get("Tmpfs") or {}
    if set(tmpfs)!=expected:
        raise res.ContractError("Unexpected writable mounts")
    size=(grant.disk_mib*policy.MIB-4*policy.MIB)//(len(grant.writable)+1)
    flags={"rw","nosuid","nodev",f"size={size}",f"uid={UID}",f"gid={UID}","mode=0700"}
    if any(set(value.split(","))!=flags for value in tmpfs.values()):
        raise res.ContractError("Unexpected scratch mount options")
    mounts=[m for m in info.get("Mounts",[]) if m.get("Type")!="tmpfs"]
    if len(mounts)!=(2 if snapshot is not None else 0) or {m.get("Destination") for m in mounts}!=({"/input","/workspace"} if snapshot is not None else set()) or any(
        m.get("Type")!="bind" or m.get("RW") is not False or m.get("Source")!=str(snapshot)
        or m.get("Propagation")!="rprivate" for m in mounts):
        raise res.ContractError("Unexpected host mount")
    if c.get("Entrypoint")!=[entrypoint] or c.get("WorkingDir")!=("/workspace" if snapshot is not None else "/tmp"):
        raise res.ContractError("Unexpected entrypoint")

def init_state(root,path):
    if sys.platform!="linux":
        raise res.ContractError("Linux sandbox host required")
    state=policy.external_path(path,root)
    state.mkdir(mode=0o700,parents=True,exist_ok=True)
    if state.stat().st_mode&0o077 or state.stat().st_uid!=os.getuid():
        raise res.ContractError("Sandbox state must be private and operator-owned (0700)")
    return state

def remove_snapshot(path):
    if path.exists():
        path.chmod(0o700)
        for p in path.rglob("*"):
            if not p.is_symlink() and (p.is_dir() or (os.name == "nt" and p.is_file())):
                p.chmod(0o700)
        shutil.rmtree(path)

def save(path,record):
    project.atomic_write(path,project.json_bytes(record),path.read_bytes() if path.exists() else None)
    fsync_dir(path.parent)

# Shared admission limit per operator state directory. Distinct state roots or
# other Docker users are outside this accounting; this is not a host-wide quota.
DEFAULT_LIMITS={"max_runs":2,"memory_mib":8192,"cpu_millicores":4000,
                "pids":512,"disk_mib":4096,"log_mib":128}

def limits(state):
    path=state/"limits.json"
    if not path.exists():
        return dict(DEFAULT_LIMITS)
    if path.is_symlink() or not path.is_file():
        raise res.ContractError("Invalid operator limits file")
    with path.open("rb") as stream:
        data=res.parse_yaml(stream.read(res.MAX_BYTES+1))
    if not isinstance(data,dict) or set(data)!=set(DEFAULT_LIMITS):
        raise res.ContractError("Invalid aggregate limits")
    for key,value in data.items():
        if type(value) is not int or not 1<=value<=DEFAULT_LIMITS[key]:
            raise res.ContractError("Aggregate limits may only restrict the initial defaults")
    return data

def reservations(state):
    result={k:0 for k in DEFAULT_LIMITS}
    for run in state.iterdir():
        if not re.fullmatch(r"aet-[a-f0-9]{32}",run.name):
            continue
        if run.is_symlink() or not run.is_dir():
            raise res.ContractError("Invalid run directory")
        path=run/"run.json"
        if not path.is_file():
            raise res.ContractError("Unreconciled run journal")
        record=json.loads(path.read_bytes())
        if record.get("name")!=run.name or record.get("version")!=1:
            raise res.ContractError("Invalid run journal")
        if record.get("state")=="closed" and record.get("cleanup_confirmed") is True:
            continue
        try:
            with FileLock(str(run/"active.lock"),timeout=0):
                raise res.ContractError("Unreconciled sandbox run; recover before admission")
        except Timeout:
            pass
        reservation=record.get("reservation")
        if not isinstance(reservation,dict) or set(reservation)!=set(DEFAULT_LIMITS):
            raise res.ContractError("Missing active resource reservation")
        for key,value in reservation.items():
            if type(value) is not int or value<=0:
                raise res.ContractError("Invalid active resource reservation")
            result[key]+=value
    return result

@contextmanager
def admit(state,run,grant,record,global_accounting=False):
    """Atomically reserve resources before any source staging or daemon command."""
    reservation={k:(1 if k=="max_runs" else getattr(grant,k)) for k in DEFAULT_LIMITS}
    active=None
    shared=False
    try:
        with FileLock(str(state/"admission.lock"),timeout=5):
            maximum=limits(state)
            current=reservations(state)
            if any(current[k]+reservation[k]>maximum[k] for k in maximum):
                raise res.ContractError("Aggregate sandbox resource limit exceeded")
            run.mkdir(mode=0o700)
            active=FileLock(str(run/"active.lock"),timeout=0)
            active.acquire()
            record["reservation"]=reservation
            save(run/"run.json",record)
            fsync_dir(state)
            if global_accounting:
                from .sandbox_host import reserve
                reserve(state,run.name,reservation,DEFAULT_LIMITS)
                shared=True
        yield
    except Timeout as exc:
        raise res.ContractError("Sandbox admission lock unavailable") from exc
    finally:
        try:
            if shared and record.get("cleanup_confirmed") is True and record.get("state")=="closed":
                from .sandbox_host import release
                release(state,run.name)
            elif global_accounting and not shared and active is not None:
                # No workload can have started before reservation succeeded.
                record.update(state="closed",cleanup_confirmed=True,outcome="blocked")
                save(run/"run.json",record)
        finally:
            if active is not None:
                active.release()

class Duplex:
    """Bounded byte transport for a trusted protocol bridge.

    Supervisor owns I/O and deadlines; bridge uses nonblocking send and timed
    receive from a separate task/thread. No raw pipe, shell, or daemon socket.
    Stderr never enters the protocol channel.
    """
    def __init__(self):
        self.inbound=queue.Queue(maxsize=16)
        self.outbound=queue.Queue(maxsize=16)
        self.finished=threading.Event()
        self._input_closed=False
        self._lock=threading.Lock()
    def send(self,data):
        if not isinstance(data,bytes) or not 1<=len(data)<=65536:
            raise res.ContractError("Transport chunk must contain 1..65536 bytes")
        with self._lock:
            if self.finished.is_set() or self._input_closed:
                raise res.ContractError("Transport input closed")
            try:
                self.inbound.put_nowait(data)
            except queue.Full as exc:
                raise res.ContractError("Transport input queue full") from exc
    def close_input(self):
        with self._lock:
            self._input_closed=True
    def receive(self,timeout=0.1):
        if not isinstance(timeout,(int,float)) or not 0<=timeout<=1:
            raise res.ContractError("Invalid receive wait")
        try:
            return self.outbound.get(timeout=timeout)
        except queue.Empty:
            return None

def drain(proc,deadline,limit,cancelled,channel=None,capture=None,diagnostic=None,stream_sink=None):
    """Separate stdout and stderr; cap aggregate output and protocol input."""
    count=sent=0
    pending=b""
    with selectors.DefaultSelector() as selector:
        for stream in (proc.stdout,proc.stderr):
            if stream is not None:
                os.set_blocking(stream.fileno(),False)
                selector.register(stream,selectors.EVENT_READ)
        if channel is not None:
            os.set_blocking(proc.stdin.fileno(),False)
        while True:
            if cancelled():
                return "cancelled",count
            if time.monotonic()>=deadline:
                return "timed_out",count
            if channel is not None and not proc.stdin.closed:
                if not pending:
                    try:
                        pending=channel.inbound.get_nowait()
                    except queue.Empty:
                        if channel._input_closed:
                            proc.stdin.close()
                if pending:
                    if sent+len(pending)>limit:
                        return "input_limit",count
                    try:
                        n=os.write(proc.stdin.fileno(),pending)
                        pending=pending[n:]
                        sent+=n
                    except BlockingIOError:
                        pass
                    except BrokenPipeError:
                        return "transport_error",count
            if not selector.get_map():
                return "exited",count
            for key,_ in selector.select(min(0.05,max(0,deadline-time.monotonic()))):
                try:
                    data=os.read(key.fileobj.fileno(),min(65536,limit-count+1))
                except BlockingIOError:
                    continue
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                count+=len(data)
                if count>limit:
                    return "output_limit",count
                if stream_sink is not None:
                    stream_sink("stdout" if key.fileobj is proc.stdout else "stderr", data)
                if diagnostic is not None:diagnostic(data)
                if capture is not None and key.fileobj is proc.stdout:
                    if len(capture)+len(data)>8*1024*1024:
                        return "output_limit",count
                    capture.extend(data)
                if channel is not None and key.fileobj is proc.stdout:
                    try:
                        channel.outbound.put_nowait(data)
                    except queue.Full:
                        return "transport_backpressure",count

def execute(root,state_path,grant,role,argv,*,cancelled=lambda:False,docker_factory=Docker,channel=None,commit=None,export=False,expected_manifest=None,expected_grant=None,expected_snapshot=None,sidecars=None,argv_factory=None,diagnostic_sink=None,environment_lock=None,stream_sink=None,run_deadline=None,expected_runtime_sha256=None):
    root=project.root_path(root)
    argv=command(argv)
    if sidecars is not None and (docker_factory is not Docker or export or channel is not None or argv_factory is None):
        raise res.ContractError("Sidecar execution requires trusted environment controller")
    bundle=project.load(root)
    grant=policy.effective(policy.validate_grant(grant),bundle,role)
    if expected_manifest is not None and expected_manifest!="sha256:"+project.digest(project.json_bytes(bundle)):
        raise res.ContractError("Manifest changed after environment approval")
    if expected_grant is not None and expected_grant!="sha256:"+project.digest(project.json_bytes(asdict(grant))):
        raise res.ContractError("Grant changed after environment approval")
    if export and (role is not Role.IMPLEMENTER or not grant.writable or channel is not None):
        raise res.ContractError("Export requires offline writable implementation workload")
    if environment_lock is not None:
        from .environment_contract import validate_lock
        validate_lock(environment_lock)
        if any(environment_lock[k]!=v for k,v in (("manifest_sha256",expected_manifest),("grant_sha256",expected_grant),("snapshot_sha256",expected_snapshot))):
            raise res.ContractError("Environment lock does not match approved execution")
    state=init_state(root,state_path)
    capture=bytearray() if export else None
    name="aet-"+uuid.uuid4().hex
    run=state/name
    record={"version":1,"name":name,"state":"preparing","role":role.value,
            "outcome":"blocked","cleanup_confirmed":False,"exit_code":None,"project_root":str(root),"policy_sha256":"sha256:"+project.digest(project.json_bytes(bundle["policy"])),
            "output_bytes":0,"authorized":False}
    journal=run/"run.json"
    snapshot=run/"source"
    proc=None
    service_processes=[]
    watchdog=None
    backend=None
    started=time.monotonic()
    deadline = started + grant.seconds
    if run_deadline is not None:
        deadline = min(deadline, run_deadline)
    create_uncertain=False
    def remaining():
        left=deadline-time.monotonic()
        if left<=0:
            raise subprocess.TimeoutExpired("sandbox deadline",grant.seconds)
        return left
    with admit(state,run,grant,record,global_accounting=docker_factory is Docker):
        try:
            if environment_lock is not None:
                save(run/"environment-lock.json",environment_lock)
                record["environment_lock_sha256"]=environment_lock["lock_sha256"]
            if commit is None:
                staged=policy.snapshot(root,grant,snapshot)
            else:
                from .sandbox_git import materialize
                staged=materialize(root,grant,snapshot,commit)
                record["git_commit"]=staged["commit"]
            record["snapshot"]=staged["sha256"]
            if expected_snapshot is not None and expected_snapshot!=record["snapshot"]:
                raise res.ContractError("Source snapshot changed after environment approval")
            record["grant_sha256"]="sha256:"+project.digest(project.json_bytes(asdict(grant)))
            backend=docker_factory(state)
            record["backend"]=backend.info(grant,timeout=min(15,remaining()))
            if expected_runtime_sha256 is not None and record["backend"].get("runtime_sha256") != expected_runtime_sha256:
                raise res.ContractError("Runtime build differs from protected policy")
            record["state"]="creating"
            save(journal,record)
            work_grant=grant
            network="none"
            if sidecars:
                from .environment_sidecars import start as start_services,names,KINDS
                from .sandbox_watchdog import Watchdog
                record["sidecars"]=names(name,[s for s in sidecars if s["adapter"] in KINDS])
                save(journal,record)
                watchdog=Watchdog(state,name,deadline,grant.cleanup_seconds)
                watchdog.ready(min(5,remaining()))
                create_uncertain=True
                work_grant,network,descriptors=start_services(backend,name,grant,sidecars,remaining,watchdog,diagnostic_sink,service_processes)
                create_uncertain=False
                record["observed_services"]=[{"id":d["id"],"image":d["observed_image"],"runtime":d["observed_runtime"],"readiness":d["readiness_level"]} for d in descriptors]
                save(journal,record)
                argv=command(argv_factory(descriptors))
                if watchdog.proc.poll() is not None:
                    raise res.ContractError("Service watchdog stopped before workload creation")
            args=create_args(name,work_grant,snapshot,argv,channel is not None,export,network)
            create_timeout=min(15,remaining())
            create_uncertain=True
            backend.require(args,timeout=create_timeout)
            create_uncertain=False
            assert_config(backend.inspect(name,timeout=min(10,remaining())),work_grant,snapshot,channel is not None,network)
            if cancelled():
                record["outcome"]="cancelled"
            elif time.monotonic()>=deadline:
                record["outcome"]="timed_out"
            else:
                # Real backend always gets an independent deadline/parent-death
                # watchdog before any workload starts. Test doubles never launch Docker.
                if docker_factory is Docker and watchdog is None:
                    from .sandbox_watchdog import Watchdog
                    watchdog=Watchdog(state,name,deadline,grant.cleanup_seconds)
                    watchdog.ready(min(5,remaining()))
                record["state"]="running"
                save(journal,record)
                remaining()
                proc=backend.start(name,channel is not None)
                operator_cancelled=False
                def stop():
                    nonlocal operator_cancelled
                    operator_cancelled=cancelled()
                    return operator_cancelled or (watchdog is not None and watchdog.proc.poll() is not None)
                status,count=drain(proc,deadline,grant.log_mib*policy.MIB,stop,channel,capture,
                                   (lambda data:diagnostic_sink("workload",data)) if diagnostic_sink else None, stream_sink)
                if operator_cancelled:
                    status="cancelled"
                elif time.monotonic()>=deadline:
                    status="timed_out"
                elif watchdog is not None and watchdog.proc.poll() is not None:
                    status="watchdog_failed"
                record["output_bytes"]=count
                record["outcome"]=status
                if status=="exited":
                    attached=proc.wait(timeout=max(0.1,deadline-time.monotonic()))
                    observation=backend.inspect(name,timeout=min(10,remaining()))["State"]
                    if observation.get("Running") is not False or observation.get("Status")!="exited":
                        raise res.ContractError("Container did not terminate")
                    if type(observation.get("OOMKilled")) is not bool or not isinstance(observation.get("Error"),str):
                        raise res.ContractError("Incomplete container exit observation")
                    if observation["Error"]:
                        record["startup_error"]=True
                        raise res.ContractError("Container reported a startup error")
                    code=observation["ExitCode"]
                    if type(code) is not int or not 0<=code<=255:
                        raise res.ContractError("Invalid exit status")
                    if code==0 and attached!=0:
                        raise res.ContractError("Container output transport failed")
                    record["exit_code"]=code
                    record["outcome"]="oom" if observation.get("OOMKilled") else ("completed" if code==0 else "failed")
                    if record["outcome"]=="completed" and any(not backend.inspect(child,timeout=min(10,remaining()))["State"]["Running"] for child in record.get("sidecars",[])):
                        record["outcome"]="service_failed"
                    if export and record["outcome"]=="completed":
                        from .sandbox_export import proposal
                        candidate=proposal(bytes(capture),snapshot,grant,record["snapshot"])
                        save(run/"proposal.json",candidate)
                        record["proposal_sha256"]="sha256:"+project.digest(project.json_bytes(candidate))
        except subprocess.TimeoutExpired:
            record["outcome"]="timed_out"
        except (OSError,ValueError,KeyError,TypeError) as exc:
            record["outcome"]="error"
            record["error_type"]=type(exc).__name__
            if isinstance(exc,res.ContractError):
                record["reason"]=str(exc)
        except KeyboardInterrupt:
            record["outcome"]="cancelled"
        finally:
            # Daemon-owned cleanup terminates every process in the workload,
            # not merely the attached Docker CLI.
            record["state"]="cleaning"
            record["create_uncertain"]=create_uncertain
            # Watchdog is the primary remover once armed; controller is fallback.
            # Never require two independent removals to win the same race.
            try:
                save(journal,record)
            finally:
                if watchdog is not None:
                    observed=watchdog.finish(grant.cleanup_seconds)
                    record["watchdog"]=observed
                    record["cleanup_confirmed"]=observed.get("cleanup_confirmed") is True
                    if observed.get("trigger")=="deadline" and record["outcome"] not in ("completed","failed","oom","cancelled"):
                        record["outcome"]="timed_out"
                        record["exit_code"]=None
                    if not record["cleanup_confirmed"] and record["outcome"]=="completed":
                        record["outcome"]="watchdog_failed"
                if not record["cleanup_confirmed"]:
                    if backend is not None and record.get("sidecars"):
                        from .environment_sidecars import group_cleanup
                        record["cleanup_confirmed"]=group_cleanup(backend,name,state,grant.cleanup_seconds) and not create_uncertain
                    else:
                        record["cleanup_confirmed"]=(backend.cleanup(name,grant.cleanup_seconds) if backend is not None else True) and not create_uncertain
            if create_uncertain:
                record["cleanup_confirmed"]=False
            if channel is not None:
                channel.finished.set()
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    record["cleanup_confirmed"]=False
                for stream in (proc.stdin,proc.stdout,proc.stderr):
                    if stream:
                        stream.close()
            for attached,thread in service_processes:
                if attached.poll() is None:attached.kill()
                try:attached.wait(timeout=5)
                except subprocess.TimeoutExpired:record["cleanup_confirmed"]=False
                thread.join(timeout=2)
                if thread.is_alive():record["cleanup_confirmed"]=False
                for stream in (attached.stdout,attached.stderr):
                    if stream:stream.close()
            if record["outcome"]!="completed" or not record["cleanup_confirmed"]:
                (run/"proposal.json").unlink(missing_ok=True)
                record.pop("proposal_sha256",None)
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
                if not journal.is_file():
                    results.append({"name":run.name,"state":"journal_missing","cleanup_confirmed":False})
                    continue
                record=json.loads(journal.read_bytes())
                if record.get("name")!=run.name or record.get("version")!=1:
                    raise res.ContractError("Invalid recovery journal")
                if record.get("state")=="closed" and record.get("cleanup_confirmed") is True:
                    if apply and docker_factory is Docker:
                        from .sandbox_host import release
                        release(state,run.name)
                    continue
                if apply:
                    backend=docker_factory(state)
                    if record.get("sidecars"):
                        from .environment_sidecars import group_cleanup
                        clean=group_cleanup(backend,run.name,state,30)
                    else:
                        clean=backend.cleanup(run.name,30)
                    record.update(outcome="interrupted",cleanup_confirmed=clean,
                                  state="closed" if clean else "cleanup_pending")
                    if clean:
                        remove_snapshot(run/"source")
                    (run/"proposal.json").unlink(missing_ok=True)
                    record.pop("proposal_sha256",None)
                    save(journal,record)
                    if clean and docker_factory is Docker:
                        from .sandbox_host import release
                        release(state,run.name)
                results.append({"name":run.name,"state":record["state"],"cleanup_confirmed":record["cleanup_confirmed"]})
        except Timeout:
            results.append({"name":run.name,"state":"active","cleanup_confirmed":False})
    return {"runs":results,"applied":apply,"authorized":False}
