"""Independent Linux supervisor lease/deadline watchdog.

Uses OS pipe EOF (all children close inherited FDs) and Docker's daemon-owned
process teardown. No workload credentials or source mounts. This does not
survive simultaneous watchdog/daemon/host loss; restart recovery still applies.
"""
import json
import math
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time

from contracts import res

def wait_trigger(stream,deadline):
    with selectors.DefaultSelector() as selector:
        selector.register(stream,selectors.EVENT_READ)
        while True:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                return "deadline"
            if selector.select(remaining):
                # Any data is also a stop signal; only the trusted controller
                # owns the write end. Ordinary completion closes the lease.
                os.read(stream.fileno(),1)
                return "lease_closed"

class Watchdog:
    def __init__(self,state,name,deadline,cleanup_seconds):
        self.path=state/name/"watchdog.json"
        self.proc=subprocess.Popen([sys.executable,"-I","-m","aet.sandbox_watchdog",
                                    str(state),name,str(deadline),str(cleanup_seconds)],
                                   env={"PATH":"/usr/local/bin:/usr/bin:/bin","LANG":"C.UTF-8"},
                                   cwd=state,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL,start_new_session=True)
    def ready(self,timeout):
        with selectors.DefaultSelector() as selector:
            selector.register(self.proc.stdout,selectors.EVENT_READ)
            if not selector.select(timeout) or os.read(self.proc.stdout.fileno(),1)!=b"R":
                raise res.ContractError("Independent sandbox watchdog unavailable")
    def finish(self,seconds):
        try:
            if not self.proc.stdin.closed:
                self.proc.stdin.close()
            self.proc.wait(timeout=seconds+1)
            if self.proc.returncode!=0 or not self.path.is_file():
                return {"error":"watchdog exited without successful evidence","cleanup_confirmed":False}
            record=json.loads(self.path.read_bytes())
            if record.get("trigger") not in ("deadline","lease_closed") or type(record.get("cleanup_confirmed")) is not bool:
                return {"error":"invalid watchdog observation","cleanup_confirmed":False}
            return record
        except (OSError,ValueError,subprocess.TimeoutExpired):
            # Do not kill a watchdog which might still finish removal.
            return {"error":"watchdog cleanup observation unavailable","cleanup_confirmed":False}
        finally:
            self.proc.stdout.close()

def main(argv=None):
    from .sandbox import Docker, save
    args=sys.argv[1:] if argv is None else argv
    if len(args)!=4:
        return 2
    try:
        state=Path(args[0]).resolve(strict=True)
        name=args[1]
        deadline=float(args[2])
        seconds=int(args[3])
        if (not re.fullmatch(r"aet-[a-f0-9]{32}",name) or not math.isfinite(deadline)
                or not 5<=seconds<=120 or not state.is_dir() or state.stat().st_mode&0o077
                or state.stat().st_uid!=os.getuid() or not (state/name).is_dir()
                or (state/name).is_symlink() or deadline>time.monotonic()+3600):
            return 2
        backend=Docker(state)
        # If parent has already gone, BrokenPipe is a trigger, not a reason
        # to abandon cleanup of the approved container.
        try:
            sys.stdout.buffer.write(b"R")
            sys.stdout.buffer.flush()
            trigger=wait_trigger(sys.stdin.buffer,deadline)
        except BrokenPipeError:
            trigger="lease_closed"
        from .environment_sidecars import group_cleanup
        clean=group_cleanup(backend,name,state,seconds)
        save(state/name/"watchdog.json",{"trigger":trigger,"cleanup_confirmed":clean})
        return 0 if clean else 1
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return 2

if __name__=="__main__":
    raise SystemExit(main())
