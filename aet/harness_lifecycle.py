"""Persistent, transactional session ledger; no process or provider operations."""
import sqlite3
from contextlib import closing
from contracts.res import ContractError
from .harness_contract import require_text, validate_request

TRANSITIONS={
    "created":{"starting","blocked"},
    "starting":{"running","failed","interrupted"},
    "running":{"cancelling","completed","failed","timed_out","interrupted"},
    "cancelling":{"cancelled","failed","timed_out","interrupted"},
    "completed":{"closed"},
    "failed":{"closed"},
    "cancelled":{"closed"},
    "timed_out":{"closed"},
    "blocked":{"closed"},
    "interrupted":{"closed"},
    "closed":set(),
}

class Ledger:
    """Controller-owned DB, outside candidate workspace. Single supervisor owns runs."""
    def __init__(self,path):
        self.path=str(path)
        if self.path==":memory:" or not self.path.strip():
            raise ContractError("Ledger requires a persistent controller-owned path")
        with closing(self.connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS sessions(
                request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, role TEXT NOT NULL,
                profile TEXT NOT NULL, snapshot TEXT NOT NULL, policy TEXT NOT NULL,
                state TEXT NOT NULL, session_id TEXT UNIQUE, outcome TEXT)""")
    def connect(self):
        return sqlite3.connect(self.path,timeout=5)
    def create(self,req):
        validate_request(req)
        try:
            with closing(self.connect()) as db, db:
                db.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,'created',NULL,NULL)",
                           (req.request_id,req.run_id,req.role.value,req.profile,req.snapshot,req.policy))
        except sqlite3.IntegrityError as exc:
            raise ContractError("Request identity reused") from exc
    def get(self,request_id):
        with closing(self.connect()) as db:
            db.row_factory=sqlite3.Row
            row=db.execute("SELECT * FROM sessions WHERE request_id=?",(request_id,)).fetchone()
            if row is None:
                raise ContractError("Unknown request")
            return dict(row)
    def transition(self,request_id,expected,target,session_id=None):
        if target not in TRANSITIONS.get(expected,set()):
            raise ContractError("Illegal session transition")
        if target=="running":
            require_text(session_id,"provider session identity")
        elif session_id is not None:
            raise ContractError("Session identity only bound at start")
        outcome=target if target in {"completed","failed","cancelled","timed_out","blocked","interrupted"} else None
        try:
            with closing(self.connect()) as db, db:
                cur=db.execute("""UPDATE sessions SET state=?,session_id=COALESCE(?,session_id),
                    outcome=COALESCE(?,outcome) WHERE request_id=? AND state=?""",
                    (target,session_id,outcome,request_id,expected))
                if cur.rowcount!=1:
                    raise ContractError("Stale lifecycle transition")
        except sqlite3.IntegrityError as exc:
            raise ContractError("Provider session identity reused") from exc
    def interrupt_active(self,run_id):
        """On supervisor restart only, after exclusive ownership is established."""
        with closing(self.connect()) as db, db:
            return db.execute("""UPDATE sessions SET state='interrupted',outcome='interrupted'
                WHERE run_id=? AND state IN ('starting','running','cancelling')""",(run_id,)).rowcount
