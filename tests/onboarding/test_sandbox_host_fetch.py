import hashlib
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from aet import sandbox_fetch as fetch,sandbox_host as host,sandbox as sb
from contracts import res
from test_sandbox import ProjectFixture, parse

class HostAndFetchTests(ProjectFixture,unittest.TestCase):
    def test_reject_invalid_and_corrupt_reservations(self):
        d = self.parent / "ledger"
        d.mkdir()
        name = "aet-" + "a"*32
        def reserve(run=name, values=None):
            host.reserve(self.root, run, {"runs":1} if values is None else values, {"runs":2}, directory=d)
        for run, values in (("../escape", {}), (name, {}), (name, {"runs":-1}), (name, {"runs":True})):
            with self.assertRaises(res.ContractError):
                reserve(run, values)
        with self.assertRaises(res.ContractError):
            host.release(self.root, "../escape", directory=d)
        host.release(self.root, name, directory=d)
        reserve()
        with self.assertRaisesRegex(res.ContractError, "Duplicate"):
            reserve()
        entry = d / (name + ".json")
        record = json.loads(entry.read_text())
        for invalid in (None, [], {}, {**record, "reservation": {}}, {**record, "reservation": {"runs":0}}):
            entry.write_text(json.dumps(invalid))
            with self.assertRaises(res.ContractError):
                reserve()
        for corrupt in ('{', 'not-json', '{"state":', '["unterminated]'):
            entry.write_text(corrupt)
            with self.subTest(corrupt=corrupt), self.assertRaisesRegex(res.ContractError, "Invalid shared reservation JSON"):
                reserve()
            with self.subTest(release=corrupt), self.assertRaisesRegex(res.ContractError, "Invalid shared reservation JSON"):
                host.release(self.root, name, directory=d)
        entry.unlink()
        entry.mkdir()
        with self.assertRaises(res.ContractError):
            reserve()

    def test_git_unavailable_unsafe_and_timed_out(self):
        from aet import sandbox_git as git
        def read():
            return git.git_read(self.root, ["rev-parse", "HEAD"], 80)
        with patch.object(git.shutil, "which", return_value=None), self.assertRaises(res.ContractError):
            read()
        with patch.object(git.shutil, "which", return_value="git"):
            with self.assertRaises(res.ContractError):
                read()
            info = self.root / ".git" / "objects" / "info"
            info.mkdir(parents=True)
            with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("sensitive", 10)):
                with self.assertRaisesRegex(res.ContractError, "^Git object read timed out$"):
                    read()
            (info / "alternates").touch()
            with self.assertRaisesRegex(res.ContractError, "alternate"):
                read()

    def test_git_materialization_rejects_inconsistent_objects(self):
        from aet import sandbox_git as git
        blob = b"100644 blob " + b"a"*40 + b"\tREADME.md\0"
        cases = ([b"tree"], [b"commit", b""], [b"commit", blob.replace(b"100644", b"120000")],
                 [b"commit", blob, b"999999999"], [b"commit", blob, b"2", b"x"])
        for index, responses in enumerate(cases):
            with self.subTest(index=index), patch.object(git, "git_read", side_effect=responses):
                with self.assertRaises(res.ContractError):
                    git.materialize(self.root, parse(), self.parent / str(index), "a"*40)

    def test_shared_reservations(self):
        d=self.parent/"ledger";d.mkdir()
        maximum=dict(sb.DEFAULT_LIMITS,max_runs=1)
        values={k:1 for k in maximum}
        name="aet-"+"a"*32
        other="aet-"+"b"*32
        host.reserve(self.parent/"one",name,values,maximum,directory=d)
        with self.assertRaisesRegex(res.ContractError,"Cross-state"):
            host.reserve(self.parent/"two",other,values,maximum,directory=d)
        with self.assertRaises(res.ContractError):
            host.release(self.parent/"two",name,directory=d)
        host.release(self.parent/"one",name,directory=d)
        host.reserve(self.parent/"two",other,values,maximum,directory=d)
        host.release(self.parent/"two",other,directory=d)
        self.assertEqual(list(d.glob("aet-*.json")),[])
    def test_exact_dependency_fetch(self):
        data=b"fixture"
        digest="sha256:"+hashlib.sha256(data).hexdigest()
        url="https://example.com/pkg.whl"
        args=fetch.plan(url,"8.8.8.8",digest,100,5)
        self.assertIn("example.com:443:8.8.8.8",args)
        self.assertNotIn("--location",args)
        for u,ip in (("http://example.com/a","8.8.8.8"),("https://user@example.com/a","8.8.8.8"),
                     ("https://example.com:444/a","8.8.8.8"),("https://example.com/a?token=x","8.8.8.8"),
                     (url,"127.0.0.1"),(url,"169.254.169.254"),(url,"10.0.0.1"),(url,"bad")):
            with self.assertRaises(res.ContractError):
                fetch.plan(u,ip,digest,100,5)
        with patch("aet.sandbox_fetch.shutil.which",return_value="/usr/bin/curl"),patch("aet.sandbox_fetch.subprocess.run",return_value=subprocess.CompletedProcess([],0,data,b"")):
            self.assertEqual(fetch.fetch(url,"8.8.8.8",digest,100,5),data)
            with self.assertRaises(res.ContractError):
                fetch.fetch(url,"8.8.8.8","sha256:"+"0"*64,100,5)
        with patch("aet.sandbox_fetch.shutil.which",return_value="/usr/bin/curl"),patch("aet.sandbox_fetch.subprocess.run",return_value=subprocess.CompletedProcess([],1,b"",b"")):
            with self.assertRaises(res.ContractError):
                fetch.fetch(url,"8.8.8.8",digest,100,5)
