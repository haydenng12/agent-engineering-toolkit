import base64
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

from aet import sandbox as sb, sandbox_policy as sp, sandbox_export as ex, sandbox_git as git
from contracts import res
from test_sandbox import ProjectFixture,parse

class ExportTests(ProjectFixture,unittest.TestCase):
    def test_proposal(self):
        dest=self.parent/"snapshot"
        g=parse()
        snapshot=sp.snapshot(self.root,g,dest)
        self.addCleanup(sb.remove_snapshot,dest)
        def entry(path,data=b"new",executable=False):
            return {"path":path,"data":base64.b64encode(data).decode(),"executable":executable}
        def payload(entries):
            return json.dumps({"version":1,"files":entries}).encode()
        result=ex.proposal(payload([entry("src/main.py"),entry("src/new.py")]),dest,g,snapshot["sha256"])
        self.assertEqual([x["operation"] for x in result["changes"]],["replace","add"])
        self.assertFalse(result["authorized"])
        self.assertEqual(ex.proposal(payload([]),dest,g,snapshot["sha256"])["changes"][0]["operation"],"delete")
        self.assertEqual(ex.proposal(payload([entry("src/main.py",b"print(1)\n")]),dest,g,snapshot["sha256"])["changes"],[])
        for entries in ([entry("README.md")],[entry("../bad")],[entry("src/.env")],
                        [entry("src/main.py"),entry("src/MAIN.PY")],[entry("src/main.py/child")],
                        [{"path":"src/x","data":"%%%","executable":False}]):
            with self.assertRaises(res.ContractError):
                ex.proposal(payload(entries),dest,g,snapshot["sha256"])
        for raw in (b"bad",b"{}",b'{"version":1,"version":1,"files":[]}'):
            with self.assertRaises(res.ContractError):
                ex.proposal(raw,dest,g,snapshot["sha256"])

    def test_immutable_git_object(self):
        # Exercise object staging against the test host's explicitly selected Git.
        from unittest.mock import patch
        exe = shutil.which("git")
        self.assertIsNotNone(exe)
        selection = patch.object(git.shutil, "which", return_value=exe)
        selection.start()
        self.addCleanup(selection.stop)
        def run(*args):
            return subprocess.check_output(["git","-C",str(self.root),*args],stderr=subprocess.DEVNULL).decode().strip()
        run("init")
        run("add","src/main.py","README.md")
        run("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-m","fixture")
        commit=run("rev-parse","HEAD")
        (self.root/"src/main.py").write_text("dirty")
        dest=self.parent/"git-snapshot"
        result=git.materialize(self.root,parse(),dest,commit)
        self.addCleanup(sb.remove_snapshot,dest)
        self.assertEqual((dest/"src/main.py").read_bytes(),b"print(1)\n")
        self.assertEqual(result["commit"],commit)
        for bad in ("HEAD","0"*40):
            with self.assertRaises(res.ContractError):
                git.materialize(self.root,parse(),self.parent/"invalid",bad)
