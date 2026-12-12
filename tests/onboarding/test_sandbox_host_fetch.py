import hashlib
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from aet import sandbox_fetch as fetch,sandbox_host as host,sandbox as sb
from contracts import res
from test_sandbox import ProjectFixture

class HostAndFetchTests(ProjectFixture,unittest.TestCase):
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
