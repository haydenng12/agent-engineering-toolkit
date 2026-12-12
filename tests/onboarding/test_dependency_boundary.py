import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import Mock,patch
from aet import dependency_analysis as d,project
from contracts import res

class DependencyBoundary(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.parent=Path(tmp.name).resolve();self.root=self.parent/"project";self.root.mkdir()
        self.archive=self.parent/"compiler.tgz"
        self.sources={"a.ts":"import './b';"}
    def build(self,member="package/lib/typescript.js",directory=False):
        with tarfile.open(self.archive,"w:gz") as tar:
            info=tarfile.TarInfo(member)
            if directory:info.type=tarfile.DIRTYPE;tar.addfile(info)
            else:
                raw=b"fixture compiler";info.size=len(raw);tar.addfile(info,io.BytesIO(raw))
        return base64.b64encode(hashlib.sha512(self.archive.read_bytes()).digest()).decode()
    def test_compiler_boundary(self):
        integrity=self.build()
        with patch("aet.dependency_analysis.TS_INTEGRITY",integrity),patch("aet.dependency_analysis.shutil.which",return_value=None):
            with self.assertRaises(res.ContractError):d.typescript_imports(self.root,self.sources,self.archive)
        with patch("aet.dependency_analysis.TS_INTEGRITY",integrity),patch("aet.dependency_analysis.shutil.which",return_value="/trusted/node"):
            expected={"a.ts":{"imports":[],"dynamic":False,"error":False}}
            def run(argv,**kwargs):
                self.assertEqual(argv[0],"/trusted/node")
                self.assertEqual(Path(argv[-1]).read_bytes(),b"fixture compiler")
                self.assertEqual(json.loads(kwargs["input"]),self.sources)
                self.assertNotIn("NODE_OPTIONS",kwargs["env"])
                self.assertEqual(kwargs["timeout"],20)
                return Mock(returncode=0,stdout=json.dumps(expected).encode())
            with patch("aet.dependency_analysis.subprocess.run",side_effect=run):
                self.assertEqual(d.typescript_imports(self.root,self.sources,self.archive),expected)
            for result in (Mock(returncode=1,stdout=b""),Mock(returncode=0,stdout=b"not JSON"),
                           Mock(returncode=0,stdout=b'{}'),Mock(returncode=0,stdout=b"x"*(d.MAX_TOTAL+1))):
                with patch("aet.dependency_analysis.subprocess.run",return_value=result):
                    with self.assertRaises(res.ContractError):d.typescript_imports(self.root,self.sources,self.archive)
            with patch("aet.dependency_analysis.subprocess.run",side_effect=subprocess.TimeoutExpired("node",20)):
                with self.assertRaises(res.ContractError):d.typescript_imports(self.root,self.sources,self.archive)
        for name,directory in (("other",False),("package/lib/typescript.js",True)):
            integrity=self.build(name,directory)
            with patch("aet.dependency_analysis.TS_INTEGRITY",integrity),patch("aet.dependency_analysis.shutil.which",return_value="/trusted/node"):
                with self.assertRaises(res.ContractError):d.typescript_imports(self.root,self.sources,self.archive)
    def test_analysis_shape(self):
        (self.root/"a.py").write_text("import b\n")
        (self.root/"b.py").write_text("pass\n")
        report=d.analyze(self.root,["a.py","b.py"])
        for field,value in (("edges",[{"from":"a.py","to":"outside","specifier":"x","line":1,"kind":"import"}]),
                            ("edges",{}),("incomplete",["outside"]),("files",[]),("version",True)):
            changed=dict(report,**{field:value});changed.pop("analysis_sha256")
            changed["analysis_sha256"]="sha256:"+project.digest(project.json_bytes(changed))
            with self.assertRaises(res.ContractError):d.validate(self.root,changed)
        self.assertEqual(d.resolve("a.py",{"specifier":"..outside"},set(),{},["."]),[])
