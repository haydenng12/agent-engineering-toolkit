import io
import json
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch
from aet import toolchain as t,project
from contracts import res
from test_sandbox import ProjectFixture

class ToolchainTests(ProjectFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.assets=self.parent/"assets";self.assets.mkdir()
        (self.assets/"data").write_bytes(b"hello")
        self.spec={"version":1,"base":"python@sha256:"+"a"*64,"base_id":"sha256:"+"b"*64,"epoch":1700000000,
                   "assets":[{"source":"data","destination":"wheels/data","sha256":"sha256:"+project.digest(b"hello"),"executable":False}]}
        self.path=self.parent/"recipe.json";self.path.write_text(json.dumps(self.spec))
    def test_recipe_and_staging(self):
        result=t.plan(self.root,self.path,self.assets)
        self.assertEqual(result["asset_bytes"],5)
        self.assertFalse(result["authorized"])
        for field,value in (("base","python:latest"),("base_id","latest"),("epoch",True),("assets",[])):
            with self.assertRaises(res.ContractError):t.recipe(json.dumps({**self.spec,field:value}).encode())
        for field,value in (("source","../outside"),("destination","../../etc"),("sha256","bad"),("executable",1)):
            with self.assertRaises(res.ContractError):t.recipe(json.dumps({**self.spec,"assets":[{**self.spec["assets"][0],field:value}]}).encode())
        with self.assertRaises(res.ContractError):t.recipe(json.dumps({**self.spec,"assets":self.spec["assets"]*2}).encode())
        (self.assets/"data").write_bytes(b"changed")
        with self.assertRaises(res.ContractError):t.plan(self.root,self.path,self.assets)
    def archive(self,path,tags=None,os_name="linux"):
        cfg=json.dumps({"os":os_name,"architecture":"amd64","config":{}}).encode()
        with tarfile.open(path,"w") as tar:
            for name,data in (("config.json",cfg),("manifest.json",json.dumps([{"Config":"config.json","RepoTags":tags,"Layers":[]}]).encode())):
                info=tarfile.TarInfo(name);info.size=len(data);tar.addfile(info,io.BytesIO(data))
        return "sha256:"+project.digest(cfg)
    def test_archive_and_replay(self):
        from unittest.mock import Mock
        path=self.parent/"image.tar";image=self.archive(path)
        self.assertEqual(t.inspect_archive(path),{"config_sha256":image,"manifest_sha256":None,"index_sha256":None,"architecture":"amd64"})
        digest,size=t.hash_file(path)
        lock={"version":1,"recipe_sha256":"sha256:"+"a"*64,"archive_sha256":digest,"archive_bytes":size,
              "config_sha256":image,"manifest_sha256":None,"index_sha256":None,"architecture":"amd64","authorized":False}
        lp=self.parent/"lock.json";lp.write_text(json.dumps(lock))
        backend=Mock();backend.require.side_effect=[("Loaded image ID: "+image+"\n").encode(),json.dumps([{"Id":image}]).encode()]
        with patch("aet.toolchain.sandbox.init_state",return_value=self.parent),patch("aet.toolchain.sandbox.Docker",return_value=backend):
            self.assertTrue(t.restore(self.root,self.parent,path,lp)["restored"])
            self.assertEqual(backend.require.call_args_list[0].args[0][:3],["image","load","--input"])
            lp.write_text(json.dumps({**lock,"archive_sha256":"sha256:"+"0"*64}))
            with self.assertRaises(res.ContractError):t.restore(self.root,self.parent,path,lp)
        self.archive(path,["existing:tag"])
        with self.assertRaises(res.ContractError):t.inspect_archive(path)
        self.archive(path,None,"windows")
        with self.assertRaises(res.ContractError):t.inspect_archive(path)
    def test_build_mock(self):
        from unittest.mock import Mock
        archive=self.parent/"output.tar"
        digest=t.plan(self.root,self.path,self.assets)["plan_sha256"]
        backend=Mock()
        def run(argv,timeout=15):
            if argv[:2]==["image","inspect"]:
                return json.dumps([{"Id":self.spec["base_id"],"Os":"linux","Config":{}}]).encode()
            output=argv[argv.index("--output")+1]
            path=Path(output.split("dest=")[1].split(",")[0])
            self.archive(path)
            self.assertIn("--network=none",argv)
            return b""
        backend.require.side_effect=run
        with patch("aet.toolchain.sandbox.init_state",return_value=self.parent),patch("aet.toolchain.sandbox.Docker",return_value=backend):
            with self.assertRaises(res.ContractError):t.build(self.root,self.parent,self.path,self.assets,archive,"bad")
            lock=t.build(self.root,self.parent,self.path,self.assets,archive,digest)
            self.assertEqual(lock["archive_sha256"],t.hash_file(archive)[0])
            with self.assertRaises(res.ContractError):t.build(self.root,self.parent,self.path,self.assets,archive,digest)
