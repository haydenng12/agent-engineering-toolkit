from pathlib import Path
import tempfile
import unittest
from aet import dependency_analysis as d

class RealTypeScript(unittest.TestCase):
    def test_pinned_parser(self):
        archive=Path("typescript-5.8.3.tgz").resolve(strict=True)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"project";root.mkdir()
            (root/"a.ts").write_text("import {x} from './b.js';\nexport {x} from './b';\nconst x2=import('./b');\nconst y=import(name);\n// import 'fake';\n")
            (root/"b.ts").write_text("export const x=42;")
            (root/"view.tsx").write_text("import {x} from './b'; export const View=()=> <div>{x}</div>;")
            (root/"bad.ts").write_text("import {")
            report=d.analyze(root,["a.ts","b.ts","view.tsx","bad.ts"],typescript_archive=archive)
            self.assertEqual({e["to"] for e in report["edges"]},{"b.ts"})
            self.assertEqual(len(report["edges"]),4)
            self.assertEqual(set(report["incomplete"]),{"a.ts","bad.ts"})
            self.assertEqual(report["unresolved"],[])
            self.assertEqual(report["typescript_version"],"5.8.3")
            self.assertFalse(report["authorized"])
