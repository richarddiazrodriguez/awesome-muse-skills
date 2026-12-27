import pathlib, shutil, tempfile, unittest
from scan_scripts import classify, inspect
class ScriptScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.parsers={n:shutil.which(n) for n in ("bash","dash","node")}
        self.assertTrue(all(self.parsers.values()))
    def tearDown(self): self.tmp.cleanup()
    def inspect(self,name,src):return inspect(name,src.encode(),self.parsers,self.tmp.name)
    def test_shell_syntax_no_execution(self):
        marker=pathlib.Path(self.tmp.name)/"never-created"
        row=self.inspect("x.sh",f"touch '{marker}'\n")
        self.assertEqual(row["syntax"]["status"],"OK")
        self.assertFalse(marker.exists())
    def test_shell_syntax_failure(self):
        self.assertEqual(self.inspect("x.sh","if then\n")["syntax"]["status"],"FAILED")
    def test_mjs_no_execution(self):
        marker=pathlib.Path(self.tmp.name)/"never-created"
        row=self.inspect("x.mjs",f"import fs from 'node:fs'; fs.writeFileSync({str(marker)!r},'x');")
        self.assertEqual(row["syntax"]["status"],"OK");self.assertFalse(marker.exists())
    def test_js_syntax_failure(self):
        self.assertEqual(self.inspect("x.mjs","const = ;")["syntax"]["status"],"FAILED")
    def test_js_ambiguous_module(self):
        self.assertEqual(self.inspect("x.js","export const x=1")["syntax"]["status"],"OK")
    def test_ts_lexical_only(self):
        self.assertEqual(self.inspect("x.ts","let x: number = 1")["syntax"]["status"],"LEXICAL_ONLY")
    def test_lexical_signal(self):
        row=self.inspect("x.js","const child = require('child_process');\nconst token = process.env.TOKEN;")
        self.assertIn("sensitive_access",{x["rule"] for x in row["signals"]})
        self.assertIn("process_execution",{x["rule"] for x in row["signals"]})
    def test_shebang(self):
        self.assertEqual(classify("bin/example",b"#!/bin/bash\n"),"bash")
if __name__=="__main__":unittest.main()
