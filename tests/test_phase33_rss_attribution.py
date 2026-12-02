import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from hashlib import sha256
import json

PATH=Path(__file__).resolve().parents[1]/'scripts'/'phase33-rss-attribution.py'
spec=importlib.util.spec_from_file_location('phase33_rss_attribution',PATH)
mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

NMT='''Native Memory Tracking:\nTotal: reserved=600KB, committed=400KB\n- Java Heap (reserved=300KB, committed=250KB)\n- Class (reserved=100KB, committed=50KB)\n  (  Metadata:   )\n  (    reserved=30KB, committed=25KB)\n- GC (reserved=100KB, committed=50KB)\n'''

class TestRssAttribution(unittest.TestCase):
    def test_categories(self):
        m=mod.parse_nmt(NMT)
        self.assertEqual(m['Total'],400)
        self.assertEqual(m['Java Heap'],250)
        self.assertEqual(m['Metadata'],25)
    def test_bad_summary(self):
        with self.assertRaises(mod.EvidenceError): mod.parse_nmt('NMT disabled')
    def test_artifact_path_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as t:
            a=mod.Artifact(t)
            with self.assertRaises(mod.EvidenceError): a.read('../secret')
    def test_raw_hash_fails_closed(self):
        with tempfile.TemporaryDirectory() as t:
            a=Path(t);f=a/'run-01-asm-traced';f.mkdir()
            (f/'nmt-r1-asm-traced-200-after.txt').write_text(NMT)
            run={'round':1,'mode':'asm-traced','windows':[{'offeredRps':200,'rawSha256':{'after':{'nmt':'0'*64}}}]}
            with self.assertRaises(mod.EvidenceError): mod.nmt_after(mod.Artifact(t),run,200)

if __name__=='__main__':unittest.main()
