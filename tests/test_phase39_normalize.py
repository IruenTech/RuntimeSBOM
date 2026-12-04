import importlib.util
import io
import json
import sys
import unittest
import zipfile
from pathlib import Path
from unittest import mock

SCRIPT=Path(__file__).resolve().parents[1]/'scripts'/'phase39-normalize.py'
spec=importlib.util.spec_from_file_location('phase39_normalize',SCRIPT)
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)

def jar(prop='groupId=org.example\nartifactId=demo\nversion=1.2.3\n',xml=None):
    if xml is None: xml='''<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.2.3</version></project>'''
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w') as z:
        z.writestr('META-INF/maven/org.example/demo/pom.properties',prop)
        z.writestr('META-INF/maven/org.example/demo/pom.xml',xml)
    return b.getvalue()

class Phase39Tests(unittest.TestCase):
    def test_identity_corrob(self):
        self.assertEqual(mod.metadata_identity(jar())['purl'],'pkg:maven/org.example/demo@1.2.3')
    def test_property_mismatch_rejected(self):
        with self.assertRaisesRegex(ValueError,'POM_PATH_CONFLICT'):
            mod.metadata_identity(jar(prop='groupId=wrong\nartifactId=demo\nversion=1.2.3'))
    def test_xml_disagreement_rejected(self):
        with self.assertRaisesRegex(ValueError,'POM_XML_PROPERTIES_CONFLICT'):
            mod.metadata_identity(jar(xml='<project><groupId>org.example</groupId><artifactId>demo</artifactId><version>9.0</version></project>'))
    def test_missing_pom_xml_rejected(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('META-INF/maven/org.example/demo/pom.properties','groupId=org.example\nartifactId=demo\nversion=1.2.3')
        with self.assertRaisesRegex(ValueError,'POM_XML_MISSING'):mod.metadata_identity(b.getvalue())
    def test_ambiguous_multiple_poms_rejected(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:
            z.writestr('META-INF/maven/a/b/pom.properties','groupId=a\nartifactId=b\nversion=1')
            z.writestr('META-INF/maven/a/b/pom.xml','<project><groupId>a</groupId><artifactId>b</artifactId><version>1</version></project>')
            z.writestr('META-INF/maven/c/d/pom.properties','groupId=c\nartifactId=d\nversion=2')
            z.writestr('META-INF/maven/c/d/pom.xml','<project><groupId>c</groupId><artifactId>d</artifactId><version>2</version></project>')
        with self.assertRaisesRegex(ValueError,'EXPECTED_SINGLE'):mod.metadata_identity(b.getvalue())
    def test_location_exact_match(self):
        digest='a'*64
        comp={'properties':[{'name':'syft:location:0:path','value':'/'+digest+'.jar'}]}
        self.assertTrue(mod.root_location(comp,digest))
        comp['properties'][0]['value']='/different.jar'
        self.assertFalse(mod.root_location(comp,digest))
    def test_purl_encoding(self):
        self.assertEqual(mod.purl('org.example','artifact','1.2.3'),'pkg:maven/org.example/artifact@1.2.3')
    def test_hash_stable(self):
        self.assertEqual(mod.sha256(b'abc'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    def test_live_archive_if_available(self):
        base=Path(__file__).resolve().parents[2]
        archive=base/'phase37-tomcat9-live.zip'
        if not archive.exists():self.skipTest('real archive not supplied')
        raw,norm,audit=mod.normalize(archive,'tomcat9')
        self.assertEqual(len(norm['components']),2)
        self.assertEqual(len(json.loads(raw)['components']),3)
        self.assertEqual(audit['canonical']['purl'],'pkg:maven/org.apache.commons/commons-lang3@3.14.0')
        self.assertEqual(len(audit['retainedFileComponents']),1)
        self.assertEqual(audit['productionDeployment'],'HOLD')
        self.assertFalse(any(d['ref'] in d.get('dependsOn',[]) for d in norm.get('dependencies',[])))

if __name__=='__main__': unittest.main()
