import importlib.util
import io
import json
import unittest
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
quality=load('phase38_quality',ROOT/'scripts/phase38-quality.py')
stability=load('phase38_stability',ROOT/'scripts/phase38-stability.py')

def archive(app='tomcat9',modify=None):
    data=b'jar contents'
    sha=quality.digest(data)
    doc={'bomFormat':'CycloneDX','components':[{'type':'library','name':'lib','purl':'pkg:maven/a/b@1'},
           {'type':'file','name':'/tmp/file.jar'}]}
    sbom=json.dumps(doc).encode()
    review={'phase':37,'app':app,'status':'PASS','productionDeployment':'HOLD',
            'dependencySha256':sha,'syftSbomSha256':quality.digest(sbom)}
    if modify:modify(review,doc)
    sbom=json.dumps(doc).encode();review['syftSbomSha256']=quality.digest(sbom)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        z.writestr('review.json',json.dumps(review))
        z.writestr('sbom/test.cdx.json',sbom)
        z.writestr('server/sha256/'+sha+'.jar',data)
    buf.seek(0)
    return zipfile.ZipFile(buf)

class QualityTests(unittest.TestCase):
    def test_preserves_unresolved_files(self):
        with archive() as z:
            x=quality.assess(z)
        self.assertEqual(x['syftComponentCount'],2)
        self.assertEqual(x['unresolvedCount'],1)
        self.assertEqual(x['qualityVerdict'],'HOLD_MANUAL_REVIEW')
    def test_detects_conflicting_purls_on_same_artifact(self):
        def edit(r,d):
            sha=r['dependencySha256']
            for c,p in zip(d['components'],['pkg:maven/a/a@1','pkg:maven/b/b@1']):
                c['purl']=p
                c['properties']=[{'name':'syft:location:0:path','value':'/'+sha+'.jar'}]
        with archive(modify=edit) as z:
            x=quality.assess(z)
        self.assertEqual(len(x['ambiguousSameArtifactIdentities']),1)
    def test_invalid_sbom_digest_rejected(self):
        with archive(modify=lambda r,d:r.update(syftSbomSha256='0'*64)) as z:
            # generated fixture recalculates sbom digest; test direct tampering
            payload={n:z.read(n) for n in z.namelist()}
        r=json.loads(payload['review.json']);r['syftSbomSha256']='0'*64
        payload['review.json']=json.dumps(r).encode()
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as w:
            for name,v in payload.items():w.writestr(name,v)
        b.seek(0)
        with zipfile.ZipFile(b) as z,self.assertRaisesRegex(ValueError,'SBOM_HASH_MISMATCH'):
            quality.assess(z)
    def test_invalid_artifact_digest_rejected(self):
        with archive() as z:
            payload={n:z.read(n) for n in z.namelist()}
        target=next(n for n in payload if n.endswith('.jar'))
        payload[target]=b'tampered'
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as w:
            for name,v in payload.items():w.writestr(name,v)
        b.seek(0)
        with zipfile.ZipFile(b) as z,self.assertRaisesRegex(ValueError,'SOURCE_ARTIFACT_HASH_MISMATCH'):
            quality.assess(z)
    def test_exact_purl_duplicate_flagged(self):
        def edit(r,d):
            d['components']=[{'type':'library','name':'a','purl':'pkg:maven/a/a@1'},
                             {'type':'library','name':'a','purl':'pkg:maven/a/a@1'}]
        with archive(modify=edit) as z:
            x=quality.assess(z)
        self.assertEqual(len(x['duplicateExactPurls']),1)
    def test_stable_sample_not_approved(self):
        doc={'samples':[{'pid':'7','timestampSeconds':i*300,'rssBytes':100000000,'queueDepth':0} for i in range(13)]}
        x=stability.evaluate(doc)
        self.assertEqual(x['verdict'],'OBSERVATION_ONLY')
        self.assertEqual(x['productionDeployment'],'HOLD')
    def test_queue_growth_detected(self):
        doc={'samples':[{'pid':'7','timestampSeconds':i*300,'rssBytes':100000000,'queueDepth':i} for i in range(13)]}
        self.assertIn('QUEUE_NON_DECREASING_LAST_5',stability.evaluate(doc)['reasons'])
    def test_short_sample_hold(self):
        self.assertEqual(stability.evaluate({'samples':[]})['verdict'],'HOLD')
    def test_pid_change_detected(self):
        doc={'samples':[{'pid':str(i//6),'timestampSeconds':i*300,'rssBytes':100000000,'queueDepth':0} for i in range(13)]}
        self.assertIn('PROCESS_RESTARTED',stability.evaluate(doc)['reasons'])

if __name__=='__main__': unittest.main()
