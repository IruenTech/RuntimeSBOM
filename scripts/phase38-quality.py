#!/usr/bin/env python3
"""Phase38: evidence-preserving SBOM quality assessment (not an SBOM rewriter)."""
import argparse
import hashlib
import json
import re
import zipfile
from collections import defaultdict
from pathlib import Path

SHA256 = re.compile(r'^[a-f0-9]{64}$')
APPS = ('tomcat9', 'tomcat10')

def digest(data):
    return hashlib.sha256(data).hexdigest()

def assess(z):
    members = z.namelist()
    if members.count('review.json') != 1:
        raise ValueError('EXPECTED_SINGLE_REVIEW')
    review_bytes = z.read('review.json')
    review = json.loads(review_bytes)
    if review.get('phase') != 37 or review.get('status') != 'PASS' or review.get('productionDeployment') != 'HOLD':
        raise ValueError('UNQUALIFIED_PHASE37')
    target_digest = review.get('dependencySha256')
    if not isinstance(target_digest, str) or not SHA256.fullmatch(target_digest):
        raise ValueError('INVALID_DEPENDENCY_DIGEST')
    paths = [p for p in members if p.endswith('.cdx.json')]
    if len(paths) != 1:
        raise ValueError('EXPECTED_SINGLE_CDX')
    sbom_bytes = z.read(paths[0])
    if digest(sbom_bytes) != review.get('syftSbomSha256'):
        raise ValueError('SBOM_HASH_MISMATCH')
    sbom = json.loads(sbom_bytes)
    if sbom.get('bomFormat') != 'CycloneDX' or not isinstance(sbom.get('components'), list):
        raise ValueError('INVALID_CYCLONEDX')
    if not any(p.endswith('/' + target_digest + '.jar') for p in members):
        raise ValueError('SOURCE_ARTIFACT_MISSING')
    artifact_paths = [p for p in members if p.endswith('/' + target_digest + '.jar')]
    if not any(digest(z.read(p)) == target_digest for p in artifact_paths):
        raise ValueError('SOURCE_ARTIFACT_HASH_MISMATCH')
    rows = []
    identities = defaultdict(list)
    virtual_locations = defaultdict(list)
    file_components = []
    for i, component in enumerate(sbom['components']):
        if not isinstance(component, dict):
            raise ValueError('INVALID_COMPONENT')
        purl = component.get('purl')
        name = component.get('name')
        version = component.get('version')
        kind = component.get('type')
        key = purl if isinstance(purl, str) and purl.strip() else None
        row = {'index':i,'bomRef':component.get('bom-ref'), 'type':kind,
               'name':name,'version':version,'purl':purl,
               'classification':'IDENTIFIED' if key else 'UNRESOLVED'}
        if key:
            identities[key].append(i)
        else:
            file_components.append(i)
        for prop in component.get('properties',[]):
            if isinstance(prop,dict) and prop.get('name') in ('syft:location:0:path','syft:metadata:virtualPath'):
                location = prop.get('value')
                if isinstance(location,str) and location:
                    artifact = location.split(':', 1)[0] if location.startswith('/') else location
                    if artifact.endswith('/' + target_digest + '.jar'):
                        virtual_locations[artifact].append(i)
        rows.append(row)
    ambiguous = []
    for path, indices in sorted(virtual_locations.items()):
        unique = sorted(set(indices))
        purls = sorted({str(rows[i]['purl']) for i in unique if rows[i]['purl']})
        if len(purls) > 1:
            ambiguous.append({'artifactLocation': '/' + target_digest + '.jar',
                              'componentIndices':unique,'differentPurls':purls,
                              'decision':'MANUAL_REVIEW_NO_AUTOMERGE'})
    repeated = [{'purl':k,'indices':v} for k,v in sorted(identities.items()) if len(v)>1]
    return {'phase37ReviewSha256':digest(review_bytes),'rawSbomSha256':digest(sbom_bytes),
            'artifactSha256':target_digest,'syftComponentCount':len(rows),
            'identifiedCount':sum(bool(x['purl']) for x in rows),
            'unresolvedCount':len(file_components),
            'duplicateExactPurls':repeated,'ambiguousSameArtifactIdentities':ambiguous,
            'unresolvedComponentIndices':file_components,'components':rows,
            'qualityVerdict':'HOLD_MANUAL_REVIEW' if ambiguous or file_components or repeated else 'PASS',
            'rawSbomUnmodified':True}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--tomcat9',required=True,type=Path)
    ap.add_argument('--tomcat10',required=True,type=Path)
    ap.add_argument('--out',required=True,type=Path)
    args=ap.parse_args()
    output={'phase':38,'productionDeployment':'HOLD','status':'PASS',
            'qualityVerdict':'HOLD','observations':{},'failures':[],
            'limitations':['Identity ambiguity is not proof of duplicate packages',
                           'Phase37 30-second load windows cannot prove memory leak absence',
                           'Runtime execution coverage is not inferred from Syft catalog entries']}
    for app in APPS:
        try:
            path=getattr(args,app)
            with zipfile.ZipFile(path) as z:
                data=assess(z)
                # Validate app identity, not merely trusting caller-provided filename
                if json.loads(z.read('review.json')).get('app') != app:
                    raise ValueError('WRONG_APP_ARCHIVE')
                output['observations'][app]=data
        except (ValueError,KeyError,TypeError,OSError,zipfile.BadZipFile, json.JSONDecodeError) as e:
            output['failures'].append(app+':'+str(e))
    if len(output['observations'])==2:
        a,b=(output['observations'][k] for k in APPS)
        if a['artifactSha256'] != b['artifactSha256']:
            output['failures'].append('CROSS_WAS_DEPENDENCY_MISMATCH')
        if a['qualityVerdict']=='PASS' and b['qualityVerdict']=='PASS':
            output['qualityVerdict']='PASS'
        else:
            output['qualityVerdict']='HOLD_MANUAL_REVIEW'
    if output['failures']:
        output['status']='FAIL'
        output['qualityVerdict']='HOLD'
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(output,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE38',output['status'],output['qualityVerdict'],'production=HOLD',output['failures'])
    if output['failures']:
        raise SystemExit(1)

if __name__=='__main__':main()
