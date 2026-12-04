#!/usr/bin/env python3
"""Phase39: evidence-backed Maven identity normalization, provenance preserving.

Only resolves conflicting components at the exact Syft root JAR location when
POM properties and POM XML embedded in that JAR agree. Fail closed otherwise.
"""
import argparse
import copy
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from urllib.parse import quote
from xml.etree import ElementTree as ET

SHA = re.compile(r'^[a-f0-9]{64}$')
COORD = re.compile(r'^[A-Za-z0-9_.-]+$')

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def purl(group, artifact, version):
    return 'pkg:maven/%s/%s@%s' % (quote(group, safe='.-_'),quote(artifact,safe='.-_'),quote(version,safe='.-_'))

def properties(data):
    result={}
    for line in data.decode('utf-8-sig').splitlines():
        line=line.strip()
        if not line or line[0] in '#!': continue
        if '=' in line: key, value=line.split('=',1)
        elif ':' in line: key,value=line.split(':',1)
        else: continue
        result[key.strip()]=value.strip()
    return result

def metadata_identity(jar_bytes):
    with zipfile.ZipFile(io.BytesIO(jar_bytes)) as jar:
        names=jar.namelist()
        candidates=[]
        for path in names:
            m=re.fullmatch(r'META-INF/maven/([^/]+)/([^/]+)/pom\.properties',path)
            if not m: continue
            if jar.getinfo(path).file_size > 65536: raise ValueError('OVERSIZE_POM_PROPERTIES')
            props=properties(jar.read(path))
            group,artifact,version=(props.get(k) for k in ('groupId','artifactId','version'))
            if not all(isinstance(v,str) and COORD.fullmatch(v) for v in (group,artifact,version)):
                raise ValueError('INVALID_POM_PROPERTIES')
            if group != m.group(1) or artifact != m.group(2): raise ValueError('POM_PATH_CONFLICT')
            xml_path=path[:-len('pom.properties')]+'pom.xml'
            if xml_path not in names: raise ValueError('POM_XML_MISSING')
            if jar.getinfo(xml_path).file_size > 1024*1024: raise ValueError('OVERSIZE_POM_XML')
            root=ET.fromstring(jar.read(xml_path))
            def child(name):
                el=root.find('{http://maven.apache.org/POM/4.0.0}'+name)
                if el is None: el=root.find(name)
                return (el.text or '').strip() if el is not None else None
            actual=(child('groupId'),child('artifactId'),child('version'))
            # Inherited group/version allowed only from the declared parent.
            par=root.find('{http://maven.apache.org/POM/4.0.0}parent')
            if par is None: par=root.find('parent')
            if par is not None:
                for pos,key in ((0,'groupId'),(2,'version')):
                    if actual[pos] is None:
                        e=par.find('{http://maven.apache.org/POM/4.0.0}'+key)
                        if e is None: e=par.find(key)
                        if e is not None:
                            values=list(actual);values[pos]=(e.text or '').strip();actual=tuple(values)
            if actual!=(group,artifact,version): raise ValueError('POM_XML_PROPERTIES_CONFLICT')
            candidates.append((group,artifact,version,path,xml_path))
        if len(candidates)!=1: raise ValueError('EXPECTED_SINGLE_UNAMBIGUOUS_MAVEN_IDENTITY')
        group,artifact,version,props_path,xml_path=candidates[0]
        return {'groupId':group,'artifactId':artifact,'version':version,
                'purl':purl(group,artifact,version),'propertiesPath':props_path,
                'pomXmlPath':xml_path,'propertiesSha256':sha256(jar.read(props_path)),
                'pomXmlSha256':sha256(jar.read(xml_path))}

def root_location(comp, digest):
    locations=[p.get('value') for p in comp.get('properties',[]) if isinstance(p,dict) and p.get('name')=='syft:location:0:path']
    return '/'+digest+'.jar' in locations

def normalize(archive, app):
    with zipfile.ZipFile(archive) as z:
        names=z.namelist()
        if names.count('review.json')!=1: raise ValueError('INVALID_REVIEW_COUNT')
        review_bytes=z.read('review.json'); review=json.loads(review_bytes)
        if review.get('phase')!=37 or review.get('status')!='PASS' or review.get('app')!=app:
            raise ValueError('UNQUALIFIED_PHASE37')
        digest=review.get('dependencySha256')
        if not isinstance(digest,str) or not SHA.fullmatch(digest): raise ValueError('INVALID_DEPENDENCY_SHA')
        jar_paths=[n for n in names if n.endswith('/'+digest+'.jar') and '/phase35_artifacts/' in n]
        sbom_paths=[n for n in names if n.endswith('/'+digest+'.cdx.json')]
        if len(jar_paths)!=1 or len(sbom_paths)!=1: raise ValueError('MISSING_OR_DUPLICATED_EVIDENCE')
        jar_bytes=z.read(jar_paths[0]); raw_bytes=z.read(sbom_paths[0])
        if sha256(jar_bytes)!=digest: raise ValueError('JAR_SHA_MISMATCH')
        if sha256(raw_bytes)!=review.get('syftSbomSha256'): raise ValueError('SBOM_SHA_MISMATCH')
        original=json.loads(raw_bytes)
    if original.get('bomFormat')!='CycloneDX' or original.get('specVersion')!='1.6':
        raise ValueError('UNSUPPORTED_CYCLONEDX')
    identity=metadata_identity(jar_bytes)
    components=original.get('components')
    if not isinstance(components,list): raise ValueError('INVALID_COMPONENTS')
    matching=[(i,c) for i,c in enumerate(components) if c.get('type')=='library' and root_location(c,digest)]
    correct=[(i,c) for i,c in matching if c.get('purl')==identity['purl']]
    if len(correct)!=1: raise ValueError('NO_UNIQUE_CANONICAL_SYFT_COMPONENT')
    canonical_idx,canonical=correct[0]
    aliases=[(i,c) for i,c in matching if i!=canonical_idx]
    # Do not override any independent package with different version or artifact provenance.
    for i,c in aliases:
        if c.get('version')!=identity['version']: raise ValueError('ALIAS_VERSION_CONFLICT')
        if not c.get('purl','').startswith('pkg:maven/'): raise ValueError('NON_MAVEN_ALIAS')
    if not aliases: raise ValueError('NO_CONFLICT_TO_NORMALIZE')
    refs=[c.get('bom-ref') for c in components]
    if any(not isinstance(r,str) or not r for r in refs) or len(refs)!=len(set(refs)):
        raise ValueError('INVALID_OR_DUPLICATE_BOM_REF')
    main_ref=canonical['bom-ref']
    remap={c['bom-ref']:main_ref for _,c in aliases}
    normalized=copy.deepcopy(original)
    normalized['components']=[c for i,c in enumerate(components) if i not in {j for j,_ in aliases}]
    # Retain the file component, hash and original CycloneDX dependency graph structure.
    deps=[]; removed_self=[]; seen=set()
    for row in original.get('dependencies',[]):
        node=remap.get(row['ref'],row['ref'])
        targets=[]
        for t in row.get('dependsOn',[]):
            t=remap.get(t,t)
            if t==node:
                removed_self.append(row['ref']);continue
            if t not in targets: targets.append(t)
        key=(node,tuple(targets))
        if key not in seen:deps.append({'ref':node,'dependsOn':targets});seen.add(key)
    # A remapped alias may be the source of a dependency; consolidate same-source rows.
    combined={}
    for d in deps:
        out=combined.setdefault(d['ref'],[])
        for t in d['dependsOn']:
            if t not in out: out.append(t)
    if 'dependencies' in original:
        normalized['dependencies']=[{'ref':ref,'dependsOn':v} for ref,v in combined.items()]
    # Mark canonical identity evidence without changing its PURL / bom-ref.
    norm_main=next(c for c in normalized['components'] if c['bom-ref']==main_ref)
    norm_main.setdefault('properties',[]).extend([
        {'name':'runtimeSBOM:phase39:identityEvidence','value':'pom.properties+pom.xml'},
        {'name':'runtimeSBOM:phase39:artifactSha256','value':digest},
    ])
    normalized.setdefault('metadata',{}).setdefault('properties',[]).append(
        {'name':'runtimeSBOM:phase39:normalizedFromRawSha256','value':sha256(raw_bytes)})
    audit={'phase':39,'app':app,'status':'PASS','productionDeployment':'HOLD',
           'identityDecision':'POM_PROPERTIES_AND_XML_AGREE','canonical':identity,
           'sourceArtifactSha256':digest,'sourceReviewSha256':sha256(review_bytes),
           'rawSbomSha256':sha256(raw_bytes),'rawSbomUnmodified':True,
           'canonicalBomRef':main_ref,
           'suppressedAliasComponents':[{'index':i,'bomRef':c['bom-ref'],'purl':c.get('purl')} for i,c in aliases],
           'retainedFileComponents':[c['bom-ref'] for c in normalized['components'] if c.get('type')=='file'],
           'removedSelfDependencySources':removed_self,
           'componentCounts':{'raw':len(components),'normalized':len(normalized['components'])},
           'limitations':['No inference of runtime execution coverage','No proof of long-duration JVM stability',
                          'CVE mapping must be validated separately before deployment']}
    return raw_bytes,normalized,audit

def write_output(archive,app,out):
    raw,normalized,audit=normalize(archive,app)
    out.mkdir(parents=True,exist_ok=True)
    (out/(app+'-raw.cdx.json')).write_bytes(raw)
    normalized_bytes=(json.dumps(normalized,ensure_ascii=False,indent=2)+'\n').encode('utf-8')
    (out/(app+'-normalized.cdx.json')).write_bytes(normalized_bytes)
    audit['normalizedSbomSha256']=sha256(normalized_bytes)
    (out/(app+'-audit.json')).write_text(json.dumps(audit,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    return audit

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--tomcat9',required=True,type=Path);ap.add_argument('--tomcat10',required=True,type=Path)
    ap.add_argument('--out',required=True,type=Path)
    args=ap.parse_args()
    audits=[]
    for app in ('tomcat9','tomcat10'):audits.append(write_output(getattr(args,app),app,args.out))
    if len({a['sourceArtifactSha256'] for a in audits})!=1 or len({a['canonical']['purl'] for a in audits})!=1:
        raise ValueError('CROSS_WAS_IDENTITY_MISMATCH')
    final={'phase':39,'status':'PASS','identityVerdict':'PASS_EVIDENCE_BACKED',
           'productionDeployment':'HOLD','apps':{a['app']:a for a in audits}}
    (args.out/'phase39-review.json').write_text(json.dumps(final,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE39 PASS: POM corroborated, raw preserved, production HOLD')
if __name__=='__main__':main()
