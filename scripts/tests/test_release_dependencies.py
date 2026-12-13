# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Permanent release-source policy tests, independent of registry/network access."""
import copy,hashlib,json,sys,unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import check_release_dependencies as policy
from check_release_dependencies import MEMBERS,REGISTRY,ReleaseError,ReleaseReason as R,assess
CONTEXT='12'*32
class ReleaseDependencyTests(unittest.TestCase):
 def fixture(self):
  packages=[dict(id=n,name=n,version='0.1.0',source=None)for n in sorted(MEMBERS)]
  packages.append(dict(id='registry-dependency',name='dependency',version='1.0.0',source=REGISTRY))
  return dict(packages=packages,workspace_members=sorted(MEMBERS)),dict(package=[dict(name='dependency',version='1.0.0',source=REGISTRY,checksum='ab'*32)])
 def rejected(self,metadata,lock,reason,identity=None):
  with self.assertRaises(ReleaseError)as found:assess(metadata,lock,CONTEXT,qualified_identity=identity)
  self.assertIs(found.exception.reason,reason)
 def resolve_fixture(self,m):
  nodes=[dict(id=p['id'],features=[],deps=[],dependencies=[])for p in m['packages']]
  roots=[node for node in nodes if node['id']in m['workspace_members']]
  external=[p for p in m['packages']if p['source']is not None]
  for p in external:
   roots[0]['deps'].append(dict(name=p['name'].replace('-','_'),pkg=p['id'],dep_kinds=[dict(kind=None,target=None)]))
   roots[0]['dependencies'].append(p['id'])
  m['resolve']=dict(nodes=nodes,root=None)
 def reviewed_fixture(self):
  m,l=self.fixture()
  m['packages'][-1].update(name='primefield',version='0.14.0')
  l['package'][0].update(name='primefield',version='0.14.0')
  m['packages'].append(dict(id='stack-core',name='reallyme-crypto-core',version='1.0.0',source=REGISTRY))
  l['package'].append(dict(name='reallyme-crypto-core',version='1.0.0',source=REGISTRY,checksum='cd'*32))
  self.resolve_fixture(m)
  return m,l,policy.reviewed_graph_identity(m,l,CONTEXT)
 def test_features_edges_targets_and_build_context_are_bound(self):
  m,l,identity=self.reviewed_fixture()
  self.assertEqual(assess(m,l,CONTEXT,qualified_identity=identity),2)
  changed=copy.deepcopy(m);changed['resolve']['nodes'][-1]['features']=['zeroize']
  self.rejected(changed,l,R.FIELD,identity)
  changed=copy.deepcopy(m);changed['resolve']['nodes'][0]['deps'][0]['dep_kinds'][0]['target']='cfg(windows)'
  self.rejected(changed,l,R.FIELD,identity)
  changed=copy.deepcopy(m);changed['resolve']['nodes'][0]['deps'][0]['name']='different_alias'
  self.rejected(changed,l,R.FIELD,identity)
  with self.assertRaises(ReleaseError)as found:assess(m,l,'13'*32,qualified_identity=identity)
  self.assertIs(found.exception.reason,R.FIELD)
 def test_missing_or_inconsistent_resolve_graph_fails_closed(self):
  m,l,identity=self.reviewed_fixture()
  changed=copy.deepcopy(m);changed.pop('resolve');self.rejected(changed,l,R.SCHEMA)
  changed=copy.deepcopy(m);changed['resolve']['nodes'][0]['dependencies']=[];self.rejected(changed,l,R.SCHEMA)
  changed=copy.deepcopy(m);changed['resolve']['nodes'][0]['features']=['same','same'];self.rejected(changed,l,R.SCHEMA)
 def test_registry_only_graph(self):m,l=self.fixture();self.assertEqual(assess(m,l),1)
 def test_local_and_git_sources_fail(self):
  for source in [None,'git+https://example.invalid/crypto?rev=abcd#abcd','path+file:///synthetic/dependency','registry+https://example.invalid/index']:
   m,l=self.fixture();m['packages'][-1]['source']=source;self.rejected(m,l,R.DEVELOPMENT)
 def test_missing_and_malformed_checksums_fail(self):
  for checksum in [None,'','AB'*32,'a'*63,17]:
   m,l=self.fixture();l['package'][0]['checksum']=checksum;self.rejected(m,l,R.CHECKSUM)
 def test_checksum_identity_is_version_and_source_bound(self):
  for name in ['name','version','source']:
   m,l=self.fixture();l['package'][0][name]='different';self.rejected(m,l,R.CHECKSUM)
 def test_field_release_requires_qualified_stack(self):
  for version in ['0.14.0','0.14.0+metadata','0.14.0-rc.13']:
   m,l=self.fixture();m['packages'][-1].update(name='primefield',version=version);l['package'][0].update(name='primefield',version=version);self.rejected(m,l,R.FIELD)
 def test_later_field_version_does_not_bypass_stack_review(self):
  m,l=self.fixture();m['packages'][-1].update(name='primefield',version='0.14.1');l['package'][0].update(name='primefield',version='0.14.1');self.rejected(m,l,R.FIELD)
 def test_reviewed_graph_is_bound_to_every_registry_identity(self):
  m,l=self.fixture()
  m['packages'][-1].update(name='primefield',version='0.14.0')
  l['package'][0].update(name='primefield',version='0.14.0')
  m['packages'].append(dict(id='stack-core',name='reallyme-crypto-core',version='1.0.0',source=REGISTRY))
  l['package'].append(dict(name='reallyme-crypto-core',version='1.0.0',source=REGISTRY,checksum='cd'*32))
  self.resolve_fixture(m)
  identity=policy.reviewed_graph_identity(m,l,CONTEXT)
  self.assertEqual(assess(m,l,CONTEXT,qualified_identity=identity),2)
  for field,value in [('checksum','ef'*32),('version','0.14.1')]:
   changed=copy.deepcopy(l);changed['package'][0][field]=value
   metadata=copy.deepcopy(m)
   if field=='version':metadata['packages'][-2]['version']=value
   self.rejected(metadata,changed,R.FIELD,identity)
 def test_published_crypto_without_a_reviewed_graph_remains_blocked(self):
  m,l=self.fixture()
  m['packages'][-1].update(name='primefield',version='0.14.0')
  l['package'][0].update(name='primefield',version='0.14.0')
  m['packages'].append(dict(id='stack-core',name='reallyme-crypto-core',version='0.4.6',source=REGISTRY))
  l['package'].append(dict(name='reallyme-crypto-core',version='0.4.6',source=REGISTRY,checksum='cd'*32))
  self.resolve_fixture(m)
  self.rejected(m,l,R.FIELD)
 def test_workspace_cannot_exempt_a_path_dependency(self):
  m,l=self.fixture();m['workspace_members'].append('registry-dependency');self.rejected(m,l,R.WORKSPACE)
 def test_every_workspace_member_is_required(self):
  m,l=self.fixture();m['workspace_members'].pop();self.rejected(m,l,R.DEVELOPMENT)
 def test_duplicate_package_and_lock_identities_fail(self):
  m,l=self.fixture();m['packages'].append(copy.deepcopy(m['packages'][-1]));self.rejected(m,l,R.SCHEMA)
  m,l=self.fixture();l['package'].append(copy.deepcopy(l['package'][0]));self.rejected(m,l,R.SCHEMA)
 def test_unvalidated_external_shapes_fail_closed(self):
  for metadata in [None,[],{},dict(packages=[],workspace_members=[]),dict(packages=[None],workspace_members=[]),dict(packages=[{}],workspace_members=[])]:self.rejected(metadata,{},R.SCHEMA)
 def test_release_environment_preserves_cache_settings_and_rejects_codegen_overrides(self):
  with patch.dict(policy.os.environ,{'CARGO_INCREMENTAL':'0','PATH':policy.os.environ.get('PATH','')},clear=True):
   self.assertRegex(policy.release_build_context(),r'^[0-9a-f]{64}$')
  for name,value in [('RUSTC_BOOTSTRAP','1'),('CARGO_INCREMENTAL','1'),('CARGO_PROFILE_RELEASE_LTO','false'),('RUSTFLAGS','-C opt-level=0'),('CARGO_BUILD_RUSTC','/custom/compiler')]:
   with patch.dict(policy.os.environ,{name:value},clear=True):
    with self.assertRaises(ReleaseError)as found:policy.release_build_context()
    self.assertIs(found.exception.reason,R.BUILD)
 def test_directory_sources_cannot_impersonate_registry_checksums(self):
  config_path=Path('/synthetic-home/config.toml')
  original_is_file=Path.is_file
  original_read=Path.read_text
  def is_file(path):return path==config_path or original_is_file(path)
  def read_text(path,*args,**kwargs):
   if path==config_path:return '[source.local]\ndirectory="/private/source"\n'
   return original_read(path,*args,**kwargs)
  with patch.dict(policy.os.environ,{'CARGO_HOME':'/synthetic-home'},clear=True),patch.object(Path,'is_file',is_file),patch.object(Path,'read_text',read_text):
   with self.assertRaises(ReleaseError)as found:policy.release_build_context()
   self.assertIs(found.exception.reason,R.DEVELOPMENT)
 def test_source_and_target_changes_invalidate_stack_approval(self):
  with policy.tempfile.TemporaryDirectory(prefix='release-context-')as temporary:
   root=Path(temporary)
   (root/'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
   (root/'rust-toolchain.toml').write_bytes((policy.ROOT/'rust-toolchain.toml').read_bytes())
   source=root/'lib.rs';source.write_text('pub const VALUE:u32=1;\n')
   policy.subprocess.run(['git','init','--quiet','--initial-branch=main'],cwd=root,check=True)
   environment={'PATH':policy.os.environ.get('PATH',''),'CARGO_HOME':str(root/'cargo-home')}
   with patch.object(policy,'ROOT',root),patch.dict(policy.os.environ,environment,clear=True):
    original=policy.release_build_context()
    source.write_text('pub const VALUE:u32=2;\n')
    self.assertNotEqual(original,policy.release_build_context())
    source.write_text('pub const VALUE:u32=1;\n')
    with patch.dict(policy.os.environ,{'CARGO_BUILD_TARGET':'aarch64-unknown-linux-gnu'}):
     self.assertNotEqual(original,policy.release_build_context())
 def test_error_text_is_fixed_and_contains_no_dependency_context(self):self.assertEqual(str(ReleaseError(R.DEVELOPMENT)),'RELEASE_DEVELOPMENT_DEPENDENCY')
if __name__=='__main__':unittest.main()
