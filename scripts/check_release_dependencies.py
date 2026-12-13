# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reject release graphs containing unreviewed development dependency sources."""
from __future__ import annotations
import hashlib
import json
import os
import shlex
import re
import subprocess
import sys
import tempfile
import tomllib
from enum import Enum
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
REGISTRY='registry+https://github.com/rust-lang/crates.io-index'
MEMBERS=frozenset({'reallyme-mdoc-reader-proto', 'reallyme-mdoc-reader-ffi', 'reallyme-mdoc-reader-core', 'reallyme-mdoc-reader-mdl', 'reallyme-mdoc-reader-proximity', 'reallyme-mdoc-reader', 'reallyme-mdoc-reader-proto-codec', 'reallyme-mdoc-reader-trust', 'reallyme-mdoc-reader-crypto', 'reallyme-mdoc-reader-verifier'})
MAX_METADATA_BYTES=32*1024*1024
MAX_LOCK_BYTES=4*1024*1024
MAX_PACKAGES=4096
class ReleaseReason(Enum):
    IO='RELEASE_INPUT_UNAVAILABLE'
    SCHEMA='RELEASE_GRAPH_SCHEMA_INVALID'
    RESOLUTION='RELEASE_GRAPH_UNRESOLVED'
    WORKSPACE='RELEASE_WORKSPACE_INVALID'
    DEVELOPMENT='RELEASE_DEVELOPMENT_DEPENDENCY'
    CHECKSUM='RELEASE_REGISTRY_CHECKSUM_MISSING'
    FIELD='RELEASE_STACK_QUALIFICATION_REQUIRED'
    STACK='RELEASE_STACK_QUALIFICATION_FAILED'
    BUILD='RELEASE_CODEGEN_CONFIGURATION_UNREVIEWED'
class ReleaseError(Exception):
    def __init__(self,reason:ReleaseReason)->None:
        self.reason=reason
        super().__init__(reason.value)
def fail(reason:ReleaseReason)->None:raise ReleaseError(reason)
def reviewed_graph_identity(metadata:dict,lock:dict,build_context:str)->str:
    """Bind registry bytes, selected features, edges and build configuration."""
    if not isinstance(build_context,str)or re.fullmatch(r'[0-9a-f]{64}',build_context)is None:fail(ReleaseReason.FIELD)
    packages=metadata['packages']
    keys={p['id']:(p['name'],p['version'],p['source']or'workspace')for p in packages}
    if len(set(keys.values()))!=len(keys):fail(ReleaseReason.SCHEMA)
    resolve=metadata.get('resolve')
    if not isinstance(resolve,dict)or not isinstance(resolve.get('nodes'),list):fail(ReleaseReason.SCHEMA)
    nodes=[];seen=set()
    for node in resolve['nodes']:
        if not isinstance(node,dict):fail(ReleaseReason.SCHEMA)
        ident=node.get('id');features=node.get('features');deps=node.get('deps');legacy=node.get('dependencies')
        if not isinstance(ident,str)or ident not in keys or ident in seen:fail(ReleaseReason.SCHEMA)
        seen.add(ident)
        if not isinstance(features,list)or len(features)>4096 or any(not isinstance(f,str)or not 1<=len(f)<=256 for f in features):fail(ReleaseReason.SCHEMA)
        if len(set(features))!=len(features)or not isinstance(deps,list)or len(deps)>MAX_PACKAGES:fail(ReleaseReason.SCHEMA)
        edges=[];dependency_ids=set()
        for dep in deps:
            if not isinstance(dep,dict):fail(ReleaseReason.SCHEMA)
            alias,pkg,kinds=dep.get('name'),dep.get('pkg'),dep.get('dep_kinds')
            if not isinstance(alias,str)or re.fullmatch(r'[a-zA-Z0-9_-]{1,100}',alias)is None or not isinstance(pkg,str)or pkg not in keys or not isinstance(kinds,list)or not kinds:fail(ReleaseReason.SCHEMA)
            normalized=[]
            for kind in kinds:
                if not isinstance(kind,dict):fail(ReleaseReason.SCHEMA)
                value,target=kind.get('kind'),kind.get('target')
                if value not in (None,'build','dev')or(target is not None and(not isinstance(target,str)or not 1<=len(target)<=2048)):fail(ReleaseReason.SCHEMA)
                normalized.append((value or'',target or''))
            if len(set(normalized))!=len(normalized):fail(ReleaseReason.SCHEMA)
            edges.append((alias,keys[pkg],tuple(sorted(normalized))));dependency_ids.add(pkg)
        if len(set(edges))!=len(edges)or not isinstance(legacy,list)or any(not isinstance(dep,str)for dep in legacy)or set(legacy)!=dependency_ids or len(set(legacy))!=len(legacy):fail(ReleaseReason.SCHEMA)
        nodes.append((keys[ident],tuple(sorted(features)),tuple(sorted(edges))))
    if seen!=set(keys):fail(ReleaseReason.SCHEMA)
    checksums={(p['name'],p['version'],p.get('source')):p.get('checksum')for p in lock['package']}
    registry=sorted((p['name'],p['version'],checksums[(p['name'],p['version'],p['source'])])for p in packages if p['source']is not None)
    value={'packages':registry,'resolve':sorted(nodes),'build_context':build_context}
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode('ascii')).hexdigest()

def release_build_context()->str:
    """Fingerprint tracked compiler/manifest inputs; reject unreviewed overrides."""
    for name,value in os.environ.items():
        if name in ('CARGO_INCREMENTAL','CARGO_BUILD_INCREMENTAL')and value!=('0'if name=='CARGO_INCREMENTAL'else'false'):fail(ReleaseReason.BUILD)
        if name.startswith('CARGO_PROFILE_')or name in ('CARGO_RESOLVER_LOCKFILE_PATH','CARGO_BUILD_RUSTC','CARGO_BUILD_RUSTC_WRAPPER','CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER'):fail(ReleaseReason.BUILD)
        if name in ('RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS')or name.endswith('_RUSTFLAGS'):
            flags=value.split('\x1f')if name=='CARGO_ENCODED_RUSTFLAGS'else shlex.split(value)
            if flags not in ([],[''],['-Dwarnings'],['-D','warnings']):fail(ReleaseReason.BUILD)
        if name in ('RUSTC','RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','RUSTC_BOOTSTRAP')and value:fail(ReleaseReason.BUILD)
    workspace=tomllib.loads((ROOT/'Cargo.toml').read_text())['workspace']
    members=workspace.get('members')
    if not isinstance(members,list)or any(not isinstance(m,str)for m in members):fail(ReleaseReason.SCHEMA)
    paths=['Cargo.toml','rust-toolchain.toml']+[f'{member}/Cargo.toml'for member in members]
    inputs=[]
    for relative in sorted(set(paths)):
        path=(ROOT/relative).resolve()
        if not path.is_relative_to(ROOT.resolve()):fail(ReleaseReason.WORKSPACE)
        inputs.append((relative,hashlib.sha256(path.read_bytes()).hexdigest()))
    cargo_home=Path(os.environ.get('CARGO_HOME',str(Path.home()/'.cargo')))
    for directory in [*ROOT.resolve().parents,ROOT.resolve(),cargo_home]:
        config_directory=directory if directory==cargo_home else directory/'.cargo'
        for name in ('config','config.toml'):
            path=config_directory/name
            if not path.is_file():continue
            config=tomllib.loads(path.read_text())
            sources=config.get('source',{})
            if not isinstance(sources,dict):fail(ReleaseReason.SCHEMA)
            if config.get('paths')or any(not isinstance(value,dict)or 'directory'in value or 'local-registry'in value for value in sources.values()):fail(ReleaseReason.DEVELOPMENT)
            environment=config.get('env',{})
            if not isinstance(environment,dict):fail(ReleaseReason.SCHEMA)
            if any(name.startswith('CARGO_PROFILE_')or name in ('RUSTC','RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','RUSTC_BOOTSTRAP','CARGO_BUILD_RUSTC','CARGO_BUILD_RUSTC_WRAPPER','CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER','CARGO_BUILD_TARGET','CARGO_RESOLVER_LOCKFILE_PATH')or name.endswith('_RUSTFLAGS')or name=='RUSTFLAGS' for name in environment):fail(ReleaseReason.BUILD)
            build=config.get('build',{})
            if 'profile'in config or any(key in build for key in ('rustflags','rustc','rustc-wrapper','rustc-workspace-wrapper','incremental','target')):fail(ReleaseReason.BUILD)
            targets=config.get('target',{})
            if not isinstance(targets,dict)or any(not isinstance(v,dict)or 'rustflags'in v for v in targets.values()):fail(ReleaseReason.BUILD)
    # Bind the reviewed callers too: a new direct field operation must not
    # reuse approval merely because its package versions stayed unchanged.
    with tempfile.TemporaryFile()as source_output,tempfile.TemporaryFile()as source_errors:
        result=subprocess.run(['git','ls-files','-z','--cached','--others','--exclude-standard','--','*.rs','*.proto','scripts/*.py'],cwd=ROOT,stdout=source_output,stderr=source_errors,timeout=10,check=False)
        if result.returncode:fail(ReleaseReason.BUILD)
        source_output.seek(0);listed=source_output.read(1024*1024+1)
        if len(listed)>1024*1024:fail(ReleaseReason.SCHEMA)
    source_paths=set(listed.split(b'\0'))-{b''}
    if len(source_paths)>16384:fail(ReleaseReason.SCHEMA)
    source_bytes=0
    for raw in sorted(source_paths):
        relative=raw.decode('utf-8');path=(ROOT/relative).resolve()
        if not path.is_relative_to(ROOT.resolve()):fail(ReleaseReason.WORKSPACE)
        if not path.exists():
            inputs.append((relative,'deleted'));continue
        if not path.is_file():fail(ReleaseReason.WORKSPACE)
        with path.open('rb')as source:
            content=source.read(128*1024*1024-source_bytes+1)
        source_bytes+=len(content)
        if source_bytes>128*1024*1024:fail(ReleaseReason.SCHEMA)
        inputs.append((relative,hashlib.sha256(content).hexdigest()))
    with tempfile.TemporaryFile()as compiler_output,tempfile.TemporaryFile()as compiler_errors:
        result=subprocess.run(['rustc','-vV'],cwd=ROOT,stdout=compiler_output,stderr=compiler_errors,timeout=10,check=False)
        if result.returncode:fail(ReleaseReason.BUILD)
        compiler_output.seek(0);compiler=compiler_output.read(4097)
        if len(compiler)>4096:fail(ReleaseReason.SCHEMA)
    version=re.search(rb'^release: ([0-9]+\.[0-9]+\.[0-9]+)$',compiler,re.M)
    declared=tomllib.loads((ROOT/'rust-toolchain.toml').read_text())['toolchain']['channel']
    if version is None or version[1].decode('ascii')!=declared:fail(ReleaseReason.BUILD)
    inputs.append(('compiler',hashlib.sha256(compiler).hexdigest()))
    inputs.append(('build-target',os.environ.get('CARGO_BUILD_TARGET','host')))
    return hashlib.sha256(json.dumps(inputs,separators=(',',':')).encode('ascii')).hexdigest()

def assess(metadata:object,lock:object,build_context:str|None=None,*,qualified_identity:str|None=None)->int:
    """Cargo authenticates downloads; every external package must have a registry checksum."""
    if not isinstance(metadata,dict)or not isinstance(lock,dict):fail(ReleaseReason.SCHEMA)
    packages=metadata.get('packages');members=metadata.get('workspace_members');locked=lock.get('package')
    if not isinstance(packages,list)or not 1<=len(packages)<=MAX_PACKAGES or not isinstance(members,list)or not isinstance(locked,list):fail(ReleaseReason.SCHEMA)
    if any(not isinstance(v,str)for v in members)or len(members)!=len(set(members)):fail(ReleaseReason.WORKSPACE)
    checksums={}
    for item in locked:
        if not isinstance(item,dict):fail(ReleaseReason.SCHEMA)
        name,version,source=item.get('name'),item.get('version'),item.get('source')
        if not isinstance(name,str)or not isinstance(version,str)or(source is not None and not isinstance(source,str)):fail(ReleaseReason.SCHEMA)
        key=(name,version,source)
        if key in checksums:fail(ReleaseReason.SCHEMA)
        checksums[key]=item.get('checksum')
    ids=set();workspace=set();count=0;registry_graph=[];has_field=False;has_stack_core=False
    for item in packages:
        if not isinstance(item,dict):fail(ReleaseReason.SCHEMA)
        ident,name,version,source=item.get('id'),item.get('name'),item.get('version'),item.get('source')
        if not isinstance(ident,str)or not isinstance(name,str)or not isinstance(version,str):fail(ReleaseReason.SCHEMA)
        if re.fullmatch(r'[a-zA-Z0-9_-]{1,100}',name)is None or re.fullmatch(r'[0-9][a-zA-Z0-9.+-]{0,99}',version)is None:fail(ReleaseReason.SCHEMA)
        if ident in ids:fail(ReleaseReason.SCHEMA)
        ids.add(ident)
        if ident in members:
            if name not in MEMBERS or name in workspace or source is not None:fail(ReleaseReason.WORKSPACE)
            workspace.add(name);continue
        # Local patches and even revision-pinned Git sources do not prove the
        # reviewed published graph required by this repository's release policy.
        if source!=REGISTRY:fail(ReleaseReason.DEVELOPMENT)
        checksum=checksums.get((name,version,source))
        if not isinstance(checksum,str)or re.fullmatch(r'[0-9a-f]{64}',checksum)is None:fail(ReleaseReason.CHECKSUM)
        registry_graph.append((name,version,checksum))
        has_field=has_field or name=='primefield'
        has_stack_core=has_stack_core or name=='reallyme-crypto-core'
        count+=1
    if workspace!=MEMBERS or not set(members).issubset(ids):fail(ReleaseReason.WORKSPACE)
    if has_field:
        if not has_stack_core or build_context is None:fail(ReleaseReason.FIELD)
        identity=reviewed_graph_identity(metadata,lock,build_context)
        if identity!=qualified_identity:fail(ReleaseReason.FIELD)
    return count
def execute()->int:
    try:
        with tempfile.TemporaryFile()as output,tempfile.TemporaryFile()as errors:
            result=subprocess.run(['cargo','metadata','--format-version','1','--all-features','--locked'],cwd=ROOT,stdout=output,stderr=errors,timeout=120,check=False)
            if result.returncode:fail(ReleaseReason.RESOLUTION)
            output.seek(0);raw=output.read(MAX_METADATA_BYTES+1)
            if len(raw)>MAX_METADATA_BYTES:fail(ReleaseReason.SCHEMA)
        with (ROOT/'Cargo.lock').open('rb')as stream:locked=stream.read(MAX_LOCK_BYTES+1)
        if len(locked)>MAX_LOCK_BYTES:fail(ReleaseReason.SCHEMA)
        metadata=json.loads(raw);lock=tomllib.loads(locked.decode('utf-8'));context=release_build_context()
        try:assess(metadata,lock,context)
        except ReleaseError as error:
            if error.reason is not ReleaseReason.FIELD:raise
            from qualify_release_stack import qualify
            from load_release_stack_tools import ToolError
            try:qualify(ROOT,metadata,lock)
            except ToolError as error:
                print(str(error),file=sys.stderr);fail(ReleaseReason.STACK)
            except (subprocess.CalledProcessError,subprocess.TimeoutExpired):fail(ReleaseReason.STACK)
            # A concurrent caller/profile edit cannot inherit a completed proof.
            if context!=release_build_context()or(ROOT/'Cargo.lock').read_bytes()!=locked:fail(ReleaseReason.BUILD)
            return assess(metadata,lock,context,qualified_identity=reviewed_graph_identity(metadata,lock,context))
        return assess(metadata,lock,context)
    except (OSError,UnicodeError):raise ReleaseError(ReleaseReason.IO)from None
    except (json.JSONDecodeError,tomllib.TOMLDecodeError,ValueError,KeyError,TypeError):raise ReleaseError(ReleaseReason.SCHEMA)from None
    except (subprocess.TimeoutExpired,subprocess.CalledProcessError):raise ReleaseError(ReleaseReason.RESOLUTION)from None
def main()->int:
    try:
        count=execute();print('RELEASE_DEPENDENCIES_VALID',count);return 0
    except ReleaseError as error:print(error.reason.value,file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
