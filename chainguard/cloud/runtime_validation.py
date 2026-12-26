"""Optional, bounded candidate runtime checks using operator-approved OCI images.

This is developer isolation, not a hostile multi-tenant execution boundary.
Never run repository build scripts, dependency installation or model-generated tests.
"""
from pathlib import Path, PurePosixPath
import os
import subprocess
import tempfile
from uuid import uuid4

from ..archive import extract_zip
from ..external import _run
from .languages import runtime_image

DOCKER_ENV={'PATH','HOME','DOCKER_HOST','DOCKER_CONTEXT','XDG_RUNTIME_DIR'}
PYTHON_TEST=("import sys,unittest;"
             "sys.path.insert(0,sys.argv[1]);"
             "suite=unittest.defaultTestLoader.discover(sys.argv[1]+'/tests',pattern='test_*.py');"
             "result=unittest.TextTestRunner(stream=sys.stdout,verbosity=1).run(suite);"
             "sys.exit(0 if result.testsRun>0 and result.wasSuccessful() else 1)")


def command(image,source,name,program,args,workdir='/src'):
    from ..external import IMAGE
    if not IMAGE.fullmatch(image) or ',' in str(source):
        raise ValueError('Runtime image or mount invalid')
    if program not in ('python','node','javac','cc','c++'):
        raise ValueError('Runtime command not allowed')
    return ['docker','run','--rm','--name',name,'--pull=never','--network=none','--read-only',
        '--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=64','--memory=512m','--cpus=1',
        '--user=65534:65534','--tmpfs=/tmp:rw,noexec,nosuid,size=64m','-e','HOME=/tmp',
        '--mount',f'type=bind,src={source},dst=/src,readonly','--workdir',workdir,
        '--entrypoint',program,image,*args]


def execute(image,root,program,args,workdir='/src'):
    name='cg-validation-'+uuid4().hex
    try:
        code,_=_run(command(image,root,name,program,args,workdir),45)
        return 'passed' if code==0 else 'failed'
    except (OSError,ValueError,TimeoutError,subprocess.SubprocessError):
        return 'unavailable'
    finally:
        try:
            subprocess.run(['docker','rm','-f',name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                timeout=5,env={k:v for k,v in os.environ.items() if k in DOCKER_ENV})
        except (OSError,subprocess.SubprocessError):pass


def staged(blob,root):
    snapshot=extract_zip(blob,root)
    root.chmod(0o755)
    for path in snapshot.files:
        path.chmod(0o644)
        for parent in path.parents:
            if parent==root:break
            parent.chmod(0o755)
    return snapshot.files


def test_args(lang,files,root,project):
    # Only existing conventional test files; the candidate can change no test.
    relative=[f.relative_to(root).as_posix() for f in files]
    if lang=='python' and any(p.startswith(project+'/tests/') and PurePosixPath(p).name.startswith('test_') and p.endswith('.py') for p in relative):
        return 'python',['-I','-B','-c',PYTHON_TEST,'/src/'+project]
    if lang=='javascript':
        tests=[p for p in relative if p.startswith(project+'/') and PurePosixPath(p).name.endswith(('.test.js','.test.mjs','.test.cjs'))]
        if 0<len(tests)<=30:return 'node',['--test',*('/src/'+p for p in sorted(tests))]
    return None


def verify_runtime(original,candidate,target,runner=execute):
    lang=target.get('language','python')
    image=runtime_image(lang)
    result={'language':lang,'syntax':'passed' if lang=='python' else 'unavailable',
            'baseline_tests':'not_run','candidate_tests':'not_run','tests_executed':False}
    if not image:return result
    project=PurePosixPath(target['path']).parts[0]
    source='/src/'+target['path']
    workdir='/src/'+project
    syntax_commands={'javascript':('node',['--check',source]),'java':('javac',['-proc:none','-d','/tmp',source]),
                     'c':('cc',['-fsyntax-only',source]),'cpp':('c++',['-fsyntax-only',source])}
    with tempfile.TemporaryDirectory(prefix='cg-runtime-') as directory:
        parent=Path(directory);new=parent/'candidate';new.mkdir(mode=0o700)
        files=staged(candidate,new)
        if lang in syntax_commands:
            program,args=syntax_commands[lang];result['syntax']=runner(image,new,program,args,workdir)
            if result['syntax']!='passed':return result
        if os.environ.get('CG_AI_RUNTIME_TESTS')!='1':return result
        old=parent/'original';old.mkdir(mode=0o700)
        original_files=staged(original,old)
        tests=test_args(lang,original_files,old,project)
        if not tests:return result
        program,args=tests
        result['baseline_tests']=runner(image,old,program,args,workdir)
        result['candidate_tests']=runner(image,new,program,args,workdir)
        result['tests_executed']=result['candidate_tests'] in ('passed','failed')
        return result


def runtime_passed(value,lang):
    if not isinstance(value,dict):return lang=='python' # legacy Python proposals
    return (value.get('language')==lang and value.get('syntax')=='passed'
        and value.get('candidate_tests') in ('not_run','passed'))
