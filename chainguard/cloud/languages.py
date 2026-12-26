"""Supported bounded repair adapters and operator-owned runtime configuration."""
from pathlib import PurePosixPath
import os

from ..external import IMAGE

EXTENSIONS={'.py':'python','.js':'javascript','.mjs':'javascript','.cjs':'javascript',
            '.java':'java','.c':'c','.cpp':'cpp','.cc':'cpp','.cxx':'cpp'}
RUNTIME_IMAGES={'python':'CG_AI_PYTHON_IMAGE','javascript':'CG_AI_JAVASCRIPT_IMAGE',
                'java':'CG_AI_JAVA_IMAGE','c':'CG_AI_C_FAMILY_IMAGE','cpp':'CG_AI_C_FAMILY_IMAGE'}
RUNTIME_ENV=tuple(dict.fromkeys(RUNTIME_IMAGES.values()))+('CG_AI_RUNTIME_TESTS',)


def language(path):
    return EXTENSIONS.get(PurePosixPath(path).suffix.lower()) if isinstance(path,str) else None


def runtime_image(lang):
    value=os.environ.get(RUNTIME_IMAGES.get(lang,''),'')
    return value if IMAGE.fullmatch(value) else None


def enabled_languages():
    # Python always has an AST parser; other languages need a trusted syntax validator.
    return ['python']+[name for name in ('javascript','java','c','cpp') if runtime_image(name)]
