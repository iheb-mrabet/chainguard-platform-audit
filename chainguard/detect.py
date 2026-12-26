"""Detect manifest types without running or importing repository content."""
from pathlib import Path
import os

MARKERS = {
    "requirements.txt": "python", "pyproject.toml": "python",
    "Pipfile": "python", "poetry.lock": "python",
    "package.json": "javascript", "package-lock.json": "javascript",
    "CMakeLists.txt": "cpp", "Makefile": "make", "Cargo.toml": "rust",
    "pom.xml": "java", "build.gradle": "java", "package.xml": "ros",
    "Dockerfile": "container", "go.mod": "go",
}
SOURCE_LANGUAGES={
    ".py":"python",".js":"javascript",".jsx":"javascript",".mjs":"javascript",".cjs":"javascript",".ts":"typescript",".tsx":"typescript",
    ".c":"c",".h":"c-family",".cpp":"cpp",".cc":"cpp",".cxx":"cpp",".hpp":"cpp",".hh":"cpp",
    ".java":"java",".go":"go",".rs":"rust",".cs":"csharp",".rb":"ruby",".php":"php",
    ".sh":"shell",".bash":"shell",".zsh":"shell",".kt":"kotlin",".kts":"kotlin",
    ".scala":"scala",".swift":"swift",".lua":"lua",".pl":"perl",".pm":"perl",".ps1":"powershell",
    ".dart":"dart",".ex":"elixir",".exs":"elixir",".groovy":"groovy",".vb":"visual-basic",
    ".fs":"fsharp",".fsx":"fsharp",".r":"r",".sdf":"gazebo-assets",".world":"gazebo-assets",".urdf":"ros-assets",".xacro":"ros-assets",
}

# Detection and coverage are distinct: a detected language is not necessarily scanned by a local SAST rule.
SAST_RULES={"python":"baseline + configured Semgrep rules","javascript":"baseline + configured Semgrep rules",
            "typescript":"baseline + configured Semgrep rules","c":"baseline + configured Semgrep rules",
            "cpp":"baseline + configured Semgrep rules","c-family":"baseline + configured Semgrep rules",
            "java":"baseline + configured Semgrep rules",
            "go":"baseline + configured Semgrep rules","shell":"baseline pattern rules only"}
ASSET_LANGUAGES={"gazebo-assets","ros-assets"}
SEMGREP_LANGUAGES=set(SAST_RULES)-{"shell"}

def semgrep_targets(root):
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                  if p.is_file() and SOURCE_LANGUAGES.get(p.suffix.lower()) in SEMGREP_LANGUAGES)

IGNORED = {".git"}
MAX_ENTRIES = 50_000


def detect(root: Path) -> tuple[str, ...]:
    if root.is_symlink() or not root.is_dir():
        raise ValueError("repository must be a real directory")
    result: set[str] = set()
    seen = 0

    def on_error(error: OSError) -> None:
        raise ValueError("repository inventory failed") from error

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=on_error):
        here = Path(directory)
        seen += len(dirs) + len(files)
        if seen > MAX_ENTRIES:
            raise ValueError("repository inventory limit exceeded")
        dirs[:] = [d for d in dirs if d not in IGNORED and not (here / d).is_symlink()]
        for name in files:
            if (here / name).is_symlink():
                continue
            language=SOURCE_LANGUAGES.get(Path(name).suffix.lower())
            if language:result.add(language)
            if name in MARKERS:
                result.add(MARKERS[name])
            if name.endswith(".tf"):
                result.add("terraform")
            if name.startswith("Dockerfile."):
                result.add("container")
    return tuple(sorted(result))
