"""Small, transparent baseline rules. Not a substitute for full SAST/SCA scanners."""
import ast
from collections import Counter
import re
from dataclasses import dataclass
from pathlib import Path

from .detect import SOURCE_LANGUAGES,SAST_RULES,ASSET_LANGUAGES
from .python_sast import checks
from .model import Finding, ScanEvidence, ScanStatus, Severity

SCANNERS = ("baseline-code", "baseline-secrets", "baseline-config")
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hh",
                   ".java", ".go", ".rs", ".sh", ".tf", ".yaml", ".yml", ".json", ".toml",
                   ".xml", ".txt", ".ini", ".cfg", ".env", ".md", ".properties", ".lock"}
SECRET_RULES = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{32,}\b")),
    ("hardcoded-credential", re.compile(r"""(?im)\b(?:api[_-]?key|password|secret[_-]?key|access[_-]?token)\s*[:=]\s*['"]([A-Za-z0-9!@#$%^&*_.-]{12,})['"]""")),
]
CODE_RULES = {
    ".js": [("dynamic-eval", r"\beval\s*\("), ("shell-exec", r"\b(?:child_process|childProcess)\s*\.\s*(?:exec|execSync)\s*\(")],
    ".ts": [("dynamic-eval", r"\beval\s*\("), ("shell-exec", r"\b(?:child_process|childProcess)\s*\.\s*(?:exec|execSync)\s*\(")],
    ".c": [("unsafe-buffer-call", r"\b(?:gets|strcpy|strcat|sprintf)\s*\(")],
    ".cpp": [("unsafe-buffer-call", r"\b(?:gets|strcpy|strcat|sprintf)\s*\(")],
    ".go": [("shell-exec", r"""\bexec\s*\.\s*Command(?:Context)?\s*\([^\n]*?["'](?:sh|bash|cmd(?:\.exe)?)["']\s*,"""),
            ("sql-injection", r'\.\s*(?:Query|QueryRow|Exec)(?:Context)?\s*\([^\n]*?\bfmt\.Sprintf\s*\(')],
    ".sh": [("dynamic-eval", r"(?m)(?:^|[;&|]\s*)\s*eval\s+")],
    ".java": [("runtime-command-execution", r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(")],
}


@dataclass(frozen=True)
class NativeResult:
    evidence: tuple[ScanEvidence, ...]
    coverage: dict


def scan(root: Path, files: tuple[Path, ...]) -> NativeResult:
    buckets: dict[str, list[Finding]] = {name: [] for name in SCANNERS}
    errors: set[str] = set()
    code_files = 0
    text_files = 0
    binary_files = 0
    inventory: set[str] = set()
    unreadable = 0
    languages=Counter()

    def add(scanner: str, rule: str, severity: Severity, category: str, path: str, line: int):
        if len(buckets[scanner]) >= 1000:
            errors.add(scanner)
            return
        buckets[scanner].append(Finding(scanner, rule, severity, category, path, line))

    for file in files:
        rel = file.relative_to(root).as_posix()
        language=SOURCE_LANGUAGES.get(file.suffix.lower())
        if language:languages[language]+=1
        try:
            text = file.read_text(encoding="utf-8")
            if "\x00" in text:
                raise UnicodeError("binary content")
        except UnicodeError:
            binary_files += 1
            if language or file.suffix.lower() in SOURCE_SUFFIXES or file.name.startswith("Dockerfile"):
                unreadable += 1
                errors.add("baseline-code")
                errors.add("baseline-secrets")
                errors.add("baseline-config")
            continue
        text_files += 1
        for rule, pattern in SECRET_RULES:
            for match in pattern.finditer(text):
                if len(buckets["baseline-secrets"]) >= 1000:
                    errors.add("baseline-secrets")
                    break
                value = match.group(1).lower() if match.lastindex else ""
                if value.startswith(("example", "placeholder", "changeme", "your_")):
                    continue
                add("baseline-secrets", rule, Severity.CRITICAL, "secret", rel, text.count("\n", 0, match.start()) + 1)
        suffix = file.suffix.lower()
        if suffix == ".py":
            code_files += 1
            try:
                tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                errors.add("baseline-code")
                continue
            try:
                for rule, line in checks(tree):
                    add("baseline-code", rule, Severity.HIGH, "code", rel, line)
            except (RecursionError, ValueError):
                errors.add("baseline-code")
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".java", ".go", ".sh", ".bash", ".zsh"}:
            code_files += 1
            canonical = {".mjs": ".js", ".cjs": ".js", ".jsx": ".js", ".tsx": ".ts", ".h": ".c", ".hpp": ".cpp", ".cc": ".cpp", ".cxx": ".cpp", ".hh": ".cpp", ".bash": ".sh", ".zsh": ".sh"}.get(suffix, suffix)
            rules = list(CODE_RULES[canonical])
            if canonical in {".js", ".ts"}:
                rules += [
                    ("dynamic-eval", r"\b(?:const|let|var)\s+\w+\s*=\s*(?:globalThis\.|window\.)?eval\b"),
                    ("dom-xss", r"\.innerHTML\s*=(?!=)\s*(?![\s'\"`])"),
                    ("dom-xss", r"\bdocument\.write\s*\(\s*(?![\s'\"`])"),
                    ("dom-xss", r"\.innerHTML\s*=(?!=)\s*`[^`]*\$\{"),
                    ("dom-xss", r"\.innerHTML\s*=(?!=)\s*['\"][^'\"]*['\"]\s*\+"),
                    ("shell-exec", r"""\b(?:import|(?:const|let|var))\s*\{[^}]*\b(?:exec|execSync)\b[^}]*\}\s*(?:from\s*['"](?:node:)?child_process['"]|=\s*require\s*\(['"](?:node:)?child_process['"]\))"""),
                    ("shell-exec", r"""\brequire\s*\(['"](?:node:)?child_process['"]\)\s*\.\s*(?:exec|execSync)\s*\("""),

                ]
            for rule, pattern in rules:
                for match in re.finditer(pattern, text):
                    if len(buckets["baseline-code"]) >= 1000:
                        errors.add("baseline-code")
                        break
                    add("baseline-code", rule, Severity.HIGH, "code", rel, text.count("\n", 0, match.start()) + 1)
        if file.name == "Dockerfile" or file.name.startswith("Dockerfile."):
            if not re.search(r"(?im)^\s*USER\s+\S+", text):
                add("baseline-config", "docker-user-not-set", Severity.MEDIUM, "config", rel, 1)
            for match in re.finditer(r"(?im)^\s*FROM\s+\S+:latest\b", text):
                add("baseline-config", "mutable-latest-tag", Severity.HIGH, "config", rel, text.count("\n", 0, match.start()) + 1)
        if suffix in {".tf", ".yaml", ".yml"}:
            for rule, pattern in [
                ("world-open-cidr", r"0\.0\.0\.0/0"),
                ("privileged-container", r"(?im)^\s*privileged\s*:\s*true\b"),
            ]:
                for match in re.finditer(pattern, text):
                    if len(buckets["baseline-config"]) >= 1000:
                        errors.add("baseline-config")
                        break
                    add("baseline-config", rule, Severity.HIGH, "config", rel, text.count("\n", 0, match.start()) + 1)
        if file.name in {"requirements.txt","pyproject.toml","package.json","package-lock.json",
                         "CMakeLists.txt","package.xml","pom.xml","go.mod","Cargo.lock"}:
            inventory.add(rel)
    gaps = sorted(set(languages) - set(SAST_RULES) - ASSET_LANGUAGES)
    if gaps:
        errors.add("baseline-code")
    if not code_files:
        errors.add("baseline-code")
    return NativeResult(tuple(ScanEvidence(name, (ScanStatus.INCOMPLETE if name == "baseline-code" and gaps else ScanStatus.ERROR) if name in errors else ScanStatus.COMPLETE,
                                            tuple(buckets[name]),
                                            diagnostic="unsupported_source_language" if name == "baseline-code" and gaps else None) for name in SCANNERS),
                        {"files": len(files), "text_files": text_files, "code_files": code_files,
                         "binary_files": binary_files, "unreadable_source_files": unreadable, "unsupported_source_languages": gaps, "manifests": sorted(inventory)[:100],
                         "language_inventory":[{"language":name,"files":count,"sast_rules":SAST_RULES.get(name,"No configured language-specific SAST rules")} for name,count in sorted(languages.items())],
                         "dependency_vulnerability_database": False})
