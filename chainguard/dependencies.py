"""Static manifest-family discovery. No installation, resolution or execution."""
from pathlib import Path

# These are hints about declared dependencies, not promises of scanner support.
# Build systems and ecosystems without offline lock inventories are intentional.
MANIFESTS = {
    "python": {"pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock",
               "setup.py", "setup.cfg", "environment.yml", "environment.yaml"},
    "javascript": {"package.json", "package-lock.json", "npm-shrinkwrap.json",
                   "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"},
    "jvm": {"pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "build.sbt"},
    "go": {"go.mod", "go.sum"},
    "rust": {"Cargo.toml", "Cargo.lock"},
    "dotnet": {"packages.config", "packages.lock.json", "project.assets.json",
                "Directory.Packages.props"},
    "ruby": {"Gemfile", "Gemfile.lock", "gems.rb", "gems.locked"},
    "php": {"composer.json", "composer.lock"},
    "native": {"CMakeLists.txt", "conanfile.txt", "conanfile.py", "conan.lock",
               "vcpkg.json", "vcpkg-configuration.json", "meson.build"},
    "ros": {"package.xml", "rosdep.yaml"},
    "other": {"pubspec.yaml", "pubspec.lock", "Package.swift", "Package.resolved",
              "Podfile", "Podfile.lock", "mix.exs", "mix.lock", "DESCRIPTION", "renv.lock"},
}


def manifest_families(root: Path) -> tuple[str, ...]:
    families = set()
    # Integrated caller supplies a bounded, extracted snapshot, not an arbitrary checkout.
    for path in root.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        name = path.name
        for family, names in MANIFESTS.items():
            if name in names:
                families.add(family)
        if ((name.startswith("requirements") and path.suffix == ".txt")
                or (name.startswith("pylock") and path.suffix == ".toml")):
            families.add("python")
        if path.suffix.lower() in {".csproj", ".fsproj", ".vbproj"}:
            families.add("dotnet")
    return tuple(sorted(families))
