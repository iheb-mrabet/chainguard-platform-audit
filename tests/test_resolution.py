"""Registry-only candidate resolution and security boundaries."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile
from io import BytesIO

from chainguard.model import Finding,ScanEvidence,ScanStatus,Severity
from chainguard.resolution import declarations,resolve,validate_pins,ResolutionError
from chainguard.cloud.queue import resolvable_scan,REQUIRED_SCANNERS
from chainguard.worker import scan_source

IMAGE="ghcr.io/astral-sh/uv@sha256:"+"a"*64
MANIFEST='''[project]
name="inventory-example"
version="1.0"
requires-python=">=3.11"
dependencies=["fastapi>=0.110", "uvicorn[standard]>=0.27", "PyYAML>=6.0", "pydantic>=2.6", "windows-only; sys_platform == 'win32'"]
[project.optional-dependencies]
dev=["pytest"]
'''
PINS=b"fastapi==0.115.0\nuvicorn==0.32.0\nPyYAML==6.0.2\npydantic==2.9.0\nstarlette==0.38.0\n"


class CandidateResolutionTests(TestCase):
    def test_isolated_candidate_and_provenance(self):
        with TemporaryDirectory() as d:
            root=Path(d)/"repository";root.mkdir()
            manifest=root/"pyproject.toml";manifest.write_text(MANIFEST)
            (root/"app.py").write_text("print('hello')\n")
            def runner(args,timeout):
                self.assertEqual(timeout,120)
                self.assertIn("--no-build",args);self.assertIn("--only-binary=:all:",args)
                self.assertIn("--no-sources",args);self.assertIn("--no-config",args)
                self.assertIn("--network=bridge",args);self.assertIn("--read-only",args)
                self.assertNotIn(str(root),str(args))
                mount=args[args.index("--mount")+1]
                source=Path(mount.split("src=",1)[1].split(",dst=",1)[0])
                self.assertEqual([p.name for p in source.iterdir()],["requirements.in"])
                self.assertEqual(source.joinpath("requirements.in").read_text().splitlines(),
                    ["fastapi>=0.110","uvicorn[standard]>=0.27","PyYAML>=6.0","pydantic>=2.6"])
                return 0,PINS,b""
            def scan(inventory,*,scanners,include_inventory):
                self.assertTrue(include_inventory)
                self.assertEqual(scanners,("trivy",))
                self.assertEqual([p.name for p in inventory.iterdir()],["requirements.txt"])
                self.assertIn("pyyaml==6.0.2",inventory.joinpath("requirements.txt").read_text())
                return (ScanEvidence("trivy",ScanStatus.COMPLETE,
                    (Finding("trivy","CVE-2000-0001",Severity.HIGH,"dependency",package="example"),),
                    packages=5,package_targets=1,package_inventory=tuple(tuple(line.split("==")) for line in PINS.decode().splitlines())),)
            with patch.dict("os.environ",{"CG_PYTHON_RESOLVER_IMAGE":IMAGE}),patch("chainguard.resolution.subprocess.run"):
                result=resolve(root,runner=runner,scanner=scan)
                self.assertEqual(result["state"],"scanned")
                self.assertEqual(result["resolved_packages"],5)
                self.assertEqual(result["blocking_findings"],1)
                self.assertEqual(result["optional_groups_excluded"],1)
                self.assertFalse(result["committed"])
                self.assertEqual(manifest.read_text(),MANIFEST)
                self.assertFalse(root.joinpath("requirements.txt").exists())
                result=resolve(root,runner=runner,scanner=lambda *a,**k:
                    (ScanEvidence("trivy",ScanStatus.COMPLETE,packages=4),))
                self.assertEqual(result["state"],"scan_incomplete")

    def test_unsupported_sources_rejected_before_network(self):
        with TemporaryDirectory() as d:
            root=Path(d);manifest=root/"pyproject.toml"
            for data in (
                MANIFEST.replace("fastapi>=0.110","fastapi @ https://example.invalid/package.whl"),
                MANIFEST+'\n[tool.uv.sources]\nfastapi={path="vendor"}\n',
                MANIFEST.replace(">=3.11",">=3.12"),
                MANIFEST.replace("dependencies=[","dynamic=['dependencies']\ndependencies=[",1),
            ):
                manifest.write_text(data)
                with self.assertRaises(ResolutionError):declarations(root)
            manifest.write_text(MANIFEST);(root/"nested").mkdir()
            (root/"nested"/"pyproject.toml").write_text(MANIFEST)
            with self.assertRaises(ResolutionError):declarations(root)

    def test_invalid_or_incompatible_pins(self):
        for pins in (b"example>=1\n",b"example @ https://example.invalid/x\n",
                     b"--index-url https://example.invalid\n",b"A==1\na==2\n",
                     b"example==1 --hash=sha256:abc\n"):
            with self.assertRaises(ResolutionError):validate_pins(pins)
        with TemporaryDirectory() as d:
            root=Path(d);(root/"pyproject.toml").write_text(MANIFEST)
            _,requirements,_,_=declarations(root)
            with self.assertRaises(ResolutionError):validate_pins(PINS.replace(b"0.115.0",b"0.1.0"),requirements)

    def test_candidate_cannot_change_original_verdict(self):
        data=BytesIO()
        with ZipFile(data,"w") as archive:
            archive.writestr("repo/app.py","print('hello')\n")
            archive.writestr("repo/pyproject.toml",MANIFEST)
        reports=(ScanEvidence("gitleaks",ScanStatus.COMPLETE),ScanEvidence("semgrep",ScanStatus.COMPLETE),
                 ScanEvidence("trivy",ScanStatus.INCOMPLETE,diagnostic="dependency_inventory_missing",
                              packages=0,package_targets=0,manifest_families=("python",)))
        candidate={"state":"scanned","resolved_packages":5,"findings":[],"committed":False}
        with patch("chainguard.worker.run_all",return_value=reports),patch("chainguard.resolution.resolve",return_value=candidate):
            result=scan_source(data.getvalue(),"production","integrated",resolve_python=True)
        self.assertEqual(result["outcome"],"DENY")
        self.assertIn("scanner incomplete: trivy",result["reasons"])
        self.assertEqual(result["dependency_resolution"],candidate)
        self.assertFalse(result["release_authorized"])

    def test_only_latest_authorized_python_gap_eligible(self):
        scans=[{"scanner":s,"status":"complete"} for s in REQUIRED_SCANNERS-{"trivy"}]
        scans.append({"scanner":"trivy","status":"incomplete","diagnostic":"dependency_inventory_missing","manifest_families":["python"]})
        row={"status":"completed","delivery_state":"sent","latest_attempt":True,"policy_current":True,
             "result":{"signed_evidence":{"fixture":True},"scans":scans,"findings":[]}}
        self.assertTrue(resolvable_scan(row))
        for changes in ({"latest_attempt":False},{"policy_current":False},{"resolve_python":True},{"delivery_state":"pending"}):
            self.assertFalse(resolvable_scan({**row,**changes}))
        self.assertFalse(resolvable_scan({**row,"result":{**row["result"],"findings":[{"category":"secret"}]}}))
        scans[-1]["manifest_families"]=["javascript"]
        self.assertFalse(resolvable_scan(row))
