"""Live HTTP + separate worker test, runnable without Docker or external accounts."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import time
import socket

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import httpx
from tests.fixtures import make_scan_fixture
from chainguard.evidence import verify


def main():
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)
        public=path/"assessment-public.pem"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        env=dict(os.environ,CG_DATA_DIR=tmp,CG_ADMIN_TOKEN="smoke-test-token-"+"a"*32,
                 CG_PORT=str(port),CG_GITHUB_POLL_ENABLED="0")
        supervisor=subprocess.Popen([sys.executable,"scripts/start.py"],cwd=ROOT,env=env)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}",timeout=3,trust_env=False) as client:
                for _ in range(60):
                    try:
                        if client.get("/healthz").status_code==200:break
                    except httpx.HTTPError:pass
                    time.sleep(.2)
                else:raise RuntimeError("API did not start")
                assert client.get("/").status_code==200
                assert client.get("/assets/app.js").status_code==200
                assert client.get("/api/jobs").status_code==401
                headers={"Authorization":"Bearer "+env["CG_ADMIN_TOKEN"]}
                for risky,expected in [(False,"ALLOW"),(True,"DENY")]:
                    blob=make_scan_fixture(risky)
                    response=client.post("/api/scans",params={"project":"smoke","environment":"production","profile":"baseline"},
                                      content=blob,headers={**headers,"Content-Type":"application/zip"})
                    response.raise_for_status()
                    job=response.json()["id"]
                    for _ in range(60):
                        result=client.get("/api/jobs/"+job,headers=headers).json()
                        if result["status"]=="completed":break
                        time.sleep(.2)
                    assert result["result"]["outcome"]==expected,result
                    evidence=client.get("/api/jobs/"+job+"/evidence",headers=headers)
                    evidence.raise_for_status()
                    assert verify(evidence.json(),public)
                    print(expected,"— HTTP submission, separate worker, signed evidence verified")
                rows=client.get("/api/jobs",headers=headers).json()["jobs"]
                assert len(rows)==2
        finally:
            supervisor.terminate()
            supervisor.wait(timeout=25)
            assert supervisor.returncode == 0


if __name__=="__main__":
    main()
