"""AI is optional, evidence-bound, privacy-minimized and excluded from policy."""
from pathlib import Path
import copy
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from chainguard import advisor
from chainguard.api import create_app
from chainguard.evidence import canonical,generate,sign
from chainguard.store import Store


def make_plan(evidence):
    return {"summary":"Remediate verified findings first.",
            "work_items":[{"finding_ids":[item["id"]],"priority":
                "P"+str(advisor.SEVERITY[item["severity"]]),"title":"Review confirmed rule",
                "reason":"Scanner evidence requires review.","remediation":"Correct the detected issue.",
                "verification":"Run tests and repeat the integrated scan."} for item in evidence["findings"]],
            "limitations":["No source code or runtime context was supplied."]}


class AdvisorTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.private=self.root/"assessment-key.pem"
        self.public=self.root/"assessment-public.pem"
        generate(self.private,self.public)
        self.store=Store(self.root/"jobs.sqlite3")
        self.job_id=self.store.enqueue("private/repository","production","integrated",b"fixture")
        self.store.claim()
        self.source=hashlib.sha256(b"fixture").hexdigest()
        self.assessment={"outcome":"DENY","release_authorized":False,"findings":[
            {"scanner":"baseline-code","rule":"unsafe-call","severity":"HIGH","file":"private/path.py","line":7},
            {"scanner":"semgrep","rule":"rules.cg-python-eval","severity":"HIGH","file":"private/path.py","line":7},
            {"scanner":"trivy","rule":"CVE-2018-18074","severity":"HIGH","file":"requirements.txt","package":"requests",
             "installed_version":"2.19.1","fixed_version":"2.20.0"},
            {"scanner":"gitleaks","rule":"private-key","severity":"CRITICAL","file":"private/key.pem",
             "message":"DO NOT TRANSMIT THIS RAW SECRET VALUE"}
        ]}
        payload={"job_id":self.job_id,"project":"private/repository","source_sha256":self.source,
                 "commit":None,"outcome":"DENY","release_authorized":False,"assessment":self.assessment,
                 "result_sha256":hashlib.sha256(canonical(self.assessment)).hexdigest()}
        self.result={**self.assessment,"signed_evidence":sign(payload,self.private)}
        self.store.finish(self.job_id,self.result,self.source)
        self.record=self.store.get(self.job_id)
        self.evidence,self.digest=advisor.evidence_input(self.record,self.public)

    def test_metadata_minimization_and_correlation(self):
        raw=json.dumps(self.evidence)
        for prohibited in ("private/repository","private/path.py","private/key.pem","requirements.txt",
                           "DO NOT TRANSMIT",self.source,self.job_id):
            self.assertNotIn(prohibited,raw)
        rows={item["id"]:item for item in self.evidence["findings"]}
        self.assertEqual(rows["F1"]["location_group"],rows["F2"]["location_group"])
        self.assertEqual(rows["F3"]["fixed_version"],"2.20.0")
        self.assertNotIn("package",rows["F4"])

    def test_tampered_signature_or_job_id_rejected(self):
        for field in ("source_sha","id"):
            record=copy.deepcopy(self.record);record[field]="incorrect"
            with self.assertRaises(advisor.AdvisorError):
                advisor.evidence_input(record,self.public)
        record=copy.deepcopy(self.record)
        record["result"]["findings"][0]["file"]="changed.py"
        with self.assertRaises(advisor.AdvisorError):
            advisor.evidence_input(record,self.public)
        record=copy.deepcopy(self.record)
        record["result"]["signed_evidence"]["payload"]["assessment"]["outcome"]="ALLOW"
        with self.assertRaises(advisor.AdvisorError):
            advisor.evidence_input(record,self.public)

    def test_unknown_reference_downgrade_duplicate_omission_rejected(self):
        for modify in (
            lambda p:p["work_items"][0]["finding_ids"].append("F999"),
            lambda p:p["work_items"][0].update(priority="P3"),
            lambda p:p["work_items"].pop(),
            lambda p:p["work_items"].append(copy.deepcopy(p["work_items"][0])),
            lambda p:p.update(outcome="ALLOW"),
        ):
            plan=make_plan(self.evidence);modify(plan)
            with self.assertRaises(advisor.AdvisorError):
                advisor.validate_plan(plan,self.evidence)

    def test_valid_correlated_work_item(self):
        plan=make_plan(self.evidence)
        first=next(item for item in plan["work_items"] if item["finding_ids"]==["F1"])
        second=next(item for item in plan["work_items"] if item["finding_ids"]==["F2"])
        first["finding_ids"].extend(second["finding_ids"]);plan["work_items"].remove(second)
        self.assertEqual(advisor.validate_plan(plan,self.evidence),plan)

    def test_provider_request_has_no_tools_and_no_storage(self):
        def handler(req):
            self.assertEqual(str(req.url),advisor.ENDPOINT)
            body=json.loads(req.content)
            self.assertFalse(body["store"])
            self.assertNotIn("tools",body)
            self.assertEqual(json.loads(body["input"]),self.evidence)
            self.assertTrue(body["text"]["format"]["strict"])
            return httpx.Response(200,json={"status":"completed","output":[{"type":"message",
                "content":[{"type":"output_text","text":json.dumps(make_plan(self.evidence))}]}]})
        client=httpx.Client(transport=httpx.MockTransport(handler))
        with patch("chainguard.advisor.httpx.Client",return_value=client):
            self.assertEqual(advisor.request_plan(self.evidence,"configured-model","dummy"),make_plan(self.evidence))

    def test_provider_refusal_is_not_a_plan(self):
        client=httpx.Client(transport=httpx.MockTransport(lambda req:httpx.Response(200,
            json={"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"No"}]}]})))
        with patch("chainguard.advisor.httpx.Client",return_value=client):
            with self.assertRaises(advisor.AdvisorError):
                advisor.request_plan(self.evidence,"configured-model","dummy")

    def test_endpoint_explicit_consent_cache_and_verdict_integrity(self):
        client=TestClient(create_app(self.store,"a"*40));self.addCleanup(client.close)
        headers={"Authorization":"Bearer "+"a"*40}
        url=f"/api/jobs/{self.job_id}/remediation"
        with patch("chainguard.advisor.configured",return_value=True),patch("chainguard.advisor.generate",
            return_value={"model":"configured-model","plan":make_plan(self.evidence)}) as provider:
            self.assertEqual(client.post(url+"?consent=true").status_code,401)
            self.assertEqual(client.post(url,headers=headers).status_code,400)
            self.assertIsNone(client.get(url,headers=headers).json()["plan"])
            provider.assert_not_called()
            first=client.post(url+"?consent=true",headers=headers)
            self.assertEqual(first.status_code,200)
            self.assertTrue(first.json()["advisory_only"])
            self.assertEqual(first.json()["assessment_sha256"],self.digest)
            self.assertEqual(client.post(url+"?consent=true",headers=headers).json(),first.json())
            provider.assert_called_once_with(self.evidence)
            self.assertEqual(self.store.get(self.job_id)["result"],self.result)

    def test_disabled_provider_default_never_called(self):
        client=TestClient(create_app(self.store,"a"*40));self.addCleanup(client.close)
        with patch("chainguard.advisor.configured",return_value=False),patch("chainguard.advisor.generate") as provider:
            response=client.post(f"/api/jobs/{self.job_id}/remediation?consent=true",
                headers={"Authorization":"Bearer "+"a"*40})
            self.assertEqual(response.status_code,503)
            provider.assert_not_called()
