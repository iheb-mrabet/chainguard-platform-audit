.PHONY: test validate
test:
	python3 -m unittest discover -s tests -v

validate:
	python3 -m chainguard detect tests/data/source-manifests
	python3 -m chainguard evaluate --environment production --semgrep tests/data/reports/semgrep-clean.json --trivy tests/data/reports/trivy-clean.json --gitleaks tests/data/reports/gitleaks-clean.json
