#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?CI runner temp required}"
tool_dir="$RUNNER_TEMP/cg-tools"
mkdir -p "$tool_dir"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  --output "$tool_dir/kind"
printf '%s  %s\n' aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d "$tool_dir/kind" | sha256sum --check --strict
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl --output "$tool_dir/kubectl"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 3 https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl.sha256 --output "$tool_dir/kubectl.sha256"
printf '%s  %s\n' "$(cat "$tool_dir/kubectl.sha256")" "$tool_dir/kubectl" | sha256sum --check --strict
chmod 0755 "$tool_dir/kind" "$tool_dir/kubectl"
printf '%s\n' "$tool_dir" >> "$GITHUB_PATH"
"$tool_dir/kind" create cluster --name cg-staging \
  --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0 \
  --wait 180s
"$tool_dir/kubectl" --context kind-cg-staging get nodes
