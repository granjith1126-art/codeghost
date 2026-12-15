"""Line-based checks for CI pipelines, Kubernetes manifests, docker-compose and Terraform.

They run on the raw text (no YAML parser needed) so they still work on files with templating such as Helm.
Each rule returns (line, severity, rule_id, message).
"""

from __future__ import annotations

import re
from typing import List, Tuple

Finding = Tuple[int, str, str, str]

_EXPR_UNTRUSTED = re.compile(
    r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)"
    r"[\w.\[\]*]*\.(?:title|body|name|label|ref|message|email|login|head_ref)|head_ref)\s*\}\}")


def is_github_workflow(path: str) -> bool:
    p = path.replace("\\", "/")
    return "/.github/workflows/" in "/" + p and p.endswith((".yml", ".yaml"))


def check_github_workflow(lines: List[str]) -> List[Finding]:
    out: List[Finding] = []
    text = "\n".join(lines)
    prt = re.search(r"^\s*pull_request_target\s*:|\bpull_request_target\b", text, re.M) is not None
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("#"):
            continue
        if prt and re.search(r"ref\s*:\s*\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)", s):
            out.append((i, "error", "GHA_PWN_REQUEST", "pull_request_target checks out the pull request's code: untrusted code runs with write access and secrets."))
        if _EXPR_UNTRUSTED.search(s) and "run:" not in s and _in_run_block(lines, i - 1):   # one-line run: is reported by WORKFLOW_SCRIPT_INJECTION
            out.append((i, "error", "GHA_SCRIPT_INJECTION", "Untrusted event text is expanded inside a shell script: put it in an env variable and quote it."))
        m = re.match(r"-?\s*uses\s*:\s*([\w.-]+/[\w./-]+)@(main|master|latest|dev|develop|HEAD)\b", s)
        if m:
            out.append((i, "warning", "GHA_UNPINNED_ACTION", f"Action {m.group(1)} is pinned to the moving branch '{m.group(2)}': pin a release tag or commit SHA."))
        if re.search(r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b", s):
            out.append((i, "warning", "GHA_CURL_PIPE_SHELL", "Downloads a script and pipes it straight into a shell: verify a checksum instead."))
        if re.match(r"permissions\s*:\s*write-all\b", s):
            out.append((i, "warning", "GHA_PERMISSIONS_WRITE_ALL", "permissions: write-all gives every job full write access: grant only what each job needs."))
    return out


def _in_run_block(lines: List[str], idx: int) -> bool:
    """True when line ``idx`` sits inside a multi-line ``run: |`` block."""
    indent = len(lines[idx]) - len(lines[idx].lstrip())
    for j in range(idx - 1, max(-1, idx - 40), -1):
        prev = lines[j]
        if not prev.strip():
            continue
        p_indent = len(prev) - len(prev.lstrip())
        if p_indent < indent:
            return bool(re.match(r"\s*(-\s*)?run\s*:\s*[|>][+-]?\s*$", prev))
    return False


def looks_like_kubernetes(text: str) -> bool:
    return bool(re.search(r"^apiVersion\s*:", text, re.M) and re.search(r"^kind\s*:\s*(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)\b", text, re.M))


def check_kubernetes(lines: List[str]) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        if re.match(r"privileged\s*:\s*true\b", s):
            out.append((i, "error", "K8S_PRIVILEGED", "Privileged container: it can take over the node."))
        elif re.match(r"allowPrivilegeEscalation\s*:\s*true\b", s):
            out.append((i, "warning", "K8S_PRIVILEGE_ESCALATION", "allowPrivilegeEscalation is true."))
        elif re.match(r"host(Network|PID|IPC)\s*:\s*true\b", s):
            out.append((i, "warning", "K8S_HOST_NAMESPACE", "Pod shares the host's network/PID/IPC namespace."))
        elif re.match(r"runAsNonRoot\s*:\s*false\b", s) or re.match(r"runAsUser\s*:\s*0\b", s):
            out.append((i, "warning", "K8S_RUNS_AS_ROOT", "Container runs as root."))
        elif re.match(r"hostPath\s*:", s):
            out.append((i, "warning", "K8S_HOSTPATH_VOLUME", "hostPath volume exposes files from the node."))
        m = re.match(r"image\s*:\s*[\"']?([^\s\"'#]+)", s)
        if m and ("{{" not in m.group(1)):
            image = m.group(1)
            name_tag = image.split("/")[-1]
            if name_tag.endswith(":latest") or (":" not in name_tag and "@" not in image):
                out.append((i, "warning", "K8S_UNPINNED_IMAGE", f"Image {image} has no fixed tag or digest, so deployments are not reproducible."))
    return out


def check_compose(lines: List[str]) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].strip()
        if re.match(r"privileged\s*:\s*true\b", s):
            out.append((i, "error", "COMPOSE_PRIVILEGED", "Privileged service: full access to the host."))
        elif re.match(r"network_mode\s*:\s*[\"']?host\b", s):
            out.append((i, "warning", "COMPOSE_HOST_NETWORK", "network_mode: host removes network isolation."))
        elif "/var/run/docker.sock" in s:
            out.append((i, "error", "COMPOSE_DOCKER_SOCKET", "Mounting the Docker socket gives the container control of the host."))
    return out


def looks_like_compose(path: str, text: str) -> bool:
    name = path.replace("\\", "/").split("/")[-1].lower()
    return name.startswith(("docker-compose", "compose")) or bool(re.search(r"^services\s*:", text, re.M))


def check_terraform(lines: List[str]) -> List[Finding]:
    out: List[Finding] = []
    for i, line in enumerate(lines, 1):
        s = line.split("#", 1)[0].split("//", 1)[0].strip()
        if re.match(r"(cidr_blocks|ipv6_cidr_blocks|source_address_prefix)\s*=\s*\[?\s*\"(0\.0\.0\.0/0|::/0|\*)\"", s):
            out.append((i, "warning", "TF_OPEN_TO_WORLD", "Rule is open to the whole internet (0.0.0.0/0): restrict the source range."))
        elif re.match(r"acl\s*=\s*\"(public-read|public-read-write)\"", s):
            out.append((i, "error", "TF_PUBLIC_BUCKET", "Public bucket ACL exposes every object."))
        elif re.match(r"publicly_accessible\s*=\s*true\b", s):
            out.append((i, "error", "TF_PUBLIC_DATABASE", "Database is reachable from the internet."))
        elif re.match(r"(storage_encrypted|encrypted)\s*=\s*false\b", s):
            out.append((i, "warning", "TF_UNENCRYPTED_STORAGE", "Storage encryption is switched off."))
        elif re.match(r"(access_key|secret_key|password|token)\s*=\s*\"[^\"$]{4,}\"", s):
            out.append((i, "error", "TF_HARDCODED_CREDENTIAL", "Credential written into the Terraform file: use a variable or a secrets manager."))
    return out
