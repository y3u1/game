"""Check the submission inputs and the file-copy boundary without network access."""
import hashlib
import json
from pathlib import Path
import re
import shlex
import unittest

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE_TYPES = {".zip", ".tar", ".gz", ".tgz", ".evtx", ".pcap", ".pcapng", ".html", ".pdf", ".7z"}
PLAYBOOK_PAGE = re.compile(rb"https?://[^/\s\"']+/playbook/\d+", re.I)
REFERENCE_HOST_SHA256 = "583ca28bfe5da04c9cda43f0582534f033e2285267b489eaa89326d8b526f7ce"
HOST_TOKEN = re.compile(rb"(?:[a-z0-9-]+\.)+[a-z]{2,63}\b", re.I)
SPECIFIC_IOC = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[\w-]+\.(?:com|net|org|cn|top|io|ru)\b|\b[0-9a-f]{32,64}\b", re.I)


class CleanSubmission(unittest.TestCase):
    def test_no_raw_artifacts_or_playbook_routes(self):
        for file in ROOT.rglob("*"):
            if not file.is_file() or set(file.relative_to(ROOT).parts) & {".git", "__pycache__", ".pytest_cache"}:
                continue
            self.assertNotIn(file.suffix.lower(), ARCHIVE_TYPES, file)
            data = file.read_bytes()
            self.assertFalse(data.startswith((b"PK\x03\x04", b"\x1f\x8b\x08", b"7z\xbc\xaf")), file)
            if file.suffix in {".py", ".json", ".yml", ".yaml", ".md", ".txt"} or file.name == "Dockerfile":
                self.assertIsNone(PLAYBOOK_PAGE.search(data), file)
                hosts = {match.lower() for match in HOST_TOKEN.findall(data)}
                for host in hosts:
                    parts = host.split(b".")
                    fingerprint = hashlib.sha256(b".".join(parts[-2:])).hexdigest()
                    self.assertNotEqual(fingerprint, REFERENCE_HOST_SHA256, file)
            if file.suffix == ".json" and file.relative_to(ROOT).parts[0] in {"rules","data_kb"}:
                payload = json.loads(data)
                for entry in payload if isinstance(payload, list) else [payload]:
                    if isinstance(entry, dict):
                        self.assertFalse({"System","EventData"} <= entry.keys(),file)
                        self.assertFalse({"ts","id.orig_h","id.resp_h"} <= entry.keys(),file)

    def test_v26_detection_inputs_use_behavioral_primitives(self):
        bank = json.loads((ROOT / "rules/curated/behavioral_unified_rules.json").read_bytes())
        additions = [r for r in bank if 29 <= int(r["title"][1:3]) <= 40]
        self.assertEqual([r["title"][:3] for r in additions], [f"B{i}" for i in range(29, 41)])
        content = json.dumps(additions) + (ROOT / "data_kb/attack_technique_rules.json").read_text("utf8")
        self.assertIsNone(SPECIFIC_IOC.search(content))
        for name in ("muddywater", "dragonfly", "apt29", "uat4356", "playbook"):
            self.assertNotIn(name, content.lower())

    def test_docker_copies_only_production_inputs(self):
        permitted = {"requirements.txt", "third_party/zircolite", "/opt/venv",
                     "third_party/zircolite/config", "third_party/zircolite/templates",
                     "submission_agent", "data_kb", "rules/final_rules.json", "rules/community-sources",
                     "rules/curated/unified_rules.json", "rules/curated/behavioral_unified_rules.json",
                     "rules/curated/unified_fields.json", "rules/curated/sigma_high_precision.json"}
        for line in (ROOT / "Dockerfile").read_text("utf8").splitlines():
            words = shlex.split(line.strip(), comments=True) if line.lstrip().upper().startswith(("COPY ", "ADD ")) else []
            if words:
                self.assertEqual(words[0].upper(), "COPY")
                sources = [s for s in words[1:-1] if not s.startswith("--")]
                self.assertTrue(sources)
                self.assertFalse(set(sources) - permitted, line)
