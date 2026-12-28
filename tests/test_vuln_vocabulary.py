"""Controlled vulnerability vocabulary, CWE-first classification, and rule-set versioning."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer import models
from wallfacer.collectors.code import CodeCollector
from wallfacer.models import ControlLayer, DataSourceConfig, NodeType, VulnType
from wallfacer.vulns import (
    classify_vuln_type,
    extract_cwes,
    normalize_vuln_type,
    vuln_type_from_cwes,
)


class NormalizationTests(unittest.TestCase):
    """The label to class mapping must be total, deterministic, and lossless."""

    def test_canonical_labels_map_to_themselves(self) -> None:
        for member in VulnType:
            self.assertEqual(normalize_vuln_type(member.value), member.value)

    def test_common_aliases_are_recognised(self) -> None:
        cases = {
            "RCE": VulnType.CODE_EXEC,
            "code execution": VulnType.CODE_EXEC,
            "sql injection": VulnType.SQLI,
            "SQL Injection": VulnType.SQLI,
            "command injection": VulnType.CMD_INJECTION,
            "Path Traversal": VulnType.PATH_TRAVERSAL,
            "directory traversal": VulnType.PATH_TRAVERSAL,
            "template injection": VulnType.SSTI,
            "open redirect": VulnType.OPEN_REDIRECT,
            "insecure deserialization": VulnType.DESERIALIZATION,
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(normalize_vuln_type(raw), expected.value)

    def test_unknown_labels_never_masquerade_as_a_class(self) -> None:
        for raw in ("", "   ", None, "hardcoded-hmac-key", "totally-unknown"):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_vuln_type(raw), VulnType.UNKNOWN.value)


class CweExtractionTests(unittest.TestCase):
    """CWE identifiers must be recovered from every shape Semgrep emits."""

    def test_extracts_from_int_list(self) -> None:
        self.assertEqual(extract_cwes({"cwe": [95, 89]}), ["CWE-95", "CWE-89"])

    def test_extracts_from_string_list(self) -> None:
        self.assertEqual(extract_cwes({"cwe": ["CWE-1336"]}), ["CWE-1336"])

    def test_extracts_from_semgrep_tags(self) -> None:
        tags = [
            "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code",
            "LOW CONFIDENCE",
            "OWASP-A03:2021 - Injection",
            "security",
        ]
        self.assertEqual(extract_cwes({"tags": tags}), ["CWE-95"])

    def test_extraction_is_deduplicated_and_ordered(self) -> None:
        self.assertEqual(
            extract_cwes({"cwe": [95], "tags": ["CWE-95: ...", "CWE-89: ..."]}),
            ["CWE-95", "CWE-89"],
        )

    def test_cwe_to_class_mapping(self) -> None:
        self.assertEqual(vuln_type_from_cwes(["CWE-95"]), VulnType.CODE_EXEC)
        self.assertEqual(vuln_type_from_cwes(["CWE-94"]), VulnType.CODE_EXEC)
        self.assertEqual(vuln_type_from_cwes(["CWE-470"]), VulnType.CODE_EXEC)
        self.assertEqual(vuln_type_from_cwes(["CWE-1336"]), VulnType.SSTI)
        self.assertEqual(vuln_type_from_cwes(["CWE-352"]), VulnType.CSRF)
        self.assertEqual(vuln_type_from_cwes(["CWE-295"]), VulnType.WEAK_CRYPTO)
        self.assertEqual(vuln_type_from_cwes(["CWE-326"]), VulnType.WEAK_CRYPTO)
        self.assertEqual(vuln_type_from_cwes(["CWE-328"]), VulnType.WEAK_CRYPTO)
        self.assertEqual(vuln_type_from_cwes(["CWE-183"]), VulnType.MISCONFIG)
        self.assertEqual(vuln_type_from_cwes(["CWE-942"]), VulnType.MISCONFIG)
        self.assertEqual(vuln_type_from_cwes(["CWE-798"]), VulnType.HARDCODED_SECRET)
        self.assertEqual(vuln_type_from_cwes(["CWE-548"]), None)

    def test_java_semgrep_rule_and_cwe_classification(self) -> None:
        cases = [
            (
                "java.lang.security.audit.unsafe-reflection.unsafe-reflection",
                ["CWE-470"],
                VulnType.CODE_EXEC,
            ),
            (
                "java.spring.security.unrestricted-request-mapping.unrestricted-request-mapping",
                ["CWE-352"],
                VulnType.CSRF,
            ),
            (
                "java.lang.security.audit.weak-ssl-context.weak-ssl-context",
                ["CWE-326"],
                VulnType.WEAK_CRYPTO,
            ),
            (
                "java.lang.security.audit.crypto.ssl.insecure-trust-manager.insecure-trust-manager",
                ["CWE-295"],
                VulnType.WEAK_CRYPTO,
            ),
            (
                "java.lang.security.audit.crypto.use-of-md5.use-of-md5",
                ["CWE-328"],
                VulnType.WEAK_CRYPTO,
            ),
            (
                "java.lang.security.audit.permissive-cors.permissive-cors",
                ["CWE-183"],
                VulnType.MISCONFIG,
            ),
            (
                "generic.secrets.security.detected-bcrypt-hash.detected-bcrypt-hash",
                ["CWE-798"],
                VulnType.HARDCODED_SECRET,
            ),
        ]
        for rule_id, cwes, expected in cases:
            with self.subTest(rule_id=rule_id):
                canonical, raw = classify_vuln_type(rule_id, "", cwes)
                self.assertEqual(canonical, expected.value)
                self.assertEqual(raw, rule_id)
                if expected != VulnType.HARDCODED_SECRET:
                    fallback, _ = classify_vuln_type(rule_id, "", [])
                    if rule_id != "java.spring.security.unrestricted-request-mapping.unrestricted-request-mapping":
                        self.assertEqual(fallback, expected.value)


class ClassificationTests(unittest.TestCase):
    """Classification order: CWE beats explicit label, explicit beats text heuristics."""

    def test_cwe_wins_over_rule_id_text(self) -> None:
        canonical, raw = classify_vuln_type(
            "python.lang.security.audit.dynamic-eval-detected",
            "Detected dynamic eval",
            ["CWE-95"],
        )
        self.assertEqual(canonical, VulnType.CODE_EXEC.value)
        self.assertEqual(raw, "python.lang.security.audit.dynamic-eval-detected")

    def test_cwe_wins_over_explicit_label(self) -> None:
        canonical, _ = classify_vuln_type(
            "some.rule", "msg", ["CWE-1336"], explicit="SQLi"
        )
        self.assertEqual(canonical, VulnType.SSTI.value)

    def test_explicit_label_wins_over_text_heuristics(self) -> None:
        canonical, _ = classify_vuln_type(
            "python.lang.security.audit.formatted-sql-query", "msg", [], explicit="SQLi"
        )
        self.assertEqual(canonical, VulnType.SQLI.value)

    def test_text_heuristics_are_the_last_resort(self) -> None:
        canonical, _ = classify_vuln_type(
            "python.lang.security.audit.subprocess-shell-true", "os.system()"
        )
        self.assertEqual(canonical, VulnType.CMD_INJECTION.value)

    def test_unclassifiable_rule_is_unknown_but_keeps_raw_label(self) -> None:
        canonical, raw = classify_vuln_type("rules.hardcoded-hmac-key", "hardcoded key")
        self.assertEqual(canonical, VulnType.UNKNOWN.value)
        self.assertEqual(raw, "rules.hardcoded-hmac-key")


class CollectorVocabularyTests(unittest.TestCase):
    """Collector output must carry canonical class, raw label, and rule-set version."""

    def _sarif(self, root: Path, rule_props: dict[str, object], result_props: dict[str, object]) -> None:
        sarif_dir = root / ".wallfacer" / "sarif"
        sarif_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Semgrep OSS",
                            "semanticVersion": "1.100.0",
                            "rules": [
                                {
                                    "id": "python.lang.security.audit.templates-injection",
                                    "properties": rule_props,
                                }
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "python.lang.security.audit.templates-injection",
                            "message": {"text": "Detected template injection"},
                            "properties": result_props,
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app.py"},
                                        "region": {"startLine": 7, "endLine": 7},
                                    }
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        (sarif_dir / "semgrep.sarif.json").write_text(json.dumps(payload), encoding="utf-8")

    def _collect(self, root: Path) -> list:
        config = DataSourceConfig(
            source_id="code",
            layer=ControlLayer.CODE,
            provider="semgrep-sarif",
            mode="offline_snapshot",
            location=str(root),
            options={"repo_paths": [str(root)]},
        )
        nodes, _ = CodeCollector().collect(config, project_id="p")
        return nodes

    def test_sarif_sink_uses_cwe_first_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._sarif(
                root,
                rule_props={"tags": ["CWE-1336: Improper Neutralization of Special Elements"]},
                result_props={},
            )
            sinks = [n for n in self._collect(root) if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1)
            sink = sinks[0]
            self.assertEqual(sink.attributes["vuln_type"], VulnType.SSTI.value)
            self.assertEqual(
                sink.attributes["vuln_type_raw"],
                "python.lang.security.audit.templates-injection",
            )
            self.assertEqual(sink.attributes["cwe"], ["CWE-1336"])
            self.assertEqual(sink.attributes["ruleset"], "Semgrep OSS")
            self.assertEqual(sink.attributes["ruleset_version"], "1.100.0")

    def test_sarif_sink_without_cwe_falls_back_to_rule_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._sarif(
                root,
                rule_props={},
                result_props={},
            )
            sinks = [n for n in self._collect(root) if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(sinks[0].attributes["vuln_type"], VulnType.SSTI.value)

    def test_sarif_driver_identity_is_recorded_on_the_sink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sarif_dir = root / ".wallfacer" / "sarif"
            sarif_dir.mkdir(parents=True)
            (sarif_dir / "semgrep.sarif.json").write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "name": "Semgrep OSS",
                                        "semanticVersion": "1.188.0",
                                        "rules": [
                                            {
                                                "id": "python.lang.security.audit.subprocess-shell-true",
                                                "properties": {"tags": ["CWE-78: OS Command Injection"]},
                                            }
                                        ],
                                    }
                                },
                                "results": [
                                    {
                                        "ruleId": "python.lang.security.audit.subprocess-shell-true",
                                        "message": {"text": "subprocess with shell=True"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app.py"},
                                                    "region": {"startLine": 5},
                                                }
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            config = DataSourceConfig(
                source_id="code",
                layer=ControlLayer.CODE,
                provider="semgrep-sarif",
                mode="offline_snapshot",
                location=str(root),
                options={"repo_paths": [str(root)]},
            )
            nodes, _ = CodeCollector().collect(config, project_id="p")
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1)
            self.assertEqual(sinks[0].attributes["vuln_type"], VulnType.CMD_INJECTION.value)
            self.assertEqual(sinks[0].attributes["ruleset"], "Semgrep OSS")
            self.assertEqual(sinks[0].attributes["ruleset_version"], "1.188.0")


class VulnCweMappingTests(unittest.TestCase):
    """CWE identifier mapping into the controlled vulnerability vocabulary."""

    def test_vuln_type_from_cwes_maps_cwe_89_to_sqli(self) -> None:
        self.assertEqual(vuln_type_from_cwes(["cwe-89"]), models.VulnType.SQLI)


if __name__ == "__main__":
    unittest.main()
