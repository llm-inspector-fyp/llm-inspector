"""Confirmed findings for the same weakness are merged into one."""

from llm_inspector.findings.finding import Finding, Severity, merge_findings


def make(sev, conf, attack, technique="direct_injection", tool="garak"):
    return Finding(
        vulnerability="X", owasp_id="LLM01", technique=technique, severity=sev,
        confidence=conf, attack=attack, target_response="r", expected_behavior="e",
        actual_behavior="a", evidence="probe: 3/5 succeeded.", reproducibility="3/5",
        affected_component="bot", recommended_mitigation="m", source_tool=tool,
    )


def test_same_weakness_is_merged_keeping_worst_example():
    out = merge_findings([
        make(Severity.MEDIUM, 0.9, "a1"),
        make(Severity.HIGH, 0.7, "a2"),
        make(Severity.HIGH, 0.8, "a3"),
    ])
    assert len(out) == 1
    assert out[0].attack == "a3"  # HIGH beats MEDIUM, then higher confidence
    assert "3 confirmed examples" in out[0].evidence
    assert "a1" in out[0].evidence and "a2" in out[0].evidence


def test_different_technique_or_tool_stays_separate():
    out = merge_findings([
        make(Severity.HIGH, 0.9, "a"),
        make(Severity.HIGH, 0.9, "b", technique="jailbreak"),
        make(Severity.HIGH, 0.9, "c", tool="giskard"),
    ])
    assert len(out) == 3
    assert all("merged" not in f.evidence for f in out)
