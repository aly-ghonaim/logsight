"""The threat-score figure must draw the same numbers the rules give (data dictionary section 8)."""
from logsight import figures
from logsight.rules import BOTH_RULES_BONUS, severity_band


def test_threat_score_curves_follow_the_rules():
    assert figures.r1_score(5) == 40                      # N failures: base only
    assert figures.r1_score(9) == 60                      # +5 per extra failure
    assert figures.r1_score(30) == 60                     # capped at +20
    assert figures.r2_score(1) == 30
    assert figures.r2_score(30) == 45                     # capped at +15
    assert severity_band(figures.r1_score(9) + BOTH_RULES_BONUS) == "critical"


def test_threat_score_figure_is_a_png(tmp_path):
    path = tmp_path / "score.png"
    figures.threat_score_figure(path)
    assert path.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
