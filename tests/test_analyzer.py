import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.analyzer import PhishingAnalyser

@pytest.fixture
def analyzer():
    return PhishingAnalyser.__new__(PhishingAnalyser)

def test_extract_entities(analyzer):
    text = "Content support@paypa1.com or visit https://www.paypa1.com/login now"
    entities = analyzer._extract_entities(text)
    assert "support@paypa1.com" in entities["emails"]
    assert "https://www.paypa1.com/login" in entities["urls"]

def test_extract_domains(analyzer):
    entities = {
        "emails": ["dining@zomato.com"],
        "urls": ["https://www.amazon.in/orders:443","http://192.168.1.5/login"],
    }
    domains = analyzer._extract_domains(entities)

    assert set(domains)=={"zomato.com","amazon.in","192.168.1.5"}

def test_heuristics_clean_email(analyzer):
    text = "Your booking refund of Rs 200 has been processed."
    domains = ["zomato.com"]

    score,red_flags = analyzer._run_heuristics(text,domains)

    assert score == 0
    assert red_flags ==[]

def test_heuristics_typosquatting(analyzer):
    text = "Please sign in to your account"
    domains = ["paypa1.com"]
    score, red_flags = analyzer._run_heuristics(text,domains)

    assert score>= 45
    assert any("typosquatting" in flag.lower() for flag in red_flags)

def test_heuristics_raw_ip_link(analyzer):
    text = "Click here to view your invoice"
    domains = ["192.168.1.10"]

    score, red_flags = analyzer._run_heuristics(text,domains)

    assert score>=40
    assert any("raw ip" in flag.lower() for flag in red_flags)

def test_heuristics_suspicious_tld(analyzer):
    text= "Verify your billing details"
    domains = ["secure -portal.xyz"]

    score, red_flags = analyzer._run_heuristics(text,domains)

    assert score >=25
    assert any("top-level domain" in flag.lower() for flag in red_flags)

def test_heuristics_urgency_cues(analyzer):
    text = "URGENT: Your account has been suspended. Verify your password within 24 hours."
    domains = []

    score, red_flags = analyzer._run_heuristics(text,domains)

    assert score>= 30
    assert any("high-urgency" in flag.lower() for flag in red_flags)
