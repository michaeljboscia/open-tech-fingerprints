"""Tests for techprint data models."""

from techprint.models import (
    TechEvidence,
    DetectedTech,
    TechProfile,
    SiteTechProfile,
    ESSENTIAL_CATEGORIES,
)


def test_tech_evidence_defaults():
    """TechEvidence should initialize with empty defaults."""
    ev = TechEvidence()
    assert ev.html == ""
    assert ev.resource_urls == []
    assert ev.response_headers == {}
    assert ev.meta_tags == {}
    assert ev.js_globals == {}
    assert ev.cookies == {}
    assert ev.local_storage == {}
    assert ev.css_custom_properties == []
    assert ev.sw_registrations == []
    assert ev.dom_signatures == {}


def test_detected_tech_fields():
    """DetectedTech should hold all detection result fields."""
    dt = DetectedTech(
        name="jQuery",
        categories=["JavaScript libraries"],
        version="3.6.0",
        confidence=50,
        detected_via=["scriptSrc"],
        evidence=["jquery-3.6.0.min.js"],
    )
    assert dt.name == "jQuery"
    assert dt.version == "3.6.0"


def test_tech_profile_has_category():
    """TechProfile.has_category should check categories_present set."""
    tp = TechProfile(url="https://example.com", page_type="page")
    tp.categories_present = {"Analytics", "CMS"}
    assert tp.has_category("Analytics")
    assert not tp.has_category("Ecommerce")


def test_site_tech_profile_merge():
    """SiteTechProfile.merge_page should deduplicate by tech name and boost confidence."""
    site = SiteTechProfile(domain="example.com")

    page1 = TechProfile(url="https://example.com/", page_type="page")
    tech1 = DetectedTech(
        name="jQuery",
        categories=["JavaScript libraries"],
        version="3.6.0",
        confidence=50,
        detected_via=["scriptSrc"],
        evidence=["jquery.min.js"],
    )
    page1.technologies = [tech1]
    page1.categories_present = {"JavaScript libraries"}

    page2 = TechProfile(url="https://example.com/about", page_type="page")
    tech2 = DetectedTech(
        name="jQuery",
        categories=["JavaScript libraries"],
        version="3.6.0",
        confidence=50,
        detected_via=["html"],
        evidence=["<script>jQuery"],
    )
    page2.technologies = [tech2]
    page2.categories_present = {"JavaScript libraries"}

    site.merge_page(page1)
    site.merge_page(page2)

    assert len(site.all_technologies) == 1
    assert site.all_technologies["jQuery"].confidence == 60  # 50 + 10 boost


def test_essential_categories_structure():
    """ESSENTIAL_CATEGORIES should have required keys."""
    for cat_name, cat_def in ESSENTIAL_CATEGORIES.items():
        assert "description" in cat_def
        assert "known_techs" in cat_def
        assert isinstance(cat_def["known_techs"], list)
