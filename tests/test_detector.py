"""Tests for TechDetector matching engine."""

import pytest
from techprint.detector import TechDetector
from techprint.models import TechEvidence, SiteTechProfile, DetectedTech, TechProfile


@pytest.fixture
def detector():
    return TechDetector()


class TestFingerprintLoading:
    def test_loads_fingerprints(self, detector):
        assert len(detector.fingerprints) > 7000

    def test_loads_categories(self, detector):
        assert len(detector.categories) > 100


class TestScriptSrcDetection:
    def test_detects_jquery_from_script_url(self, detector):
        evidence = TechEvidence(
            resource_urls=["https://code.jquery.com/jquery-3.6.0.min.js"],
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "jQuery" in names
        jquery = next(t for t in techs if t.name == "jQuery")
        assert "scriptSrc" in jquery.detected_via

    def test_no_false_positive_on_clean_urls(self, detector):
        evidence = TechEvidence(
            resource_urls=["https://example.com/app.js"],
        )
        techs = detector.detect(evidence=evidence)
        assert len(techs) < 5


class TestHtmlDetection:
    def test_detects_wordpress_from_html(self, detector):
        evidence = TechEvidence(
            html='<link rel="stylesheet" href="/wp-content/themes/flavor/style.css">',
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "WordPress" in names

    def test_no_false_positive_on_empty_html(self, detector):
        evidence = TechEvidence(html="<html><body>Hello</body></html>")
        techs = detector.detect(evidence=evidence)
        assert len(techs) < 3


class TestHeaderDetection:
    def test_detects_nginx_from_server_header(self, detector):
        evidence = TechEvidence(
            response_headers={"server": "nginx/1.18.0"},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "Nginx" in names
        nginx = next(t for t in techs if t.name == "Nginx")
        assert "headers" in nginx.detected_via


class TestMetaDetection:
    def test_detects_wordpress_from_generator_meta(self, detector):
        evidence = TechEvidence(
            meta_tags={"generator": "WordPress 6.4"},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "WordPress" in names


class TestJsGlobalsDetection:
    def test_detects_react_from_js_global(self, detector):
        evidence = TechEvidence(
            js_globals={"React.version": "18.2.0"},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "React" in names
        react = next(t for t in techs if t.name == "React")
        assert "js" in react.detected_via


class TestCookieDetection:
    def test_detects_tech_from_cookie_name(self, detector):
        evidence = TechEvidence(
            cookies={"_shopify_y": "abc123"},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "Shopify" in names


class TestProprietaryDetection:
    def test_detects_klaviyo_from_localstorage(self, detector):
        evidence = TechEvidence(
            local_storage={"__kla_id": "user-123"},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "Klaviyo" in names

    def test_detects_tailwind_from_css_custom_property(self, detector):
        evidence = TechEvidence(
            css_custom_properties=["--tw-shadow", "--tw-ring-color"],
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "Tailwind CSS" in names

    def test_detects_yotpo_from_dom_signature(self, detector):
        evidence = TechEvidence(
            dom_signatures={"yotpo": True, "bazaarvoice": False},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "Yotpo" in names
        assert "Bazaarvoice" not in names

    def test_detects_onesignal_from_service_worker(self, detector):
        evidence = TechEvidence(
            sw_registrations=["/OneSignalSDKWorker.js"],
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "OneSignal" in names

    def test_detects_apollo_from_proprietary_js_global(self, detector):
        evidence = TechEvidence(
            js_globals={"__APOLLO_STATE__": "object"},
        )
        techs = detector.detect(evidence=evidence)
        names = [t.name for t in techs]
        assert "Apollo Client" in names


class TestDetectFromRaw:
    def test_detect_from_raw_returns_tech_profile(self, detector):
        tp = detector.detect_from_raw(
            url="https://example.com",
            html='<link href="/wp-content/themes/flavor/style.css">',
            resource_urls=["https://code.jquery.com/jquery-3.6.0.min.js"],
            response_headers={"server": "nginx"},
        )
        assert tp.url == "https://example.com"
        assert tp.page_type == "page"
        assert len(tp.technologies) > 0

    def test_detect_from_raw_custom_page_type(self, detector):
        tp = detector.detect_from_raw(
            url="https://example.com",
            html="<html></html>",
            resource_urls=[],
            page_type="homepage",
        )
        assert tp.page_type == "homepage"


class TestGapAnalysis:
    def test_detect_gaps_finds_missing_categories(self, detector):
        site = SiteTechProfile(domain="example.com")
        gaps = detector.detect_gaps(site)
        for cat_name, gap in gaps.items():
            assert gap["status"] == "gap"

    def test_detect_gaps_finds_covered_categories(self, detector):
        site = SiteTechProfile(domain="example.com")
        page = TechProfile(url="https://example.com", page_type="page")
        page.technologies = [
            DetectedTech(
                name="Klaviyo",
                categories=["Marketing automation", "Email"],
                version=None,
                confidence=50,
                detected_via=["scriptSrc"],
                evidence=["klaviyo.com"],
            )
        ]
        page.categories_present = {"Marketing automation", "Email"}
        site.merge_page(page)
        gaps = detector.detect_gaps(site)
        assert gaps["ESP"]["status"] == "covered"


class TestJsProbe:
    def test_build_js_probe_returns_valid_js(self, detector):
        js = detector.build_js_probe()
        assert js.startswith("() => {")
        assert "const result = {}" in js
        assert "return result;" in js

    def test_build_js_probe_includes_proprietary_globals(self, detector):
        js = detector.build_js_probe()
        assert "__APOLLO_STATE__" in js
        assert "__GATSBY" in js
