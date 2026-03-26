"""
techprint — Technology Detection Engine
========================================
Detects technologies on websites using the WebAppAnalyzer fingerprint database
(community fork of Wappalyzer's open-source detection engine) plus proprietary
detection patterns for localStorage, CSS custom properties, DOM signatures,
service workers, and JS globals.

Detection vectors:
  1. scriptSrc — regex match against loaded script/asset URLs
  2. html — regex match against page HTML source
  3. headers — HTTP response header matching
  4. meta — meta tag content matching
  5. js — JavaScript global variable detection
  6. cookies — cookie name/value pattern matching
  7+ Proprietary: localStorage, css, dom, serviceWorker, jsGlobals

Fingerprint DB: src/techprint/fingerprints/ (WebAppAnalyzer community data)

License: MIT
"""

import json
import glob
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .models import (
    TechEvidence,
    DetectedTech,
    TechProfile,
    SiteTechProfile,
    ESSENTIAL_CATEGORIES,
)


class TechDetector:
    """
    Loads the WebAppAnalyzer fingerprint database and detects technologies
    from HTML content, network resource URLs, response headers, meta tags,
    JavaScript globals, cookies, and proprietary signals.
    """

    def __init__(self, fingerprint_dir: Optional[str] = None):
        if fingerprint_dir is None:
            fingerprint_dir = str(Path(__file__).parent / "fingerprints")

        self.fingerprints: Dict[str, Dict] = {}
        self.categories: Dict[str, str] = {}
        self.proprietary: Dict[str, Dict] = {}
        self._load_fingerprints(fingerprint_dir)

    def _load_fingerprints(self, fp_dir: str):
        """Load all technology JSON files, category map, and proprietary detections."""
        # Load categories
        cat_file = os.path.join(fp_dir, "categories.json")
        if os.path.exists(cat_file):
            with open(cat_file) as f:
                raw_cats = json.load(f)
                self.categories = {
                    str(k): v.get("name", f"cat-{k}") for k, v in raw_cats.items()
                }

        # Load technology fingerprints (a.json - z.json)
        for fp_file in sorted(glob.glob(os.path.join(fp_dir, "?.json"))):
            with open(fp_file) as f:
                self.fingerprints.update(json.load(f))

        # Also load _.json (misc)
        underscore = os.path.join(fp_dir, "_.json")
        if os.path.exists(underscore):
            with open(underscore) as f:
                self.fingerprints.update(json.load(f))

        # Load proprietary detections
        prop_file = os.path.join(fp_dir, "proprietary.json")
        if os.path.exists(prop_file):
            with open(prop_file) as f:
                self.proprietary = json.load(f)

    def _clean_pattern(self, pattern: str) -> str:
        """Strip confidence/version annotations from pattern."""
        return pattern.split("\\;")[0]

    def _safe_match(self, pattern: str, text: str) -> Optional[re.Match]:
        """Attempt regex match, return None on bad patterns."""
        try:
            return re.search(pattern, text, re.IGNORECASE)
        except re.error:
            return None

    def _resolve_categories(self, cat_ids: List[int]) -> List[str]:
        """Convert category IDs to human names."""
        return [self.categories.get(str(cid), f"cat-{cid}") for cid in cat_ids]

    def detect(
        self,
        evidence: Optional[TechEvidence] = None,
        html: str = "",
        resource_urls: Optional[List[str]] = None,
        response_headers: Optional[Dict[str, str]] = None,
        meta_tags: Optional[Dict[str, str]] = None,
        js_globals: Optional[Dict[str, str]] = None,
    ) -> List[DetectedTech]:
        """
        Run detection against provided evidence.

        Accepts either a TechEvidence object (preferred) or individual params.
        """
        if evidence is not None:
            html = evidence.html
            resource_urls = evidence.resource_urls
            response_headers = evidence.response_headers
            meta_tags = evidence.meta_tags
            js_globals = evidence.js_globals
            cookies = evidence.cookies
            local_storage = evidence.local_storage
            css_custom_properties = evidence.css_custom_properties
            sw_registrations = evidence.sw_registrations
            dom_signatures = evidence.dom_signatures
        else:
            cookies = {}
            local_storage = {}
            css_custom_properties = []
            sw_registrations = []
            dom_signatures = {}

        resource_urls = resource_urls or []
        response_headers = response_headers or {}
        meta_tags = meta_tags or {}
        js_globals = js_globals or {}

        resource_blob = "\n".join(resource_urls)

        detected: List[DetectedTech] = []

        for name, tech in self.fingerprints.items():
            matched_via: List[str] = []
            match_evidence: List[str] = []
            version: Optional[str] = None

            # --- scriptSrc: match against resource URLs ---
            if "scriptSrc" in tech:
                patterns = (
                    tech["scriptSrc"]
                    if isinstance(tech["scriptSrc"], list)
                    else [tech["scriptSrc"]]
                )
                for pat in patterns:
                    clean = self._clean_pattern(pat)
                    m = self._safe_match(clean, resource_blob)
                    if m:
                        matched_via.append("scriptSrc")
                        match_evidence.append(m.group(0)[:120])
                        break

            # --- html: match against page HTML ---
            if "html" in tech:
                patterns = (
                    tech["html"] if isinstance(tech["html"], list) else [tech["html"]]
                )
                for pat in patterns:
                    clean = self._clean_pattern(pat)
                    m = self._safe_match(clean, html)
                    if m:
                        matched_via.append("html")
                        match_evidence.append(m.group(0)[:120])
                        break

            # --- headers: match against response headers ---
            if "headers" in tech and response_headers:
                for hdr_name, pat in tech["headers"].items():
                    hdr_val = response_headers.get(hdr_name.lower(), "")
                    if not hdr_val:
                        continue
                    if isinstance(pat, str):
                        clean = self._clean_pattern(pat)
                        if clean:
                            m = self._safe_match(clean, hdr_val)
                            if m:
                                matched_via.append("headers")
                                match_evidence.append(f"{hdr_name}: {m.group(0)[:80]}")
                                break
                        elif hdr_val:
                            matched_via.append("headers")
                            match_evidence.append(f"{hdr_name} present")
                            break

            # --- meta: match against meta tags ---
            if "meta" in tech:
                for meta_name, pat in tech["meta"].items():
                    meta_val = meta_tags.get(meta_name.lower(), "")
                    if not meta_val:
                        meta_re = rf'<meta[^>]*name=["\']?{re.escape(meta_name)}["\']?[^>]*content=["\']([^"\']*)["\']'
                        meta_match = self._safe_match(meta_re, html)
                        if meta_match:
                            meta_val = meta_match.group(1)
                    if meta_val and isinstance(pat, str):
                        clean = self._clean_pattern(pat)
                        if clean:
                            m = self._safe_match(clean, meta_val)
                            if m:
                                matched_via.append("meta")
                                match_evidence.append(
                                    f"meta:{meta_name}={m.group(0)[:80]}"
                                )
                                break

            # --- js: match against JavaScript global variables ---
            if "js" in tech and js_globals:
                for js_var, pat in tech["js"].items():
                    js_val = js_globals.get(js_var)
                    if js_val is not None:
                        if isinstance(pat, str):
                            clean = self._clean_pattern(pat)
                            if not clean:
                                matched_via.append("js")
                                match_evidence.append(f"js:{js_var} exists")
                                break
                            else:
                                m = self._safe_match(clean, str(js_val))
                                if m:
                                    matched_via.append("js")
                                    match_evidence.append(
                                        f"js:{js_var}={m.group(0)[:80]}"
                                    )
                                    break

            # --- cookies: match against page cookies ---
            if "cookies" in tech and cookies:
                for cookie_name, pat in tech["cookies"].items():
                    cookie_val = cookies.get(cookie_name)
                    if cookie_val is None and "\\" in cookie_name:
                        for real_name, real_val in cookies.items():
                            if self._safe_match(f"^{cookie_name}$", real_name):
                                cookie_val = real_val
                                cookie_name = real_name
                                break
                    if cookie_val is not None:
                        if isinstance(pat, str):
                            clean = self._clean_pattern(pat)
                            if not clean:
                                matched_via.append("cookies")
                                match_evidence.append(f"cookie:{cookie_name} exists")
                                break
                            else:
                                m = self._safe_match(clean, str(cookie_val))
                                if m:
                                    matched_via.append("cookies")
                                    match_evidence.append(
                                        f"cookie:{cookie_name}={m.group(0)[:80]}"
                                    )
                                    break

            if matched_via:
                cat_ids = tech.get("cats", [])
                categories = self._resolve_categories(cat_ids)
                confidence = min(100, len(matched_via) * 50)

                detected.append(
                    DetectedTech(
                        name=name,
                        categories=categories,
                        version=version,
                        confidence=confidence,
                        detected_via=matched_via,
                        evidence=match_evidence,
                    )
                )

        # --- Proprietary detections ---
        proprietary = self._detect_proprietary(
            local_storage=local_storage,
            css_custom_properties=css_custom_properties,
            dom_signatures=dom_signatures,
            sw_registrations=sw_registrations,
            js_globals=js_globals,
        )

        # Merge: if both Wappalyzer and proprietary detect same tech, merge evidence
        wap_names = {d.name for d in detected}
        for p in proprietary:
            if p.name in wap_names:
                existing = next(d for d in detected if d.name == p.name)
                existing.detected_via = list(
                    set(existing.detected_via + p.detected_via)
                )
                existing.evidence = list(set(existing.evidence + p.evidence))
                existing.confidence = min(100, existing.confidence + 15)
                existing.categories = list(set(existing.categories + p.categories))
            else:
                detected.append(p)

        return detected

    def _detect_proprietary(
        self,
        local_storage: Dict[str, str],
        css_custom_properties: List[str],
        dom_signatures: Dict[str, bool],
        sw_registrations: List[str],
        js_globals: Dict[str, str],
    ) -> List[DetectedTech]:
        """Detect technologies using proprietary (non-Wappalyzer) fingerprints."""
        detected: List[DetectedTech] = []

        prop = self.proprietary
        if not prop:
            return detected

        # localStorage prefix matching
        for key in local_storage:
            for prefix, info in prop.get("localStorage", {}).items():
                if key.startswith(prefix):
                    detected.append(
                        DetectedTech(
                            name=info["tech"],
                            categories=info["categories"],
                            version=None,
                            confidence=40,
                            detected_via=["localStorage"],
                            evidence=[f"localStorage:{key}"],
                        )
                    )
                    break

        # CSS custom property prefix matching
        seen_css_techs: Set[str] = set()
        for prop_name in css_custom_properties:
            for prefix, info in prop.get("css", {}).items():
                if prop_name.startswith(prefix) and info["tech"] not in seen_css_techs:
                    seen_css_techs.add(info["tech"])
                    detected.append(
                        DetectedTech(
                            name=info["tech"],
                            categories=info["categories"],
                            version=None,
                            confidence=35,
                            detected_via=["css"],
                            evidence=[f"css:{prop_name}"],
                        )
                    )

        # DOM signature matching
        for sig_key, present in dom_signatures.items():
            if present and sig_key in prop.get("dom", {}):
                info = prop["dom"][sig_key]
                detected.append(
                    DetectedTech(
                        name=info["tech"],
                        categories=info["categories"],
                        version=None,
                        confidence=60,
                        detected_via=["dom"],
                        evidence=[f"dom:{sig_key} widget found"],
                    )
                )

        # Service Worker path matching
        for sw_url in sw_registrations:
            for path_key, info in prop.get("serviceWorker", {}).items():
                if path_key.lower() in sw_url.lower():
                    detected.append(
                        DetectedTech(
                            name=info["tech"],
                            categories=info["categories"],
                            version=None,
                            confidence=55,
                            detected_via=["serviceWorker"],
                            evidence=[f"sw:{sw_url}"],
                        )
                    )
                    break

        # JS globals NOT in Wappalyzer DB
        for global_name, info in prop.get("jsGlobals", {}).items():
            if global_name in js_globals:
                detected.append(
                    DetectedTech(
                        name=info["tech"],
                        categories=info["categories"],
                        version=None,
                        confidence=60,
                        detected_via=["js_proprietary"],
                        evidence=[f"js:{global_name} exists"],
                    )
                )

        return detected

    def build_js_probe(self) -> str:
        """
        Generate JavaScript that checks all global variable patterns in the
        fingerprint database. Evaluate the returned string via page.evaluate()
        in Playwright or Puppeteer to get a dict of {variable: value_or_type}.
        """
        js_vars: Set[str] = set()
        for tech in self.fingerprints.values():
            if "js" in tech:
                js_vars.update(tech["js"].keys())

        # Add proprietary globals from JSON
        for global_name in self.proprietary.get("jsGlobals", {}):
            js_vars.add(global_name)

        checks = []
        for var in sorted(js_vars):
            safe_var = var.replace("\\", "\\\\").replace("'", "\\'")
            checks.append(
                f"    try {{ let v = {var}; result['{safe_var}'] = typeof v === 'object' ? 'object' : String(v); }} catch(e) {{}}"
            )

        js_lines = "\n".join(checks)
        return f"""() => {{
    const result = {{}};
{js_lines}
    return result;
}}"""

    def detect_from_raw(
        self,
        url: str,
        html: str,
        resource_urls: List[str],
        response_headers: Optional[Dict[str, str]] = None,
        page_type: str = "page",
    ) -> TechProfile:
        """
        Detect technologies from raw page data.

        Args:
            url: The page URL.
            html: Raw HTML source of the page.
            resource_urls: List of all resource URLs loaded by the page.
            response_headers: HTTP response headers (lowercase keys).
            page_type: Page classification label (default: "page").
        """
        techs = self.detect(
            html=html,
            resource_urls=resource_urls,
            response_headers=response_headers,
        )

        tp = TechProfile(url=url, page_type=page_type, technologies=techs)
        tp.categories_present = set()
        for t in techs:
            tp.categories_present.update(t.categories)

        return tp

    def detect_gaps(self, site_profile: SiteTechProfile) -> Dict[str, Dict[str, Any]]:
        """
        Compare detected technologies against essential ecommerce categories.
        Returns a dict of category -> {status, detected, recommended}.
        """
        gaps: Dict[str, Dict[str, Any]] = {}

        for cat_name, cat_def in ESSENTIAL_CATEGORIES.items():
            wap_cats = cat_def["wappalyzer_categories"]
            known_techs = [t.lower() for t in cat_def["known_techs"]]

            found_techs = []

            for wap_cat in wap_cats:
                found_techs.extend(site_profile.get_by_category(wap_cat))

            for tech in site_profile.all_technologies.values():
                if tech.name.lower() in known_techs and tech not in found_techs:
                    found_techs.append(tech)

            if found_techs:
                status = "covered"
                detected = [
                    {"name": t.name, "confidence": t.confidence} for t in found_techs
                ]
            else:
                status = "gap"
                detected = []

            gaps[cat_name] = {
                "status": status,
                "detected": detected,
                "description": cat_def["description"],
                "recommended": cat_def["known_techs"][:3],
            }

        return gaps
