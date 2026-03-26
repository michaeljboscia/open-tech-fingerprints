"""Data models for techprint technology detection."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set


@dataclass
class TechEvidence:
    """All evidence collected from a page for technology detection.

    Populate this from any source — HTTP response, headless browser,
    or static HTML file — then pass to TechDetector.detect().
    """

    html: str = ""
    resource_urls: List[str] = field(default_factory=list)
    response_headers: Dict[str, str] = field(default_factory=dict)
    meta_tags: Dict[str, str] = field(default_factory=dict)
    js_globals: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    local_storage: Dict[str, str] = field(default_factory=dict)
    css_custom_properties: List[str] = field(default_factory=list)
    sw_registrations: List[str] = field(default_factory=list)
    dom_signatures: Dict[str, bool] = field(default_factory=dict)


@dataclass
class DetectedTech:
    """A single detected technology."""

    name: str
    categories: List[str]
    version: Optional[str]
    confidence: int  # 0-100
    detected_via: List[str]
    evidence: List[str]


@dataclass
class TechProfile:
    """All technologies detected on a single page."""

    url: str
    page_type: str
    technologies: List[DetectedTech] = field(default_factory=list)
    categories_present: Set[str] = field(default_factory=set)

    def has_category(self, category: str) -> bool:
        return category in self.categories_present

    def get_by_category(self, category: str) -> List[DetectedTech]:
        return [t for t in self.technologies if category in t.categories]


@dataclass
class SiteTechProfile:
    """Aggregated tech detection across all pages."""

    domain: str
    page_profiles: List[TechProfile] = field(default_factory=list)
    all_technologies: Dict[str, DetectedTech] = field(default_factory=dict)
    all_categories: Set[str] = field(default_factory=set)

    def merge_page(self, page: TechProfile):
        """Merge a page's detections into the site-level profile."""
        self.page_profiles.append(page)
        for tech in page.technologies:
            if tech.name not in self.all_technologies:
                self.all_technologies[tech.name] = tech
            else:
                existing = self.all_technologies[tech.name]
                existing.confidence = min(100, existing.confidence + 10)
                existing.detected_via = list(
                    set(existing.detected_via + tech.detected_via)
                )
                existing.evidence = list(set(existing.evidence + tech.evidence))
        self.all_categories = set()
        for tech in self.all_technologies.values():
            self.all_categories.update(tech.categories)

    def get_by_category(self, category: str) -> List[DetectedTech]:
        return [t for t in self.all_technologies.values() if category in t.categories]

    def to_dict(self) -> Dict[str, Any]:
        """Serialize to dictionary."""
        return {
            "domain": self.domain,
            "technology_count": len(self.all_technologies),
            "category_count": len(self.all_categories),
            "technologies": {
                name: {
                    "categories": tech.categories,
                    "version": tech.version,
                    "confidence": tech.confidence,
                    "detected_via": tech.detected_via,
                    "pages_seen": sum(
                        1
                        for pp in self.page_profiles
                        if any(t.name == name for t in pp.technologies)
                    ),
                }
                for name, tech in self.all_technologies.items()
            },
            "categories": sorted(self.all_categories),
            "pages_scanned": len(self.page_profiles),
        }


# ============================================================================
# Essential ecommerce tech categories — for gap detection
# ============================================================================

ESSENTIAL_CATEGORIES = {
    "ESP": {
        "wappalyzer_categories": ["Marketing automation", "Email"],
        "description": "Email Service Provider",
        "known_techs": [
            "Klaviyo",
            "Listrak",
            "Dotdigital",
            "Bronto",
            "Mailchimp",
            "Omnisend",
            "Drip",
        ],
    },
    "Fraud Protection": {
        "wappalyzer_categories": [],
        "description": "Ecommerce fraud prevention",
        "known_techs": [
            "Signifyd",
            "Riskified",
            "NoFraud",
            "Kount",
            "Forter",
            "ClearSale",
        ],
    },
    "Site Search": {
        "wappalyzer_categories": ["Search engines"],
        "description": "Site search engine",
        "known_techs": [
            "Algolia",
            "Searchspring",
            "Klevu",
            "Constructor.io",
            "Bloomreach",
            "Coveo",
        ],
    },
    "BNPL": {
        "wappalyzer_categories": ["Buy now pay later"],
        "description": "Buy Now Pay Later",
        "known_techs": ["Affirm", "Klarna", "Afterpay", "Sezzle", "Zip"],
    },
    "Reviews / UGC": {
        "wappalyzer_categories": ["Reviews"],
        "description": "Product reviews and user-generated content",
        "known_techs": [
            "Yotpo",
            "Bazaarvoice",
            "PowerReviews",
            "TrustPilot",
            "Judge.me",
            "Stamped.io",
            "TurnTo",
        ],
    },
    "Tax Compliance": {
        "wappalyzer_categories": [],
        "description": "Automated tax calculation",
        "known_techs": ["Avalara", "Vertex", "TaxJar"],
    },
    "Shipping / Rate Optimization": {
        "wappalyzer_categories": ["Shipping carriers"],
        "description": "Shipping rate optimization and tracking",
        "known_techs": ["ShipperHQ", "ShipStation", "Narvar", "AfterShip", "EasyPost"],
    },
    "CDN / Image Optimization": {
        "wappalyzer_categories": ["CDN"],
        "description": "Content delivery network and image optimization",
        "known_techs": [
            "Fastly",
            "Cloudflare",
            "Cloudinary",
            "Akamai",
            "imgix",
            "KeyCDN",
        ],
    },
    "Personalization / Recs": {
        "wappalyzer_categories": ["Personalization"],
        "description": "Product recommendations and personalization",
        "known_techs": [
            "Nosto",
            "Dynamic Yield",
            "Klevu",
            "Monetate",
            "Rebuy",
            "Adobe Target",
        ],
    },
    "Analytics / Tag Management": {
        "wappalyzer_categories": ["Analytics", "Tag managers"],
        "description": "Analytics and tag management",
        "known_techs": [
            "Google Analytics",
            "Google Tag Manager",
            "Adobe Analytics",
            "Hotjar",
            "MouseFlow",
        ],
    },
    "Loyalty / Rewards": {
        "wappalyzer_categories": ["Loyalty & rewards"],
        "description": "Customer loyalty and rewards programs",
        "known_techs": ["Smile.io", "Yotpo Loyalty", "LoyaltyLion", "Zinrelo"],
    },
}
