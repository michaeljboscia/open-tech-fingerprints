"""techprint — detect technologies on websites using fingerprint matching.

Usage:
    from techprint import TechDetector, TechEvidence

    detector = TechDetector()
    evidence = TechEvidence(
        html='<link href="/wp-content/themes/flavor/style.css">',
        resource_urls=['https://code.jquery.com/jquery-3.6.0.min.js'],
    )
    techs = detector.detect(evidence=evidence)
    for t in techs:
        print(f'{t.name} (via {", ".join(t.detected_via)})')
"""

from .models import (
    TechEvidence,
    DetectedTech,
    TechProfile,
    SiteTechProfile,
    ESSENTIAL_CATEGORIES,
)
from .detector import TechDetector

__version__ = "0.1.0"

__all__ = [
    "TechDetector",
    "TechEvidence",
    "DetectedTech",
    "TechProfile",
    "SiteTechProfile",
    "ESSENTIAL_CATEGORIES",
]
