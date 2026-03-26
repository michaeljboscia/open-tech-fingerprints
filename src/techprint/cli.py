"""techprint CLI — detect technologies on any website."""

import argparse
import re
import sys
from pathlib import Path
from typing import Dict, List

from .detector import TechDetector
from .models import DetectedTech, SiteTechProfile


def get_version_string() -> str:
    """Build version string with fingerprint DB version."""
    fp_dir = Path(__file__).parent / "fingerprints"
    version_file = fp_dir / "VERSION"
    db_version = (
        version_file.read_text().strip() if version_file.exists() else "unknown"
    )

    import json

    prop_file = fp_dir / "proprietary.json"
    prop_version = "unknown"
    if prop_file.exists():
        prop_data = json.loads(prop_file.read_text())
        prop_version = prop_data.get("version", "unknown")

    return f"techprint 0.1.0 (fingerprints: wappalyzer@{db_version}, proprietary@{prop_version})"


def print_results(techs: List[DetectedTech], gaps: Dict):
    """Format and print detection results."""
    by_cat: Dict[str, List[DetectedTech]] = {}
    for t in sorted(techs, key=lambda x: x.name):
        for c in t.categories:
            by_cat.setdefault(c, []).append(t)

    print(f"\nDetected {len(techs)} technologies:\n")
    for cat in sorted(by_cat.keys()):
        print(f"  {cat}")
        for t in by_cat[cat]:
            via = ", ".join(t.detected_via)
            ver = f" v{t.version}" if t.version else ""
            print(f"    - {t.name}{ver} (via {via}, confidence {t.confidence}%)")
        print()

    print("=" * 60)
    print("ESSENTIAL ECOMMERCE TECH — GAP ANALYSIS")
    print("=" * 60)
    for cat_name, gap in gaps.items():
        status_icon = "[OK]" if gap["status"] == "covered" else "[--]"
        detected_names = (
            ", ".join(d["name"] for d in gap["detected"]) if gap["detected"] else "None"
        )
        print(f"\n  {status_icon} {cat_name}: {detected_names}")
        if gap["status"] == "gap":
            recs = ", ".join(gap["recommended"])
            print(f"       Recommended: {recs}")
    print()


def main():
    """CLI entrypoint for standalone tech detection."""
    parser = argparse.ArgumentParser(
        prog="techprint",
        description="Detect technologies on any website using fingerprint matching",
    )
    parser.add_argument(
        "url", nargs="?", help="URL to scan (e.g. https://www.example-store.com)"
    )
    parser.add_argument(
        "--fingerprints", help="Path to fingerprints directory", default=None
    )
    parser.add_argument("--version", action="store_true", help="Show version info")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args()

    if args.version:
        print(get_version_string())
        sys.exit(0)

    if not args.url:
        parser.print_help()
        sys.exit(1)

    try:
        import requests
    except ImportError:
        print("Error: requests package required for CLI mode.")
        print("Install with: pip install techprint")
        sys.exit(1)

    detector = TechDetector(fingerprint_dir=args.fingerprints)
    print(f"Loaded {len(detector.fingerprints)} technology fingerprints")
    print(f"Scanning {args.url}...")

    headers_req = {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    }
    try:
        resp = requests.get(args.url, headers=headers_req, timeout=30)
    except requests.RequestException as e:
        print(f"Error fetching {args.url}: {e}")
        sys.exit(1)

    html = resp.text

    all_urls = re.findall(r'(?:https?:)?//[^\s"\'<>]+', html)
    resource_urls = [f"https:{u}" if u.startswith("//") else u for u in all_urls]

    resp_headers = {k.lower(): v for k, v in resp.headers.items()}

    tech_profile = detector.detect_from_raw(
        url=args.url,
        html=html,
        resource_urls=resource_urls,
        response_headers=resp_headers,
    )

    site = SiteTechProfile(domain=args.url)
    site.merge_page(tech_profile)

    if args.json:
        import json

        output = site.to_dict()
        output["gaps"] = detector.detect_gaps(site)
        print(json.dumps(output, indent=2))
    else:
        gaps = detector.detect_gaps(site)
        print_results(tech_profile.technologies, gaps)


if __name__ == "__main__":
    main()
