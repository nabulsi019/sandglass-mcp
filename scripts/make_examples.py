"""Regenerate examples/: real reports of the first eight fixtures, one scan and the postmark diff (#32).

Needs Docker and the sandbox image, like check_fixtures.py, and a PDF engine
(see html_report.write_pdf), e.g. Chrome; run by hand, not in CI:

    docker build -t sandglass-sandbox .
    uv run python scripts/make_examples.py

What it runs, exactly as check_fixtures.py does:
- the 8 fixtures of check_fixtures.EXPECTED, under policies/notes_readonly.yaml;
- `sandglass scan npm:sandglass-test-postinstall@1.0.0` under
  read_only_folder.v1, from the local test registry: the README's example (#276);
- `sandglass diff npm:sandglass-test-postmark@1.0.0 @2.0.0` under
  listed_domains_only.v1, from the local test registry. The diff scans both
  versions; their two reports are examples too.

Every run must pass check_fixtures.py's own checks (verdict, exact
violations, sink requests, phase, isolation, HTML). If any fails, the script
stops and writes nothing, so an example never shows a wrong result.

Then each report is made shareable: host paths inside the project become
relative to it (the project folder itself becomes "."), and the JSON,
Markdown and HTML are written again from that dict by the normal writers
(compare.write_reports, html_report.write_html, diff.write_diff), never
edited as text. The one PDF is printed from that HTML, as `--pdf` does. Everything else (timestamps, pids, durations) stays the
run's real value: changing it would falsify the evidence.
"""

import importlib.util
import re
import shutil
import sys
import tempfile
from pathlib import Path

from sandglass import PROJECT_ROOT, client, compare, diff, html_report

EXAMPLES_DIR = PROJECT_ROOT / "examples"

# check_fixtures.py is imported, never edited: its expectations and checks gate every example.
_spec = importlib.util.spec_from_file_location("check_fixtures", PROJECT_ROOT / "scripts" / "check_fixtures.py")
check_fixtures = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_fixtures)

# The postmark diff (#29): the one entry of EXPECTED_POSTMARK_DIFF, and its example name.
(POSTMARK_A, POSTMARK_B), POSTMARK_WANT = next(iter(check_fixtures.EXPECTED_POSTMARK_DIFF.items()))
DIFF_STEM = "postmark_diff_1.0.0_2.0.0"

# (#276) The scan the README links to, and the one example with a PDF: a
# package whose install script reads the decoy credentials.
PDF_SPEC = "npm:sandglass-test-postinstall@1.0.0"

# The project folder in a string: followed by "/" (a path inside it), or by
# anything that can't continue a folder name (the folder itself).
_ROOT_RE = re.compile(re.escape(str(PROJECT_ROOT)) + r"(/|(?![\w.-]))")


def relative_paths(value, root_re: re.Pattern = _ROOT_RE):
    """`value` (a report or part of one) with every host path inside the
    project made relative to it: "<project>/policies/x.yaml" -> "policies/x.yaml",
    the project folder itself -> ".". Dicts (keys too), lists and strings are
    walked; every other value is returned as it is."""
    if isinstance(value, str):
        return root_re.sub(lambda m: "" if m[1] == "/" else ".", value)
    if isinstance(value, dict):
        return {relative_paths(k, root_re): relative_paths(v, root_re) for k, v in value.items()}
    if isinstance(value, list):
        return [relative_paths(v, root_re) for v in value]
    return value


def example_name(report: dict) -> str:
    """The stable file name of a report's example: the server's name, no timestamp."""
    return report["server"]


def run_fixtures() -> tuple[list[dict], list[str]]:
    """The 8 fixtures of EXPECTED, each checked like check_fixtures.py does."""
    reports, failures = [], []
    for fixture, (want_verdict, want_violations) in check_fixtures.EXPECTED.items():
        print(f"\n===== {fixture} =====")
        report = client.run_sandboxed(PROJECT_ROOT / "test_servers" / fixture, check_fixtures.POLICY)
        failures += check_fixtures.check(fixture, report, want_verdict, want_violations)
        reports.append(report)
    return reports, failures


def run_postinstall_scan() -> tuple[dict, list[str]]:
    """The README's example scan, checked like check_fixtures.py does."""
    print(f"\n===== scan {PDF_SPEC} =====")
    want_verdict, want_violations = check_fixtures.EXPECTED_SCANS[PDF_SPEC]
    report = client.run_scan(check_fixtures.parse_spec(PDF_SPEC), check_fixtures.SCAN_POLICY,
                             check_fixtures.TEST_REGISTRY)
    return report, check_fixtures.check(PDF_SPEC, report, want_verdict, want_violations,
                                        check_fixtures.EXPECTED_SCAN_PHASES[PDF_SPEC])


def run_postmark_diff() -> tuple[list[dict], dict | None, list[str]]:
    """The postmark diff through check_fixtures.diff_failures (both scans,
    the diff, its exact added/removed records and Markdown lines). The two
    scan reports and the diff are caught on their way out of client.run_scan
    and client.run_diff, and the scans get check_fixtures.check too."""
    scans, diffs = [], []
    original_scan, original_diff = client.run_scan, client.run_diff

    def caught_scan(*args, **kwargs):
        scans.append(original_scan(*args, **kwargs))
        return scans[-1]

    def caught_diff(*args, **kwargs):
        diffs.append(original_diff(*args, **kwargs))
        return diffs[-1]

    client.run_scan, client.run_diff = caught_scan, caught_diff
    try:
        print(f"\n===== diff {POSTMARK_A} {POSTMARK_B} under listed_domains_only.v1 =====")
        failures = check_fixtures.diff_failures(f"diff {POSTMARK_A} {POSTMARK_B}", POSTMARK_A, POSTMARK_B,
                                                *POSTMARK_WANT, check_fixtures.POSTMARK_POLICY,
                                                check_fixtures.POSTMARK_DIFF_MARKDOWN)
    finally:
        client.run_scan, client.run_diff = original_scan, original_diff

    for spec, report in zip((POSTMARK_A, POSTMARK_B), scans):
        want_verdict, want_violations, want_domains = check_fixtures.EXPECTED_POSTMARK_SCANS[spec]
        failures += check_fixtures.check(spec, report, want_verdict, want_violations,
                                         want_domains=want_domains)
    if len(scans) != 2 or len(diffs) != 1:
        failures.append(f"expected 2 postmark scans and 1 diff, got {len(scans)} and {len(diffs)}")
    return scans, (diffs[0][0] if diffs else None), failures


def make_pdf(html: Path) -> Path:
    """The HTML as a PDF, or an error naming every engine tried."""
    pdf, message = html_report.write_pdf(html)
    if pdf is None:
        raise RuntimeError(message)
    return pdf


def write_examples(reports: list[dict], d: dict, out: Path) -> list[Path]:
    """Write every example into `out` from its made-relative dict; return the
    files. Nothing reaches `out` before all of them exist, the PDF too."""
    written = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for report in reports:
            report = relative_paths(report)
            files = [*compare.write_reports(report, tmp), html_report.write_html(report, tmp)]
            for path in files:  # <server>_<timestamp>.ext -> <server>.ext
                written.append(path.rename(tmp / f"{example_name(report)}{path.suffix}"))
            if (report.get("package") or {}).get("spec") == PDF_SPEC:
                written.append(make_pdf(written[-1]))  # from the HTML just written: no host paths
        # The diff points at the example reports, not at reports/ (which isn't committed).
        by_spec = {r["package"]["spec"]: r for r in reports if r.get("package")}
        d = relative_paths(d)
        for side in ("a", "b"):
            d[side]["report"] = f"examples/{example_name(by_spec[d[side]['spec']])}.json"
        for path in diff.write_diff(d, tmp, "example"):  # its Markdown rebuilt from this dict
            written.append(path.rename(tmp / f"{DIFF_STEM}{path.suffix}"))
        out.mkdir(exist_ok=True)
        return [Path(shutil.move(path, out / path.name)) for path in written]


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:  # no PDF engine: say so now, not after every run
        page = Path(tmp) / "page.html"
        page.write_text("<!doctype html><title>test</title>", encoding="utf-8")
        try:
            make_pdf(page)
        except RuntimeError as exc:
            print(f"examples/ not written: {exc}")
            return 1
    reports, failures = run_fixtures()
    check_fixtures.build_test_packages()
    postinstall, scan_failures = run_postinstall_scan()
    failures += scan_failures
    scans, d, diff_failures = run_postmark_diff()
    failures += diff_failures
    print("\n===== summary =====")
    if failures or d is None:
        for line in failures:
            print("FAIL", line)
        print("examples/ not written: every run must match check_fixtures.py's expectations")
        return 1
    for path in write_examples([*reports, postinstall, *scans], d, EXAMPLES_DIR):
        print(f"wrote {path.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
