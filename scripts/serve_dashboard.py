#!/usr/bin/env python3
"""Serve the local, read-only SOC dashboard using the bundled sample log."""

from __future__ import annotations

import argparse
import ipaddress
import json
import mimetypes
import re
from collections import Counter
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from beacon_detector import load, score_pairs

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "dashboard"
SAMPLE = ROOT / "tests" / "sample_conn.log"
STATIC = {"/": "index.html", "/style.css": "style.css", "/app.js": "app.js"}


def inventory() -> list[dict]:
    """Read display metadata from the committed detection files."""
    rules = []
    for path in sorted((ROOT / "rules" / "sigma").glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        title = re.search(r"^title:\s*(.+)$", text, re.M)
        tags = sorted(set(re.findall(r"attack\.(t\d{4}(?:\.\d{3})?)", text, re.I)))
        description = re.search(r"^description:[ \t]*(.*(?:\n[ \t]+[^\n]*)*)", text, re.M)
        rules.append(
            {
                "name": title.group(1).strip() if title else path.stem,
                "engine": "Sigma",
                "techniques": [tag.upper() for tag in tags],
                "file": path.relative_to(ROOT).as_posix(),
                "id": path.stem,
                "description": (
                    " ".join(description.group(1).lstrip("> ").split())
                    if description
                    else "Sigma detection rule."
                ),
                "source": text,
            }
        )
    path = ROOT / "rules" / "suricata" / "local.rules"
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip().startswith("alert "):
            continue
        title = re.search(r'msg:"([^"]+)"', line)
        technique = re.search(r"mitre_technique\s+(T\d{4}(?:\.\d{3})?)", line)
        sid = re.search(r"\bsid:(\d+)", line)
        rules.append(
            {
                "name": title.group(1) if title else "Suricata rule",
                "engine": "Suricata",
                "techniques": [technique.group(1)] if technique else [],
                "file": path.relative_to(ROOT).as_posix(),
                "sid": sid.group(1) if sid else "",
                "id": "suricata-" + (sid.group(1) if sid else str(len(rules))),
                "description": "Suricata network alert rule. Review its source and tuning notes before use.",
                "source": line.strip(),
            }
        )
    return rules


def analyze(threshold: float, min_conns: int, allow: set[str]) -> dict:
    conns = [c for c in load(SAMPLE) if c.dst not in allow]
    results = score_pairs(conns, min_conns)
    flagged = {(r.src, r.dst, r.dport) for r in results if r.score >= threshold}
    flows = []
    for result in results:
        row = asdict(result)
        row["flagged"] = (result.src, result.dst, result.dport) in flagged
        flows.append(row)
    start = min((c.ts for c in conns), default=0)
    end = max((c.ts for c in conns), default=start)
    width = max(end - start, 1) / 24
    bins = [{"other": 0, "flagged": 0} for _ in range(24)]
    for c in conns:
        index = min(23, int((c.ts - start) / width))
        key = "flagged" if (c.src, c.dst, c.dport) in flagged else "other"
        bins[index][key] += 1
    rules = inventory()
    return {
        "summary": {
            "connections": len(conns),
            "pairs": len({(c.src, c.dst, c.dport) for c in conns}),
            "eligible": len(results),
            "flagged": len(flagged),
            "rules": len(rules),
            "engines": dict(Counter(r["engine"] for r in rules)),
        },
        "flows": flows,
        "timeline": bins,
        "duration": round(end - start),
        "rules": rules,
    }


class Handler(BaseHTTPRequestHandler):
    def respond(self, status: int, data: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if url.path == "/api/dashboard":
            try:
                query = parse_qs(url.query, max_num_fields=5)
                threshold = float(query.get("threshold", ["0.8"])[0])
                minimum = int(query.get("min_conns", ["10"])[0])
                raw_allow = query.get("allow", [""])[0]
                allowed = {
                    str(ipaddress.ip_address(s.strip())) for s in raw_allow.split(",") if s.strip()
                }
                if not 0 <= threshold <= 1 or not 3 <= minimum <= 10000:
                    raise ValueError("Invalid threshold or minimum connection count")
            except ValueError as exc:
                self.respond(400, json.dumps({"error": str(exc)}).encode(), "application/json")
                return
            data = json.dumps(analyze(threshold, minimum, allowed)).encode()
            self.respond(200, data, "application/json")
        elif url.path in STATIC:
            path = ASSETS / STATIC[url.path]
            self.respond(200, path.read_bytes(), mimetypes.guess_type(path.name)[0] or "text/plain")
        else:
            self.respond(404, b"Not found", "text/plain")

    def log_message(self, format: str, *args) -> None:
        # Avoid recording query parameters such as allowlisted addresses.
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Handler) as server:
        print(f"SOC dashboard: http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
