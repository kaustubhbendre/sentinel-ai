"""
main.py
Entry point for Sentinel AI — Intelligent Device Diagnostic, Security & Repair Software.

Usage:
  python main.py           # Run real read-only device diagnostic scan in terminal
  python main.py --web     # Launch Sentinel AI web dashboard at http://127.0.0.1:8000
  python main.py --json    # Output scan report as JSON
  python main.py --legacy  # Run legacy simulated IT/Business demo loop
"""

import argparse
import json
import os
import sys

# Make project modules importable when run from any directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def run_device_scan(as_json: bool = False) -> int:
    from scanners import DeviceDiagnosticEngine

    engine = DeviceDiagnosticEngine()

    def on_progress(step: str, pct: int) -> None:
        if not as_json:
            print(f"  [{pct:3d}%] {step}")

    if not as_json:
        print("=" * 64)
        print("  SENTINEL AI -- Device Diagnostic & Security Scanner")
        print("  Privacy-First | Read-Only Scan | 3-Level Repair Triage")
        print("=" * 64)

    report = engine.run_scan(progress_callback=on_progress)

    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    d = report.device
    print("\n" + "-" * 64)
    print(f"  Scan ID        : {report.scan_id}")
    print(f"  Device Type    : {d.device_type.upper()} ({d.os_name} {d.os_version}, {d.architecture})")
    print(f"  Hardware       : {d.cpu_cores_logical} CPU cores | {d.ram_total_gb} GB RAM | {d.disk_free_gb}/{d.disk_total_gb} GB disk free")
    if d.has_battery and d.battery_percent is not None:
        state = "charging" if d.battery_plugged else "on battery"
        print(f"  Battery        : {d.battery_percent}% ({state})")
    print(f"  Health Score   : {report.health_score}/100 ({report.status.upper()})")
    print(f"  Security Score : {report.security_score}/100")
    print("-" * 64)
    print(f"  Findings       : {len(report.findings)} total")
    print(
        "  Severity       : "
        f"CRITICAL={report.summary_by_severity['critical']} | "
        f"HIGH={report.summary_by_severity['high']} | "
        f"MEDIUM={report.summary_by_severity['medium']} | "
        f"LOW={report.summary_by_severity['low']}"
    )
    print(
        "  Repair Levels  : "
        f"L1-Auto={report.summary_by_repair_level['level_1_auto']} | "
        f"L2-Approval={report.summary_by_repair_level['level_2_approval']} | "
        f"L3-Professional={report.summary_by_repair_level['level_3_professional']}"
    )

    if report.findings:
        print("\n  Detected Issues:")
        for idx, item in enumerate(report.findings, 1):
            print(f"   {idx}. [{item['severity'].upper()}] [{item['repair_level']}] {item['description']}")
            print(f"      -> {item['recommendation']}")
    else:
        print("\n  No issues detected. Your device looks healthy!")

    print("=" * 64)
    return 0


def run_web_dashboard(host: str = "127.0.0.1", port: int = 8000) -> int:
    import uvicorn

    print("=" * 64)
    print("  SENTINEL AI -- Web Dashboard Starting")
    print(f"  Open in browser: http://{host}:{port}")
    print("  Press Ctrl+C to stop.")
    print("=" * 64)
    uvicorn.run("api.server:app", host=host, port=port, log_level="info")
    return 0


def run_legacy_demo(cycles: int = 3) -> int:
    from orchestrator import Orchestrator

    print("=" * 64)
    print("  SENTINEL AI -- Legacy Simulated Multi-Agent Demo")
    print("=" * 64)
    orch = Orchestrator()
    results = orch.run_loop(cycles=cycles)
    for i, state in enumerate(results, 1):
        anomaly = state.get("anomaly")
        if anomaly:
            print(
                f"  Cycle {i}: [{anomaly['severity'].upper()}] "
                f"{anomaly['anomaly_type']} -> "
                f"{'ESCALATED' if state.get('escalate') else 'RESOLVED'} "
                f"| Found {len(state.get('anomalies', []))} total issue(s)"
            )
        else:
            print(f"  Cycle {i}: No anomalies detected.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel AI Device Diagnostic & Security Scanner")
    parser.add_argument("--web", action="store_true", help="Start the local FastAPI web dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface for --web (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port for --web (default: 8000)")
    parser.add_argument("--json", action="store_true", help="Output full scan report as JSON")
    parser.add_argument("--legacy", action="store_true", help="Run legacy simulated IT/Business demo loop")
    parser.add_argument("--cycles", type=int, default=3, help="Number of cycles for --legacy mode")
    args = parser.parse_args()

    if args.web:
        return run_web_dashboard(host=args.host, port=args.port)
    if args.legacy:
        return run_legacy_demo(cycles=max(1, args.cycles))
    return run_device_scan(as_json=args.json)


if __name__ == "__main__":
    raise SystemExit(main())
