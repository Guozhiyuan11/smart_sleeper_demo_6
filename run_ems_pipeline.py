"""Run the SMART Sleeper EMS pipeline end to end."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path
from typing import Any


def build_paths(input_json: str | Path, workdir: str | Path | None = None) -> dict[str, Path]:
    """Build the working paths for all pipeline stages."""

    input_path = Path(input_json).expanduser().resolve()
    if workdir is None:
        resolved_workdir = input_path.parent / f"{input_path.stem}_pipeline_output"
    else:
        resolved_workdir = Path(workdir).expanduser().resolve()

    return {
        "input_json": input_path,
        "workdir": resolved_workdir,
        "adapted_jsonl": resolved_workdir / f"{input_path.stem}.jsonl",
        "filter_records_jsonl": resolved_workdir / f"{input_path.stem}_filter_records.jsonl",
        "filtered_output_dir": resolved_workdir / "filtered_output",
        "cleaned_records_jsonl": resolved_workdir / "filtered_output" / "cleaned_records.jsonl",
        "quality_report_json": resolved_workdir / "filtered_output" / "quality_report.json",
    }


def run_step(step_name: str, command: list[str | Path], *, cwd: Path) -> None:
    """Run one pipeline step and stream its output."""

    printable_command = subprocess.list2cmdline([str(part) for part in command])
    print(f"\n{step_name}")
    print(f"$ {printable_command}")
    subprocess.run([str(part) for part in command], check=True, cwd=cwd)


def require_file(path: str | Path, description: str) -> Path:
    """Require that a file exists."""

    resolved_path = Path(path)
    if not resolved_path.is_file():
        raise FileNotFoundError(f"Expected {description} at {resolved_path}, but it was not found")
    return resolved_path


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_json", help="Path to the raw EMS JSON file")
    parser.add_argument("--workdir", help="Working directory for intermediate and final files")
    parser.add_argument(
        "--source-file-name",
        help="Original source filename passed through to db_writer.py",
    )
    parser.add_argument(
        "--skip-db",
        action="store_true",
        help="Skip the final database load step",
    )
    parser.add_argument(
        "--python-bin",
        default=sys.executable,
        help="Python executable to use for pipeline steps",
    )
    return parser.parse_args()


def main() -> int:
    """Run the EMS pipeline from raw input through optional DB load."""

    args = parse_args()
    paths = build_paths(args.input_json, args.workdir)
    script_dir = Path(__file__).resolve().parent

    require_file(paths["input_json"], "input EMS JSON file")
    require_file(script_dir / "ems_adapter.py", "ems_adapter.py")
    require_file(script_dir / "ems_to_filter_records.py", "ems_to_filter_records.py")
    require_file(script_dir / "filter_rules.py", "filter_rules.py")
    if not args.skip_db:
        require_file(script_dir / "db_writer.py", "db_writer.py")

    paths["workdir"].mkdir(parents=True, exist_ok=True)

    python_bin = Path(args.python_bin)
    source_file_name = args.source_file_name or paths["input_json"].name

    run_step(
        "Step A: EMS raw JSON -> adapter JSONL",
        [
            python_bin,
            script_dir / "ems_adapter.py",
            paths["input_json"],
            "-o",
            paths["adapted_jsonl"],
        ],
        cwd=script_dir,
    )

    run_step(
        "Step B: adapter JSONL -> filter-ready JSONL",
        [
            python_bin,
            script_dir / "ems_to_filter_records.py",
            paths["adapted_jsonl"],
            "-o",
            paths["filter_records_jsonl"],
        ],
        cwd=script_dir,
    )

    run_step(
        "Step C: filter-ready JSONL -> cleaned outputs",
        [
            python_bin,
            script_dir / "filter_rules.py",
            "--records",
            paths["filter_records_jsonl"],
            "--outdir",
            paths["filtered_output_dir"],
        ],
        cwd=script_dir,
    )

    require_file(paths["cleaned_records_jsonl"], "cleaned_records.jsonl")
    require_file(paths["quality_report_json"], "quality_report.json")

    db_load_performed = False
    if not args.skip_db:
        run_step(
            "Step D: cleaned outputs -> database",
            [
                python_bin,
                script_dir / "db_writer.py",
                "--cleaned-records",
                paths["cleaned_records_jsonl"],
                "--quality-report",
                paths["quality_report_json"],
                "--source-file-name",
                source_file_name,
            ],
            cwd=script_dir,
        )
        db_load_performed = True

    print("\nPipeline Summary")
    print(f"workdir: {paths['workdir']}")
    print(f"adapted_jsonl: {paths['adapted_jsonl']}")
    print(f"filter_records_jsonl: {paths['filter_records_jsonl']}")
    print(f"cleaned_records_jsonl: {paths['cleaned_records_jsonl']}")
    print(f"quality_report_json: {paths['quality_report_json']}")
    print(f"db_load_performed: {db_load_performed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
