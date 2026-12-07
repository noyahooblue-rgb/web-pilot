"""CLI for web-pilot: record, run, heal, diff, accept, chain, workbench (W-08)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from web_pilot.chain import run_chain
from web_pilot.credentials import CredentialProvider, LocalEncryptedCredentialStore
from web_pilot.engine import run
from web_pilot.flow import diff_flows, load_flow
from web_pilot.healer import accept_proposal, heal_flow
from web_pilot.llm import ModelConfig, ModelNotConfiguredError, OpenAICompatClient
from web_pilot.recorder import record_flow
from web_pilot.sanitize import sanitize_error
from web_pilot.workbench import save_run_record, validate_workbench_host

ConfirmHook = Callable[[str, str, str], bool]


def _parse_kv_pairs(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"expected key=value pair, got: {item}")
        k, v = item.split("=", 1)
        out[k.strip()] = v
    return out


def _load_creds(creds_path: str | None) -> CredentialProvider | None:
    if not creds_path:
        return None
    return LocalEncryptedCredentialStore(Path(creds_path))


def _build_model_config(args: argparse.Namespace) -> ModelConfig | None:
    base_url = getattr(args, "model_url", None)
    model = getattr(args, "model_name", None)
    if not base_url or not model:
        return None
    return ModelConfig(
        base_url=str(base_url),
        model=str(model),
        api_key=str(getattr(args, "api_key", "") or ""),
        send_screenshot=bool(getattr(args, "send_screenshot", False)),
    )


def _cmd_record(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    model_cfg = _build_model_config(args)
    creds = _load_creds(args.creds)
    inputs = _parse_kv_pairs(args.input)
    sites = list(args.site)
    client = OpenAICompatClient(model_cfg) if model_cfg is not None else None
    inputs_schema = {k: f"input:{k}" for k in inputs}
    res = record_flow(
        args.goal,
        flow_name=args.flow_name,
        start_url_expr=args.start_url,
        sites=sites,
        level=args.level,
        inputs_schema=inputs_schema,
        sample_inputs=inputs,
        workdir=Path(args.workdir),
        model_client=client,
        creds=creds,
        output_flow_path=Path(args.output),
        max_steps=args.max_steps,
        max_model_calls=args.max_model_calls,
        headless=not args.headed,
        confirm_hook=confirm_hook,
    )
    payload: dict[str, Any] = {
        "status": res.status,
        "reason": res.reason.value,
        "output_file": Path(args.output).name if res.flow_yaml_path else None,
        "model_calls": res.model_calls,
        "error": sanitize_error(res.error),
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if res.status in {"saved", "passed"} else 1


def _cmd_run(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    flow = load_flow(Path(args.flow))
    creds = _load_creds(args.creds)
    inputs = _parse_kv_pairs(args.input)
    res = run(
        flow,
        inputs,
        creds,
        Path(args.workdir),
        headless=not args.headed,
        storage_state_path=Path(args.storage_state) if args.storage_state else None,
        confirm_hook=confirm_hook,
    )
    if args.save_run_dir:
        run_id = args.run_id or f"run-{flow.name}"
        save_run_record(
            Path(args.save_run_dir),
            run_id=run_id,
            flow_name=flow.name,
            result=res,
            evidence_dir=Path(args.workdir) / "evidence",
        )
    payload: dict[str, Any] = {
        "status": res.status,
        "reason": res.reason.value,
        "failed_step_id": res.failed_step_id,
        "model_calls": res.model_calls,
        "outputs": res.outputs,
        "error": sanitize_error(res.error),
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if res.status == "passed" else 1


def _cmd_heal(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    _ = confirm_hook
    model_cfg = _build_model_config(args)
    creds = _load_creds(args.creds)
    inputs = _parse_kv_pairs(args.input)
    res = heal_flow(
        flow_path=Path(args.flow),
        inputs=inputs,
        creds=creds,
        model_config=model_cfg,
        workdir=Path(args.workdir),
        proposals_dir=Path(args.proposals_dir) if args.proposals_dir else None,
        headless=not args.headed,
        max_heal_attempts=args.max_attempts,
        max_model_calls=args.max_model_calls,
    )
    payload: dict[str, Any] = {
        "status": res.status,
        "reason": res.reason.value,
        "message": sanitize_error(res.message),
        "model_calls": res.model_calls,
        "proposal_id": res.proposal.proposal_id if res.proposal else None,
        "proposal_file": (
            Path(res.proposal.proposal_path).name
            if (res.proposal and res.proposal.proposal_path)
            else None
        ),
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if res.status in {"proposal_ready", "no_heal_needed", "feature_removed"} else 1


def _cmd_diff(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    _ = confirm_hook
    old_flow = load_flow(Path(args.old_flow))
    new_flow = load_flow(Path(args.new_flow))
    d = diff_flows(old_flow, new_flow)
    payload: dict[str, Any] = {
        "added": [c.step_id for c in d.added],
        "removed": [c.step_id for c in d.removed],
        "modified": [c.step_id for c in d.modified],
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0


def _cmd_accept(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    _ = confirm_hook
    new_flow, backup_path = accept_proposal(
        Path(args.proposal),
        Path(args.flow),
        archive_dir=Path(args.archive_dir) if args.archive_dir else None,
    )
    payload: dict[str, Any] = {
        "status": "accepted",
        "flow_name": new_flow.name,
        "version": new_flow.version,
        "backup_file": backup_path.name,
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0


def _cmd_chain(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    creds = _load_creds(args.creds)
    inputs = _parse_kv_pairs(args.input)
    res = run_chain(
        Path(args.chain),
        inputs=inputs,
        creds=creds,
        workdir=Path(args.workdir),
        headless=not args.headed,
        confirm_hook=confirm_hook,
    )
    payload: dict[str, Any] = {
        "status": res.status,
        "reason": res.reason.value,
        "failed_step_id": res.failed_step_id,
        "steps_completed": len(res.steps),
        "outputs": res.outputs,
        "error": sanitize_error(res.error),
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0 if res.status == "passed" else 1


def _cmd_workbench(args: argparse.Namespace, *, confirm_hook: ConfirmHook | None = None) -> int:
    _ = confirm_hook
    host = validate_workbench_host(args.host)
    import uvicorn

    from web_pilot.workbench import create_workbench_app

    app = create_workbench_app(
        flows_dir=Path(args.flows_dir),
        runs_dir=Path(args.runs_dir),
        proposals_dir=Path(args.proposals_dir),
        evidence_dir=Path(args.evidence_dir) if args.evidence_dir else None,
    )
    uvicorn.run(app, host=host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-pilot",
        description="Deterministic browser replay, recording, self-healing, and flow chain CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("record", help="Record a new flow with an OpenAI-compatible model.")
    p_rec.add_argument("--goal", required=True)
    p_rec.add_argument("--start-url", required=True)
    p_rec.add_argument("--site", action="append", required=True)
    p_rec.add_argument("--flow-name", required=True)
    p_rec.add_argument("--level", choices=["readonly", "write"], default="readonly")
    p_rec.add_argument("--output", required=True)
    p_rec.add_argument("--workdir", required=True)
    p_rec.add_argument("--model-url")
    p_rec.add_argument("--model-name")
    p_rec.add_argument("--api-key", default="")
    p_rec.add_argument("--send-screenshot", action="store_true")
    p_rec.add_argument("--creds")
    p_rec.add_argument("--input", action="append")
    p_rec.add_argument("--max-steps", type=int, default=20)
    p_rec.add_argument("--max-model-calls", type=int, default=20)
    p_rec.add_argument("--headed", action="store_true")
    p_rec.set_defaults(func=_cmd_record)

    p_run = sub.add_parser("run", help="Deterministically replay a validated flow YAML.")
    p_run.add_argument("--flow", required=True)
    p_run.add_argument("--workdir", required=True)
    p_run.add_argument("--input", action="append")
    p_run.add_argument("--creds")
    p_run.add_argument("--storage-state")
    p_run.add_argument("--save-run-dir")
    p_run.add_argument("--run-id")
    p_run.add_argument("--headed", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_heal = sub.add_parser("heal", help="Generate a pending self-heal proposal for a failed flow.")
    p_heal.add_argument("--flow", required=True)
    p_heal.add_argument("--workdir", required=True)
    p_heal.add_argument("--proposals-dir")
    p_heal.add_argument("--model-url")
    p_heal.add_argument("--model-name")
    p_heal.add_argument("--api-key", default="")
    p_heal.add_argument("--send-screenshot", action="store_true")
    p_heal.add_argument("--input", action="append")
    p_heal.add_argument("--creds")
    p_heal.add_argument("--max-attempts", type=int, default=2)
    p_heal.add_argument("--max-model-calls", type=int, default=4)
    p_heal.add_argument("--headed", action="store_true")
    p_heal.set_defaults(func=_cmd_heal)

    p_diff = sub.add_parser("diff", help="Diff two flow YAML files.")
    p_diff.add_argument("old_flow")
    p_diff.add_argument("new_flow")
    p_diff.set_defaults(func=_cmd_diff)

    p_acc = sub.add_parser("accept", help="Accept a pending heal proposal and bump version +1.")
    p_acc.add_argument("--proposal", required=True)
    p_acc.add_argument("--flow", required=True)
    p_acc.add_argument("--archive-dir")
    p_acc.set_defaults(func=_cmd_accept)

    p_chain = sub.add_parser("chain", help="Execute a sequential flow chain YAML.")
    p_chain.add_argument("--chain", required=True)
    p_chain.add_argument("--workdir", required=True)
    p_chain.add_argument("--input", action="append")
    p_chain.add_argument("--creds")
    p_chain.add_argument("--headed", action="store_true")
    p_chain.set_defaults(func=_cmd_chain)

    p_wb = sub.add_parser("workbench", help="Start the local Apple-style SSR workbench.")
    p_wb.add_argument("--flows-dir", required=True)
    p_wb.add_argument("--runs-dir", required=True)
    p_wb.add_argument("--proposals-dir", required=True)
    p_wb.add_argument("--evidence-dir")
    p_wb.add_argument("--host", default="127.0.0.1")
    p_wb.add_argument("--port", type=int, default=8765)
    p_wb.set_defaults(func=_cmd_workbench)

    return parser


def main(
    argv: list[str] | None = None,
    *,
    confirm_hook: ConfirmHook | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        fn = args.func
        return int(fn(args, confirm_hook=confirm_hook))
    except ModelNotConfiguredError as exc:
        print(json.dumps({"error": sanitize_error(str(exc))}, ensure_ascii=False), file=sys.stderr)
        return 2
    except Exception as exc:
        print(json.dumps({"error": sanitize_error(str(exc))}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
