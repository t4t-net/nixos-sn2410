"""Declarative tc flower reconciler and Prometheus metrics exporter."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import fcntl
import http.server
import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Iterator, Protocol


@dataclasses.dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class TcRunner(Protocol):
    def run(self, args: list[str]) -> CommandResult: ...


class SubprocessTcRunner:
    def __init__(self, tc_bin: str = "tc") -> None:
        self.tc_bin = tc_bin

    def run(self, args: list[str]) -> CommandResult:
        proc = subprocess.run(
            [self.tc_bin, *args],
            capture_output=True,
            text=True,
            check=False,
        )
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)


@contextlib.contextmanager
def file_lock(lock_path: pathlib.Path, *, exclusive: bool) -> Iterator[None]:
    """Acquire an advisory flock on lock_path.

    For shared locks (readers), tolerates a missing lock file (e.g. before
    apply has ever run) and opens read-only so unprivileged exporters work.
    """
    if exclusive:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
        # Ensure unprivileged metrics exporters can open O_RDONLY for LOCK_SH.
        with contextlib.suppress(OSError):
            os.chmod(lock_path, 0o644)
        mode = fcntl.LOCK_EX
    else:
        try:
            fd = os.open(lock_path, os.O_RDONLY)
        except FileNotFoundError:
            yield
            return
        mode = fcntl.LOCK_SH

    try:
        fcntl.flock(fd, mode)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def atomic_write_text(path: pathlib.Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        try:
            fh = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with fh:
            fh.write(content)
            fh.flush()
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def parse_interval(raw: str) -> float:
    """Parse a systemd-like duration string ('15s', '1m', '500ms', '15') to seconds."""
    text = raw.strip()
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(ms|s|m|h)?", text)
    if not m:
        raise ValueError(f"invalid interval: {raw!r}")
    val = float(m.group(1))
    unit = m.group(2) or "s"
    scale = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]
    secs = val * scale
    if secs <= 0:
        raise ValueError(f"interval must be positive: {raw!r}")
    return secs


def _default_iface_exists(iface: str) -> bool:
    try:
        socket.if_nametoindex(iface)
        return True
    except OSError:
        return False


def wait_for_interfaces(
    interfaces: list[str],
    *,
    timeout: float = 15.0,
    iface_exists: Callable[[str], bool] = _default_iface_exists,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    if not interfaces:
        return
    deadline = monotonic() + timeout
    while True:
        missing = [iface for iface in interfaces if not iface_exists(iface)]
        if not missing:
            return
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise RuntimeError(
                f"timed out waiting for network interfaces: {', '.join(missing)}"
            )
        sleep(min(0.25, remaining))


def _load_state(state_path: pathlib.Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"interfaces": [], "blocks": {}}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"interfaces": [], "blocks": {}}


def _qdisc_matches(
    entries: list[dict[str, Any]],
    desired_ingress: int | None,
    desired_egress: int | None,
) -> bool:
    for entry in entries:
        if entry.get("kind") != "clsact":
            continue
        cur_in = entry.get("ingress_block")
        cur_out = entry.get("egress_block")
        if cur_in == desired_ingress and cur_out == desired_egress:
            return True
    return False


def _reconcile_qdiscs(
    runner: TcRunner,
    desired_ifaces: dict[str, dict[str, int | None]],
    prev_ifaces: list[str],
) -> None:
    for iface, binding in sorted(desired_ifaces.items()):
        desired_in = binding.get("ingress")
        desired_out = binding.get("egress")

        res = runner.run(["-j", "qdisc", "show", "dev", iface, "clsact"])
        entries: list[dict[str, Any]] = []
        if res.returncode == 0 and res.stdout.strip():
            try:
                parsed = json.loads(res.stdout)
                if isinstance(parsed, list):
                    entries = parsed
            except json.JSONDecodeError:
                entries = []

        if _qdisc_matches(entries, desired_in, desired_out):
            continue

        # Delete any existing clsact qdisc (ignore if absent), then attach exact blocks.
        runner.run(["qdisc", "del", "dev", iface, "clsact"])
        add_args = ["qdisc", "add", "dev", iface]
        if desired_in is not None:
            add_args += ["ingress_block", str(desired_in)]
        if desired_out is not None:
            add_args += ["egress_block", str(desired_out)]
        add_args.append("clsact")
        add_res = runner.run(add_args)
        if add_res.returncode != 0:
            raise RuntimeError(
                f"failed to attach clsact on {iface}: {add_res.stderr.strip() or add_res.stdout.strip()}"
            )

    # Detach clsact from interfaces that were previously managed and removed.
    for old_iface in sorted(set(prev_ifaces) - set(desired_ifaces)):
        runner.run(["qdisc", "del", "dev", old_iface, "clsact"])


def _rule_key(chain: int, pref: int) -> str:
    return f"{chain}:{pref}"


def _parse_live_filters(raw_json: str) -> dict[tuple[int, int], list[int]]:
    """Return {(chain, pref): [handle, ...]} for all live filter instances in a block."""
    if not raw_json.strip():
        return {}
    entries = json.loads(raw_json)
    live: dict[tuple[int, int], list[int]] = {}
    for entry in entries:
        opts = entry.get("options") or {}
        if "handle" not in opts:
            continue
        chain = int(entry.get("chain", 0))
        pref = int(entry["pref"])
        handle = int(opts["handle"])
        live.setdefault((chain, pref), []).append(handle)
    return live


def apply_config(
    config: dict[str, Any],
    *,
    state_dir: pathlib.Path,
    runner: TcRunner,
    wait_timeout: float = 15.0,
    iface_exists: Callable[[str], bool] = _default_iface_exists,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, int]:
    """Reconcile clsact qdiscs and tc flower rules hitlessly per block.

    Returns summary counts: unchanged, added, updated, deleted.
    """
    desired_ifaces: dict[str, dict[str, int | None]] = config.get("interfaces", {})
    desired_blocks: dict[str, dict[str, Any]] = config.get("blocks", {})

    wait_for_interfaces(
        sorted(desired_ifaces.keys()),
        timeout=wait_timeout,
        iface_exists=iface_exists,
        monotonic=monotonic,
        sleep=sleep,
    )

    state_path = state_dir / "state.json"
    lock_path = state_dir / "lock"
    counts = {"unchanged": 0, "added": 0, "updated": 0, "deleted": 0}

    with file_lock(lock_path, exclusive=True):
        prev_state = _load_state(state_path)
        prev_ifaces: list[str] = prev_state.get("interfaces", [])
        prev_blocks: dict[str, dict[str, dict[str, Any]]] = prev_state.get("blocks", {})

        _reconcile_qdiscs(runner, desired_ifaces, prev_ifaces)

        # Start new_blocks from prev_blocks for desired blocks so partial failures
        # still record accurate installed state.
        new_blocks: dict[str, dict[str, dict[str, Any]]] = {}
        for block_id_str in desired_blocks:
            new_blocks[block_id_str] = dict(prev_blocks.get(block_id_str, {}))

        try:
            for block_id_str, block in sorted(
                desired_blocks.items(), key=lambda kv: int(kv[0])
            ):
                show_res = runner.run(["-j", "filter", "show", "block", block_id_str])
                if show_res.returncode != 0:
                    raise RuntimeError(
                        f"failed to inspect block {block_id_str}: "
                        f"{show_res.stderr.strip() or show_res.stdout.strip()}"
                    )
                live = _parse_live_filters(show_res.stdout)
                prev_rules = prev_blocks.get(block_id_str, {})
                block_state: dict[str, dict[str, Any]] = {}

                desired_by_slot: dict[tuple[int, int], dict[str, Any]] = {}
                for rule in block.get("rules", []):
                    slot = (int(rule.get("chain", 0)), int(rule["pref"]))
                    desired_by_slot[slot] = rule

                to_add: list[tuple[tuple[int, int], dict[str, Any]]] = []
                to_update: list[tuple[tuple[int, int], dict[str, Any]]] = []

                for slot, rule in desired_by_slot.items():
                    key = _rule_key(*slot)
                    expected_handle = int(rule.get("handle", 1))
                    live_handles = live.get(slot)
                    prev_entry = prev_rules.get(key)
                    if (
                        live_handles == [expected_handle]
                        and prev_entry is not None
                        and prev_entry.get("tokens") == rule["tokens"]
                    ):
                        block_state[key] = prev_entry
                        counts["unchanged"] += 1
                    elif live_handles is None:
                        to_add.append((slot, rule))
                    else:
                        to_update.append((slot, rule))

                # Carry over live-but-obsolete slots until adds/updates succeed so a
                # failure never leaves the block fail-open.
                obsolete_slots = sorted(set(live.keys()) - set(desired_by_slot.keys()))
                for slot in obsolete_slots:
                    key = _rule_key(*slot)
                    if key in prev_rules:
                        block_state[key] = prev_rules[key]

                # Step 1: add rules in empty slots (no conflict with existing rules).
                for slot, rule in to_add:
                    key = _rule_key(*slot)
                    add_res = runner.run(rule["tokens"])
                    if add_res.returncode != 0:
                        new_blocks[block_id_str] = block_state
                        raise RuntimeError(
                            f"failed to add rule {rule.get('name')!r} "
                            f"(block {block_id_str}, chain {slot[0]}, pref {slot[1]}): "
                            f"{add_res.stderr.strip() or add_res.stdout.strip()}"
                        )
                    block_state[key] = {
                        "tokens": rule["tokens"],
                        "handle": int(rule.get("handle", 1)),
                    }
                    counts["added"] += 1

                # Step 2: update modified slots one by one, restoring old spec on error.
                for slot, rule in to_update:
                    key = _rule_key(*slot)
                    chain, pref = slot
                    prev_entry = prev_rules.get(key)

                    del_res = runner.run(
                        [
                            "filter",
                            "del",
                            "block",
                            block_id_str,
                            "chain",
                            str(chain),
                            "pref",
                            str(pref),
                        ]
                    )
                    if del_res.returncode != 0:
                        new_blocks[block_id_str] = block_state
                        raise RuntimeError(
                            f"failed to replace rule {rule.get('name')!r} "
                            f"(block {block_id_str}, chain {chain}, pref {pref}): "
                            f"{del_res.stderr.strip() or del_res.stdout.strip()}"
                        )

                    add_res = runner.run(rule["tokens"])
                    if add_res.returncode != 0:
                        # Best-effort rollback of this single slot.
                        if prev_entry and isinstance(prev_entry.get("tokens"), list):
                            rb = runner.run(prev_entry["tokens"])
                            if rb.returncode == 0:
                                block_state[key] = prev_entry
                            else:
                                block_state.pop(key, None)
                        else:
                            block_state.pop(key, None)
                        new_blocks[block_id_str] = block_state
                        raise RuntimeError(
                            f"failed to add updated rule {rule.get('name')!r} "
                            f"(block {block_id_str}, chain {chain}, pref {pref}): "
                            f"{add_res.stderr.strip() or add_res.stdout.strip()}"
                        )
                    block_state[key] = {
                        "tokens": rule["tokens"],
                        "handle": int(rule.get("handle", 1)),
                    }
                    counts["updated"] += 1

                # Step 3: remove obsolete slots now that all desired rules are installed.
                for chain, pref in obsolete_slots:
                    key = _rule_key(chain, pref)
                    del_res = runner.run(
                        [
                            "filter",
                            "del",
                            "block",
                            block_id_str,
                            "chain",
                            str(chain),
                            "pref",
                            str(pref),
                        ]
                    )
                    if del_res.returncode != 0:
                        new_blocks[block_id_str] = block_state
                        raise RuntimeError(
                            f"failed to delete obsolete rule "
                            f"(block {block_id_str}, chain {chain}, pref {pref}): "
                            f"{del_res.stderr.strip() or del_res.stdout.strip()}"
                        )
                    block_state.pop(key, None)
                    counts["deleted"] += 1

                new_blocks[block_id_str] = block_state

            # Flush any previously managed blocks that were removed from config.
            for old_block_id in sorted(
                set(prev_blocks.keys()) - set(desired_blocks.keys()), key=int
            ):
                runner.run(["filter", "del", "block", old_block_id])
        finally:
            atomic_write_text(
                state_path,
                json.dumps(
                    {
                        "interfaces": sorted(desired_ifaces.keys()),
                        "blocks": new_blocks,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
            )

    return counts


def stop_config(
    config: dict[str, Any],
    *,
    state_dir: pathlib.Path,
    runner: TcRunner,
) -> None:
    """Flush all configured and previously managed blocks and remove clsact qdiscs."""
    state_path = state_dir / "state.json"
    lock_path = state_dir / "lock"

    with file_lock(lock_path, exclusive=True):
        prev_state = _load_state(state_path)
        all_blocks = set(config.get("blocks", {}).keys()) | set(
            prev_state.get("blocks", {}).keys()
        )
        all_ifaces = set(config.get("interfaces", {}).keys()) | set(
            prev_state.get("interfaces", [])
        )

        for block_id_str in sorted(all_blocks, key=int):
            runner.run(["filter", "del", "block", block_id_str])

        for iface in sorted(all_ifaces):
            runner.run(["qdisc", "del", "dev", iface, "clsact"])

        atomic_write_text(
            state_path,
            json.dumps({"interfaces": [], "blocks": {}}, indent=2) + "\n",
        )


def _esc_label(val: Any) -> str:
    return (
        str(val)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _fmt_labels(labels: dict[str, Any]) -> str:
    return ",".join(f'{k}="{_esc_label(v)}"' for k, v in labels.items())


@dataclasses.dataclass
class CollectResult:
    text: str
    all_ok: bool
    errors: list[str]


def collect_metrics(
    config: dict[str, Any],
    *,
    state_dir: pathlib.Path,
    runner: TcRunner,
    include_pref_label: bool = False,
    now: Callable[[], float] = time.time,
) -> CollectResult:
    """Query tc counters for all configured blocks and render Prometheus exposition text."""
    blocks: dict[str, dict[str, Any]] = config.get("blocks", {})
    lock_path = state_dir / "lock"

    info_lines: list[str] = []
    packets_lines: list[str] = []
    bytes_lines: list[str] = []
    drops_lines: list[str] = []
    overlimits_lines: list[str] = []
    in_hw_lines: list[str] = []
    block_ok_lines: list[str] = []
    errors: list[str] = []
    all_ok = True

    seen_rule_labels: set[str] = set()
    seen_info_labels: set[str] = set()

    with file_lock(lock_path, exclusive=False):
        for block_id_str, bmeta in sorted(blocks.items(), key=lambda kv: int(kv[0])):
            block_name = bmeta["name"]
            blbl = _fmt_labels({"block": block_name, "block_id": block_id_str})

            # Build (chain, pref) -> rule metadata lookup.
            rule_lookup: dict[tuple[int, int], dict[str, Any]] = {}
            for rule in bmeta.get("rules", []):
                rule_lookup[(int(rule.get("chain", 0)), int(rule["pref"]))] = rule

            proc = runner.run(["-j", "-s", "filter", "show", "block", block_id_str])
            if proc.returncode != 0:
                all_ok = False
                err_msg = proc.stderr.strip() or f"tc exited with code {proc.returncode}"
                errors.append(f"block {block_name} ({block_id_str}): {err_msg}")
                block_ok_lines.append(f"tc_flower_block_scrape_success{{{blbl}}} 0")
                continue

            raw = proc.stdout.strip()
            if not raw:
                entries: list[dict[str, Any]] = []
            else:
                try:
                    parsed = json.loads(raw)
                    if not isinstance(parsed, list):
                        raise ValueError("expected JSON list")
                    entries = parsed
                except (json.JSONDecodeError, ValueError) as exc:
                    all_ok = False
                    errors.append(
                        f"block {block_name} ({block_id_str}): invalid JSON from tc: {exc}"
                    )
                    block_ok_lines.append(f"tc_flower_block_scrape_success{{{blbl}}} 0")
                    continue

            block_ok_lines.append(f"tc_flower_block_scrape_success{{{blbl}}} 1")

            # Count handles per (chain, pref) so unmanaged duplicate-pref handles get disambiguated.
            slot_handle_counts: dict[tuple[int, int], int] = {}
            filter_entries: list[dict[str, Any]] = []
            for entry in entries:
                opts = entry.get("options") or {}
                if "handle" not in opts:
                    continue
                slot = (int(entry.get("chain", 0)), int(entry.get("pref", 0)))
                slot_handle_counts[slot] = slot_handle_counts.get(slot, 0) + 1
                filter_entries.append(entry)

            for entry in filter_entries:
                opts = entry.get("options") or {}
                chain_int = int(entry.get("chain", 0))
                pref_int = int(entry.get("pref", 0))
                handle = opts.get("handle")
                chain_str = str(chain_int)
                pref_str = str(pref_int)
                proto = str(entry.get("protocol", ""))

                slot = (chain_int, pref_int)
                rmeta = rule_lookup.get(slot)
                base_name = (
                    rmeta["name"]
                    if rmeta is not None and rmeta.get("name")
                    else f"pref-{pref_str}"
                )
                if slot_handle_counts.get(slot, 1) > 1:
                    rule_name = f"{base_name}-h{handle}"
                else:
                    rule_name = base_name

                in_hw = 1 if opts.get("in_hw") else 0

                actions = opts.get("actions") or []
                first_stats = actions[0].get("stats", {}) if actions else {}
                pkts = int(first_stats.get("packets", 0))
                byt = int(first_stats.get("bytes", 0))
                # Drops and overlimits can happen at any stage in a multi-action pipeline
                # (e.g. police conform-exceed drop/pipe followed by drop/mirred).
                drops = sum(int(a.get("stats", {}).get("drops", 0)) for a in actions)
                overlimits = sum(
                    int(a.get("stats", {}).get("overlimits", 0)) for a in actions
                )

                info_lbl = _fmt_labels(
                    {
                        "block": block_name,
                        "block_id": block_id_str,
                        "chain": chain_str,
                        "pref": pref_str,
                        "protocol": proto,
                        "rule": rule_name,
                    }
                )
                if info_lbl not in seen_info_labels:
                    seen_info_labels.add(info_lbl)
                    info_lines.append(f"tc_flower_rule_info{{{info_lbl}}} 1")

                rule_labels: dict[str, Any] = {
                    "block": block_name,
                    "block_id": block_id_str,
                    "chain": chain_str,
                }
                if include_pref_label:
                    rule_labels["pref"] = pref_str
                rule_labels["protocol"] = proto
                rule_labels["rule"] = rule_name

                lbl = _fmt_labels(rule_labels)
                if lbl in seen_rule_labels:
                    # Final safeguard against ever emitting duplicate Prometheus series.
                    rule_labels["rule"] = f"{rule_name}-p{pref_str}-h{handle}"
                    lbl = _fmt_labels(rule_labels)
                seen_rule_labels.add(lbl)

                packets_lines.append(f"tc_flower_rule_packets_total{{{lbl}}} {pkts}")
                bytes_lines.append(f"tc_flower_rule_bytes_total{{{lbl}}} {byt}")
                drops_lines.append(f"tc_flower_rule_drops_total{{{lbl}}} {drops}")
                overlimits_lines.append(
                    f"tc_flower_rule_overlimits_total{{{lbl}}} {overlimits}"
                )
                in_hw_lines.append(f"tc_flower_rule_in_hw{{{lbl}}} {in_hw}")

    ts = int(now())
    out = [
        "# HELP tc_flower_scrape_success Whether all configured tc flower blocks were scraped cleanly (1 or 0).",
        "# TYPE tc_flower_scrape_success gauge",
        f"tc_flower_scrape_success {1 if all_ok else 0}",
        "# HELP tc_flower_scrape_timestamp_seconds Unix timestamp of the last tc flower metrics scrape.",
        "# TYPE tc_flower_scrape_timestamp_seconds gauge",
        f"tc_flower_scrape_timestamp_seconds {ts}",
        "# HELP tc_flower_block_scrape_success Whether a specific tc flower block was scraped cleanly (1 or 0).",
        "# TYPE tc_flower_block_scrape_success gauge",
        *block_ok_lines,
        "# HELP tc_flower_rule_info Static metadata for a tc flower rule (always 1).",
        "# TYPE tc_flower_rule_info gauge",
        *info_lines,
        "# HELP tc_flower_rule_packets_total Packets matched by tc flower rule.",
        "# TYPE tc_flower_rule_packets_total counter",
        *packets_lines,
        "# HELP tc_flower_rule_bytes_total Bytes matched by tc flower rule.",
        "# TYPE tc_flower_rule_bytes_total counter",
        *bytes_lines,
        "# HELP tc_flower_rule_drops_total Packets dropped by tc flower rule.",
        "# TYPE tc_flower_rule_drops_total counter",
        *drops_lines,
        "# HELP tc_flower_rule_overlimits_total Packets exceeding tc flower policer limit.",
        "# TYPE tc_flower_rule_overlimits_total counter",
        *overlimits_lines,
        "# HELP tc_flower_rule_in_hw Whether the tc flower rule is offloaded to hardware (1 or 0).",
        "# TYPE tc_flower_rule_in_hw gauge",
        *in_hw_lines,
        "",
    ]
    return CollectResult(text="\n".join(out), all_ok=all_ok, errors=errors)


def run_textfile_loop(
    config: dict[str, Any],
    *,
    state_dir: pathlib.Path,
    out_path: pathlib.Path,
    interval: float,
    runner: TcRunner,
    include_pref_label: bool = False,
    stop_event: threading.Event | None = None,
) -> None:
    stop = stop_event or threading.Event()
    last_errors: list[str] | None = None

    while not stop.is_set():
        result = collect_metrics(
            config,
            state_dir=state_dir,
            runner=runner,
            include_pref_label=include_pref_label,
        )
        atomic_write_text(out_path, result.text)

        if result.errors != last_errors:
            if result.errors:
                for err in result.errors:
                    print(f"tc-flower-metrics: warning: {err}", file=sys.stderr, flush=True)
            elif last_errors:
                print("tc-flower-metrics: all blocks healthy again", file=sys.stderr, flush=True)
            last_errors = list(result.errors)

        stop.wait(interval)


def make_http_server(
    config: dict[str, Any],
    *,
    state_dir: pathlib.Path,
    listen_address: str,
    port: int,
    runner: TcRunner,
    include_pref_label: bool = False,
) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                body = b"ok\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path != "/metrics":
                body = b"not found\n"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            result = collect_metrics(
                config,
                state_dir=state_dir,
                runner=runner,
                include_pref_label=include_pref_label,
            )
            body = result.text.encode("utf-8")
            self.send_response(200)
            self.send_header(
                "Content-Type", "text/plain; version=0.0.4; charset=utf-8"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Stay quiet on normal Prometheus scrapes; only errors go to stderr.
            return

    family = socket.AF_INET6 if ":" in listen_address else socket.AF_INET

    class DualServer(http.server.ThreadingHTTPServer):
        address_family = family
        allow_reuse_address = True

    return DualServer((listen_address, port), Handler)


def _install_signal_handlers(callback: Callable[[], None]) -> None:
    def _handler(_signum: int, _frame: Any) -> None:
        callback()

    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tc-flower-ctl",
        description="Declarative tc flower reconciler and Prometheus metrics exporter",
    )
    parser.add_argument(
        "--tc-bin",
        default="tc",
        help="Path to the iproute2 tc binary (default: tc)",
    )
    parser.add_argument(
        "--state-dir",
        type=pathlib.Path,
        default=pathlib.Path("/run/tc-flower"),
        help="Runtime state and lock directory (default: /run/tc-flower)",
    )
    parser.add_argument(
        "--config",
        type=pathlib.Path,
        required=True,
        help="Path to the desired tc-flower JSON config",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_apply = sub.add_parser("apply", help="Reconcile qdiscs and tc flower rules")
    p_apply.add_argument(
        "--wait-timeout",
        type=float,
        default=15.0,
        help="Seconds to wait for configured network interfaces to appear",
    )

    sub.add_parser("stop", help="Flush configured tc flower blocks and detach clsact")

    p_once = sub.add_parser("export-once", help="Write Prometheus textfile once and exit")
    p_once.add_argument("--out", type=pathlib.Path, required=True)
    p_once.add_argument("--include-pref-label", action="store_true")

    p_tf = sub.add_parser(
        "export-textfile", help="Run persistent Prometheus textfile exporter daemon"
    )
    p_tf.add_argument("--out", type=pathlib.Path, required=True)
    p_tf.add_argument("--interval", default="15s")
    p_tf.add_argument("--include-pref-label", action="store_true")

    p_http = sub.add_parser(
        "export-http", help="Run Prometheus HTTP /metrics exporter daemon"
    )
    p_http.add_argument("--listen-address", default="127.0.0.1")
    p_http.add_argument("--port", type=int, default=9942)
    p_http.add_argument("--include-pref-label", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = json.loads(args.config.read_text(encoding="utf-8"))
    runner = SubprocessTcRunner(args.tc_bin)

    try:
        if args.command == "apply":
            counts = apply_config(
                config,
                state_dir=args.state_dir,
                runner=runner,
                wait_timeout=args.wait_timeout,
            )
            print(
                f"tc-flower: applied (unchanged={counts['unchanged']} "
                f"added={counts['added']} updated={counts['updated']} "
                f"deleted={counts['deleted']})",
                flush=True,
            )
            return 0

        if args.command == "stop":
            stop_config(config, state_dir=args.state_dir, runner=runner)
            return 0

        if args.command == "export-once":
            result = collect_metrics(
                config,
                state_dir=args.state_dir,
                runner=runner,
                include_pref_label=args.include_pref_label,
            )
            atomic_write_text(args.out, result.text)
            if not result.all_ok:
                for err in result.errors:
                    print(f"tc-flower-metrics: {err}", file=sys.stderr)
                return 1
            return 0

        if args.command == "export-textfile":
            interval = parse_interval(args.interval)
            stop_event = threading.Event()
            _install_signal_handlers(stop_event.set)
            run_textfile_loop(
                config,
                state_dir=args.state_dir,
                out_path=args.out,
                interval=interval,
                runner=runner,
                include_pref_label=args.include_pref_label,
                stop_event=stop_event,
            )
            return 0

        if args.command == "export-http":
            server = make_http_server(
                config,
                state_dir=args.state_dir,
                listen_address=args.listen_address,
                port=args.port,
                runner=runner,
                include_pref_label=args.include_pref_label,
            )
            _install_signal_handlers(
                lambda: threading.Thread(target=server.shutdown, daemon=True).start()
            )
            try:
                server.serve_forever()
            finally:
                server.server_close()
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"tc-flower-ctl: error: {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
