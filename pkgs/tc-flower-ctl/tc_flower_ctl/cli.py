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


MIN_INTERVAL_SECONDS = 0.1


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

    For shared locks (readers), tolerates a missing or unreadable lock file
    (e.g. before apply has ever run) and opens read-only so unprivileged
    exporters work.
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
        except (FileNotFoundError, PermissionError):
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
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}")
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
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def parse_interval(raw: str) -> float:
    """Parse a systemd-like duration string ('15s', '1m', '500ms', '15') to seconds."""
    text = raw.strip()
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(ms|s|m|h)?", text)
    if not m:
        raise ValueError(f"invalid interval: {raw!r}")
    val = float(m.group(1))
    unit = m.group(2) or "s"
    scale = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}[unit]
    secs = val * scale
    if secs < MIN_INTERVAL_SECONDS:
        raise ValueError(
            f"interval must be at least {MIN_INTERVAL_SECONDS}s: {raw!r}"
        )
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


def _find_clsact(entries: list[dict[str, Any]]) -> tuple[int | None, int | None] | None:
    for entry in entries:
        if entry.get("kind") == "clsact":
            cur_in = entry.get("ingress_block")
            cur_out = entry.get("egress_block")
            return (
                int(cur_in) if cur_in is not None else None,
                int(cur_out) if cur_out is not None else None,
            )
    return None


def _build_clsact_add_args(
    iface: str, ingress: int | None, egress: int | None
) -> list[str]:
    add_args = ["qdisc", "add", "dev", iface]
    if ingress is not None:
        add_args += ["ingress_block", str(ingress)]
    if egress is not None:
        add_args += ["egress_block", str(egress)]
    add_args.append("clsact")
    return add_args


def _reconcile_qdiscs(
    runner: TcRunner,
    desired_ifaces: dict[str, dict[str, int | None]],
    prev_ifaces: list[str],
    managed_ifaces: set[str],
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

        existing = _find_clsact(entries)
        if existing is not None and existing == (desired_in, desired_out):
            managed_ifaces.add(iface)
            continue

        # Delete any existing clsact qdisc (ignore if absent), then attach exact blocks.
        runner.run(["qdisc", "del", "dev", iface, "clsact"])
        add_res = runner.run(_build_clsact_add_args(iface, desired_in, desired_out))
        if add_res.returncode != 0:
            # Best-effort rollback to previous clsact binding so interface is not left unattached.
            if existing is not None:
                runner.run(_build_clsact_add_args(iface, existing[0], existing[1]))
            raise RuntimeError(
                f"failed to attach clsact on {iface}: "
                f"{add_res.stderr.strip() or add_res.stdout.strip()}"
            )
        managed_ifaces.add(iface)

    # Detach clsact from interfaces that were previously managed and removed.
    for old_iface in sorted(set(prev_ifaces) - set(desired_ifaces)):
        runner.run(["qdisc", "del", "dev", old_iface, "clsact"])
        managed_ifaces.discard(old_iface)


def _rule_key(chain: int, pref: int) -> str:
    return f"{chain}:{pref}"


def _norm_proto(proto: Any) -> str:
    return str(proto or "").strip().lower()


def _parse_int(val: Any) -> int:
    if isinstance(val, int):
        return val
    return int(str(val), 0)


@dataclasses.dataclass(frozen=True)
class LiveSlot:
    handles: list[int]
    kinds: set[str]
    protocol: str


def _parse_live_filters(raw_json: str) -> dict[tuple[int, int], LiveSlot]:
    """Return {(chain, pref): LiveSlot} for all live filter instances in a block."""
    if not raw_json.strip():
        return {}
    parsed = json.loads(raw_json)
    if not isinstance(parsed, list):
        raise ValueError("expected JSON list from tc filter show")

    handles_map: dict[tuple[int, int], list[int]] = {}
    kinds_map: dict[tuple[int, int], set[str]] = {}
    proto_map: dict[tuple[int, int], str] = {}

    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        opts = entry.get("options") or {}
        if not isinstance(opts, dict) or "handle" not in opts:
            continue
        chain = _parse_int(entry.get("chain", 0))
        pref = _parse_int(entry["pref"])
        handle = _parse_int(opts["handle"])
        slot = (chain, pref)
        handles_map.setdefault(slot, []).append(handle)
        kinds_map.setdefault(slot, set()).add(str(entry.get("kind", "")))
        proto_map[slot] = _norm_proto(entry.get("protocol", ""))

    return {
        slot: LiveSlot(
            handles=handles_map[slot],
            kinds=kinds_map[slot],
            protocol=proto_map[slot],
        )
        for slot in handles_map
    }


def _flush_block(runner: TcRunner, block_id_str: str) -> None:
    """Delete filters across ALL chains in block_id_str (chain 0 first for goto refcounts)."""
    show_res = runner.run(["-j", "filter", "show", "block", block_id_str])
    chains: set[int] = {0}
    if show_res.returncode == 0 and show_res.stdout.strip():
        try:
            parsed = json.loads(show_res.stdout)
            if isinstance(parsed, list):
                for entry in parsed:
                    if isinstance(entry, dict) and "chain" in entry:
                        chains.add(_parse_int(entry["chain"]))
        except (json.JSONDecodeError, ValueError):
            pass

    for chain in sorted(chains):
        runner.run(["filter", "del", "block", block_id_str, "chain", str(chain)])


def _replace_tokens(tokens: list[str]) -> list[str] | None:
    """Convert ['filter', 'add', ...] tokens into ['filter', 'replace', ...]."""
    if len(tokens) >= 2 and tokens[0] == "filter" and tokens[1] == "add":
        return ["filter", "replace", *tokens[2:]]
    return None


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
        prev_ifaces: list[str] = list(prev_state.get("interfaces", []))
        prev_blocks: dict[str, dict[str, dict[str, Any]]] = prev_state.get("blocks", {})

        managed_ifaces: set[str] = set(prev_ifaces)
        # Preserve ALL previously tracked blocks (including ones about to be removed)
        # until each block is actually reconciled/flushed so partial failures stay truthful.
        new_blocks: dict[str, dict[str, dict[str, Any]]] = {
            bid: dict(rules) for bid, rules in prev_blocks.items()
        }
        for block_id_str in desired_blocks:
            new_blocks.setdefault(block_id_str, {})

        try:
            _reconcile_qdiscs(runner, desired_ifaces, prev_ifaces, managed_ifaces)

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

                # Seed block_state with EVERY live slot we previously knew about
                # (including to_update and obsolete_slots) so an early failure never
                # erases still-live rules from state.json.
                block_state: dict[str, dict[str, Any]] = {}
                for slot in live:
                    key = _rule_key(*slot)
                    if key in prev_rules:
                        block_state[key] = prev_rules[key]

                desired_by_slot: dict[tuple[int, int], dict[str, Any]] = {}
                for rule in block.get("rules", []):
                    slot = (int(rule.get("chain", 0)), int(rule["pref"]))
                    desired_by_slot[slot] = rule

                to_add: list[tuple[tuple[int, int], dict[str, Any]]] = []
                to_update: list[tuple[tuple[int, int], dict[str, Any]]] = []

                for slot, rule in desired_by_slot.items():
                    key = _rule_key(*slot)
                    expected_handle = int(rule.get("handle", 1))
                    live_slot = live.get(slot)
                    prev_entry = prev_rules.get(key)
                    if (
                        live_slot is not None
                        and live_slot.kinds == {"flower"}
                        and live_slot.handles == [expected_handle]
                        and live_slot.protocol == _norm_proto(rule.get("protocol"))
                        and prev_entry is not None
                        and prev_entry.get("tokens") == rule["tokens"]
                    ):
                        block_state[key] = prev_entry
                        counts["unchanged"] += 1
                    elif live_slot is None:
                        to_add.append((slot, rule))
                    else:
                        to_update.append((slot, rule))

                obsolete_slots = sorted(
                    set(live.keys()) - set(desired_by_slot.keys()),
                    key=lambda s: (s[0], s[1]),
                )

                # Step 1: add rules in empty slots, higher chains first so `goto chain N`
                # never points at an unpopulated chain.
                for slot, rule in sorted(to_add, key=lambda item: (-item[0][0], item[0][1])):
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

                # Step 2: update modified slots (higher chains first).
                # When protocol and flower handle match, use `tc filter replace` in-place
                # to avoid any del->add fail-open window; fall back to del+add only when
                # protocol/kind/handles differ.
                for slot, rule in sorted(
                    to_update, key=lambda item: (-item[0][0], item[0][1])
                ):
                    key = _rule_key(*slot)
                    chain, pref = slot
                    expected_handle = int(rule.get("handle", 1))
                    live_slot = live[slot]
                    prev_entry = prev_rules.get(key)

                    rep_tokens = _replace_tokens(rule["tokens"])
                    can_replace = (
                        rep_tokens is not None
                        and live_slot.kinds == {"flower"}
                        and live_slot.handles == [expected_handle]
                        and live_slot.protocol == _norm_proto(rule.get("protocol"))
                    )
                    if can_replace and rep_tokens is not None:
                        rep_res = runner.run(rep_tokens)
                        if rep_res.returncode != 0:
                            new_blocks[block_id_str] = block_state
                            raise RuntimeError(
                                f"failed to replace rule {rule.get('name')!r} "
                                f"(block {block_id_str}, chain {chain}, pref {pref}): "
                                f"{rep_res.stderr.strip() or rep_res.stdout.strip()}"
                            )
                        block_state[key] = {
                            "tokens": rule["tokens"],
                            "handle": expected_handle,
                        }
                        counts["updated"] += 1
                        continue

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
                            f"failed to delete old rule {rule.get('name')!r} "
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
                        "handle": expected_handle,
                    }
                    counts["updated"] += 1

                # Step 3: remove obsolete slots (chain 0 first so goto refs drop cleanly).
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

            # Flush ALL chains of any previously managed blocks removed from config.
            for old_block_id in sorted(
                set(prev_blocks.keys()) - set(desired_blocks.keys()), key=int
            ):
                _flush_block(runner, old_block_id)
                new_blocks.pop(old_block_id, None)
        finally:
            atomic_write_text(
                state_path,
                json.dumps(
                    {
                        "interfaces": sorted(managed_ifaces),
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
    """Flush all chains on configured/managed blocks and detach clsact qdiscs."""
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
            _flush_block(runner, block_id_str)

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


def _append_family(
    out: list[str],
    name: str,
    help_text: str,
    metric_type: str,
    lines: list[str],
    *,
    always_emit_header: bool = False,
) -> None:
    if not lines and not always_emit_header:
        return
    out.append(f"# HELP {name} {help_text}")
    out.append(f"# TYPE {name} {metric_type}")
    out.extend(lines)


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
    block_expected_lines: list[str] = []
    block_live_lines: list[str] = []
    errors: list[str] = []
    all_ok = True

    seen_rule_labels: set[str] = set()
    seen_info_labels: set[str] = set()

    with file_lock(lock_path, exclusive=False):
        for block_id_str, bmeta in sorted(blocks.items(), key=lambda kv: int(kv[0])):
            block_name = bmeta["name"]
            blbl = _fmt_labels({"block": block_name, "block_id": block_id_str})
            configured_rules = bmeta.get("rules", [])
            block_expected_lines.append(
                f"tc_flower_block_expected_rules{{{blbl}}} {len(configured_rules)}"
            )

            # Build (chain, pref) -> rule metadata lookup.
            rule_lookup: dict[tuple[int, int], dict[str, Any]] = {}
            for rule in configured_rules:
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

            # Keep only flower classifier instances with handles, counting handles per slot.
            slot_handle_counts: dict[tuple[int, int], int] = {}
            filter_entries: list[dict[str, Any]] = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if entry.get("kind") != "flower":
                    continue
                opts = entry.get("options") or {}
                if not isinstance(opts, dict) or "handle" not in opts:
                    continue
                slot = (
                    _parse_int(entry.get("chain", 0)),
                    _parse_int(entry.get("pref", 0)),
                )
                slot_handle_counts[slot] = slot_handle_counts.get(slot, 0) + 1
                filter_entries.append(entry)

            block_live_lines.append(
                f"tc_flower_block_live_rules{{{blbl}}} {len(filter_entries)}"
            )

            for entry in filter_entries:
                opts = entry.get("options") or {}
                chain_int = _parse_int(entry.get("chain", 0))
                pref_int = _parse_int(entry.get("pref", 0))
                handle = _parse_int(opts["handle"])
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

                # Compute final deduplicated rule_name BEFORE emitting info OR counters
                # so tc_flower_rule_info and rule counters ALWAYS share the exact same label.
                def _make_rule_lbl(candidate_name: str) -> str:
                    labels: dict[str, Any] = {
                        "block": block_name,
                        "block_id": block_id_str,
                        "chain": chain_str,
                    }
                    if include_pref_label:
                        labels["pref"] = pref_str
                    labels["protocol"] = proto
                    labels["rule"] = candidate_name
                    return _fmt_labels(labels)

                final_name = rule_name
                lbl = _make_rule_lbl(final_name)
                if lbl in seen_rule_labels:
                    final_name = f"{rule_name}-p{pref_str}-h{handle}"
                    lbl = _make_rule_lbl(final_name)
                    suffix = 2
                    while lbl in seen_rule_labels:
                        final_name = f"{rule_name}-p{pref_str}-h{handle}-{suffix}"
                        lbl = _make_rule_lbl(final_name)
                        suffix += 1
                seen_rule_labels.add(lbl)

                in_hw = 1 if opts.get("in_hw") else 0

                raw_actions = opts.get("actions") or []
                actions = sorted(
                    (a for a in raw_actions if isinstance(a, dict)),
                    key=lambda a: int(a.get("order", 0)),
                )
                first_stats = (actions[0].get("stats") or {}) if actions else {}
                pkts = int(first_stats.get("packets", 0))
                byt = int(first_stats.get("bytes", 0))
                # Drops and overlimits can happen at any stage in a multi-action pipeline
                # (e.g. police conform-exceed drop/pipe followed by drop/mirred).
                drops = sum(int((a.get("stats") or {}).get("drops", 0)) for a in actions)
                overlimits = sum(
                    int((a.get("stats") or {}).get("overlimits", 0)) for a in actions
                )

                info_lbl = _fmt_labels(
                    {
                        "block": block_name,
                        "block_id": block_id_str,
                        "chain": chain_str,
                        "pref": pref_str,
                        "protocol": proto,
                        "rule": final_name,
                    }
                )
                if info_lbl not in seen_info_labels:
                    seen_info_labels.add(info_lbl)
                    info_lines.append(f"tc_flower_rule_info{{{info_lbl}}} 1")

                packets_lines.append(f"tc_flower_rule_packets_total{{{lbl}}} {pkts}")
                bytes_lines.append(f"tc_flower_rule_bytes_total{{{lbl}}} {byt}")
                drops_lines.append(f"tc_flower_rule_drops_total{{{lbl}}} {drops}")
                overlimits_lines.append(
                    f"tc_flower_rule_overlimits_total{{{lbl}}} {overlimits}"
                )
                in_hw_lines.append(f"tc_flower_rule_in_hw{{{lbl}}} {in_hw}")

    ts = int(now())
    out: list[str] = []
    _append_family(
        out,
        "tc_flower_scrape_success",
        "Whether all configured tc flower blocks were scraped cleanly (1 or 0).",
        "gauge",
        [f"tc_flower_scrape_success {1 if all_ok else 0}"],
        always_emit_header=True,
    )
    _append_family(
        out,
        "tc_flower_scrape_timestamp_seconds",
        "Unix timestamp of the last tc flower metrics scrape attempt.",
        "gauge",
        [f"tc_flower_scrape_timestamp_seconds {ts}"],
        always_emit_header=True,
    )
    _append_family(
        out,
        "tc_flower_block_scrape_success",
        "Whether a specific tc flower block was scraped cleanly (1 or 0).",
        "gauge",
        block_ok_lines,
    )
    _append_family(
        out,
        "tc_flower_block_expected_rules",
        "Number of configured tc flower rules in this block.",
        "gauge",
        block_expected_lines,
    )
    _append_family(
        out,
        "tc_flower_block_live_rules",
        "Number of live tc flower rules currently installed in this block.",
        "gauge",
        block_live_lines,
    )
    _append_family(
        out,
        "tc_flower_rule_info",
        "Static metadata for a tc flower rule (always 1).",
        "gauge",
        info_lines,
    )
    _append_family(
        out,
        "tc_flower_rule_packets_total",
        "Packets matched by tc flower rule.",
        "counter",
        packets_lines,
    )
    _append_family(
        out,
        "tc_flower_rule_bytes_total",
        "Bytes matched by tc flower rule.",
        "counter",
        bytes_lines,
    )
    _append_family(
        out,
        "tc_flower_rule_drops_total",
        "Packets dropped by tc flower rule.",
        "counter",
        drops_lines,
    )
    _append_family(
        out,
        "tc_flower_rule_overlimits_total",
        "Packets exceeding tc flower policer limit.",
        "counter",
        overlimits_lines,
    )
    _append_family(
        out,
        "tc_flower_rule_in_hw",
        "Whether the tc flower rule is offloaded to hardware (1 or 0).",
        "gauge",
        in_hw_lines,
    )
    out.append("")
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
    monotonic: Callable[[], float] = time.monotonic,
) -> None:
    stop = stop_event or threading.Event()
    last_errors: list[str] | None = None
    last_write_error: str | None = None

    while not stop.is_set():
        next_tick = monotonic() + interval
        result = collect_metrics(
            config,
            state_dir=state_dir,
            runner=runner,
            include_pref_label=include_pref_label,
        )
        try:
            atomic_write_text(out_path, result.text)
            if last_write_error is not None:
                print(
                    f"tc-flower-metrics: recovered writing {out_path}",
                    file=sys.stderr,
                    flush=True,
                )
                last_write_error = None
        except OSError as exc:
            msg = str(exc)
            if msg != last_write_error:
                print(
                    f"tc-flower-metrics: failed to write {out_path}: {msg}",
                    file=sys.stderr,
                    flush=True,
                )
                last_write_error = msg

        if result.errors != last_errors:
            if result.errors:
                for err in result.errors:
                    print(
                        f"tc-flower-metrics: warning: {err}",
                        file=sys.stderr,
                        flush=True,
                    )
            elif last_errors:
                print(
                    "tc-flower-metrics: all blocks healthy again",
                    file=sys.stderr,
                    flush=True,
                )
            last_errors = list(result.errors)

        wait_for = max(0.0, next_tick - monotonic())
        stop.wait(wait_for)


def _normalize_listen_host(listen_address: str) -> tuple[str, int]:
    host = listen_address.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if ":" in host:
        return host, socket.AF_INET6
    return host, socket.AF_INET


def make_http_server(
    config: dict[str, Any],
    *,
    state_dir: pathlib.Path,
    listen_address: str,
    port: int,
    runner: TcRunner,
    include_pref_label: bool = False,
    request_timeout: float = 5.0,
    max_concurrent_scrapes: int = 4,
) -> http.server.ThreadingHTTPServer:
    scrape_sem = threading.BoundedSemaphore(max_concurrent_scrapes)

    class Handler(http.server.BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            self.connection.settimeout(request_timeout)

        def _send(
            self,
            status: int,
            content_type: str,
            body: bytes,
            *,
            head_only: bool = False,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _handle(self, *, head_only: bool) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                self._send(200, "text/plain; charset=utf-8", b"ok\n", head_only=head_only)
                return

            if path != "/metrics":
                self._send(
                    404, "text/plain; charset=utf-8", b"not found\n", head_only=head_only
                )
                return

            acquired = scrape_sem.acquire(timeout=request_timeout)
            if not acquired:
                self._send(
                    503,
                    "text/plain; charset=utf-8",
                    b"too many concurrent scrapes\n",
                    head_only=head_only,
                )
                return

            try:
                result = collect_metrics(
                    config,
                    state_dir=state_dir,
                    runner=runner,
                    include_pref_label=include_pref_label,
                )
                body = result.text.encode("utf-8")
                self._send(
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    body,
                    head_only=head_only,
                )
            except Exception as exc:  # noqa: BLE001
                print(
                    f"tc-flower-metrics: scrape error: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                self._send(
                    500,
                    "text/plain; charset=utf-8",
                    b"internal scrape error\n",
                    head_only=head_only,
                )
            finally:
                scrape_sem.release()

        def do_GET(self) -> None:  # noqa: N802
            self._handle(head_only=False)

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle(head_only=True)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Stay quiet on normal Prometheus scrapes; only errors go to stderr.
            return

    host, family = _normalize_listen_host(listen_address)

    class BoundedServer(http.server.ThreadingHTTPServer):
        address_family = family
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 16

    server = BoundedServer((host, port), Handler)
    server.timeout = 0.5
    return server


def _install_stop_signal_handlers(stop_event: threading.Event) -> None:
    def _handler(_signum: int, _frame: Any) -> None:
        stop_event.set()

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
            _install_stop_signal_handlers(stop_event)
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
            stop_event = threading.Event()
            _install_stop_signal_handlers(stop_event)
            server = make_http_server(
                config,
                state_dir=args.state_dir,
                listen_address=args.listen_address,
                port=args.port,
                runner=runner,
                include_pref_label=args.include_pref_label,
            )
            try:
                while not stop_event.is_set():
                    server.handle_request()
            finally:
                server.server_close()
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"tc-flower-ctl: error: {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
