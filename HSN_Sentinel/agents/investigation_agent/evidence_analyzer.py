"""Evidence analysis that only derives conclusions from supplied LogEvent data."""
from __future__ import annotations

from collections import Counter
from typing import Dict, Iterable, List, Sequence, Tuple

from core.shared_state import AttackType, IOC, IOCType, LogEvent, TimelineEntry, parse_timestamp

ATTACK_TECHNIQUES = {
    AttackType.BRUTE_FORCE: ("Credential Access", "T1110"),
    AttackType.PORT_SCAN: ("Discovery", "T1046"),
    AttackType.DOS: ("Impact", "T1498"),
    AttackType.DATA_EXFILTRATION: ("Exfiltration", "T1041"),
    AttackType.PRIVILEGE_ESCALATION: ("Privilege Escalation", "T1068"),
    AttackType.PHISHING: ("Initial Access", "T1566"),
}


def build_timeline(events: Sequence[LogEvent]) -> List[TimelineEntry]:
    """Build a chronological timeline with concise, observed event descriptions."""
    result = []
    for event in sorted(events, key=lambda e: (parse_timestamp(e.timestamp), e.event_id)):
        parts = [event.event_type.replace("_", " ")]
        if event.action:
            parts.append(f"action={event.action}")
        if event.status:
            parts.append(f"status={event.status}")
        if event.src_ip:
            parts.append(f"src_ip={event.src_ip}")
        if event.dst_ip:
            parts.append(f"dst_ip={event.dst_ip}")
        if event.user:
            parts.append(f"user={event.user}")
        if event.host:
            parts.append(f"host={event.host}")
        result.append(TimelineEntry(timestamp=event.timestamp, event_id=event.event_id,
                                    description="; ".join(parts)))
    return result


def extract_iocs(events: Sequence[LogEvent], watchlist_ips: Sequence[str] = ()) -> List[IOC]:
    """Extract observed IP/user/host indicators, preserving source context."""
    watchlist = set(watchlist_ips or ())
    found: Dict[Tuple[str, str], IOC] = {}
    for event in events:
        candidates = (
            (IOCType.IP, event.src_ip, "source IP"),
            (IOCType.IP, event.dst_ip, "destination IP"),
            (IOCType.USER, event.user, "user observed in event"),
            (IOCType.HOST, event.host, "host observed in event"),
        )
        for kind, value, context in candidates:
            if not value:
                continue
            key = (kind.value, str(value))
            if key in found:
                continue
            if kind == IOCType.IP and value in watchlist:
                context += "; configured investigation watchlist match"
            found[key] = IOC(ioc_type=kind, value=str(value), context=context)
    return [found[key] for key in sorted(found)]


def repeated_patterns(events: Sequence[LogEvent]) -> List[str]:
    """Describe repeated patterns only when at least two matching observations exist."""
    findings: List[str] = []
    src_counts = Counter(e.src_ip for e in events if e.src_ip)
    for ip, count in sorted(src_counts.items(), key=lambda item: (-item[1], item[0])):
        if count >= 2:
            findings.append(f"Repeated activity observed from source IP {ip} ({count} events).")
    failed = [e for e in events if (e.status or "").lower() == "failure"
              or "fail" in (e.event_type or "").lower()]
    if len(failed) >= 2:
        findings.append(f"{len(failed)} failed or failure-typed events were observed.")
    return findings


def infer_attack_sequence(events: Sequence[LogEvent]) -> List[str]:
    """Describe an observed sequence; avoid asserting steps absent from the evidence."""
    ordered = sorted(events, key=lambda e: (parse_timestamp(e.timestamp), e.event_id))
    sequence: List[str] = []
    failures = [e for e in ordered if (e.status or "").lower() == "failure"
                or "fail" in (e.event_type or "").lower()]
    successes = [e for e in ordered if (e.status or "").lower() == "success"
                 or "success" in (e.event_type or "").lower()]
    if failures:
        sequence.append(f"Observed {len(failures)} failed authentication event(s).")
    if successes:
        if failures and ordered.index(successes[0]) > ordered.index(failures[0]):
            sequence.append("A successful event was recorded after a failed authentication event.")
        else:
            sequence.append(f"Observed {len(successes)} successful event(s).")
    if not sequence and ordered:
        sequence.append("Suspicious event(s) were recorded; the available fields do not establish a more specific sequence.")
    return sequence


def attack_mapping(attack_type: AttackType):
    """Return a conservative MITRE mapping for supported, explicit detection classes."""
    return ATTACK_TECHNIQUES.get(attack_type)
