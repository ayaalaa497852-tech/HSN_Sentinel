"""Evidence-based event correlation helpers for Sentinel AI.

Correlation is limited to fields present in LogEvent and the configured time window.
No network lookups or external IOC enrichment are performed.
"""
from __future__ import annotations

from datetime import datetime
from typing import Iterable, List, Sequence, Set

from core.shared_state import LogEvent, parse_timestamp


def timestamp_of(event: LogEvent) -> datetime:
    return parse_timestamp(event.timestamp)


def correlate_events(
    seed_events: Sequence[LogEvent],
    all_events: Sequence[LogEvent],
    window_seconds: int,
    max_related_events: int,
) -> List[LogEvent]:
    """Return seed events plus nearby events sharing an observed identifier.

    Matching identifiers: src_ip, dst_ip, user, host. The time window is
    measured against the nearest seed event. Seed events are always retained,
    even if their count exceeds the configured cap.
    """
    if not seed_events:
        return []

    seeds = list({event.event_id: event for event in seed_events}.values())
    seed_ids = {event.event_id for event in seeds}
    def identifiers(event: LogEvent) -> Set[tuple[str, str]]:
        return {
            (key, str(value).strip())
            for key in ("src_ip", "dst_ip", "user", "host")
            if (value := getattr(event, key, None)) is not None and str(value).strip()
        }

    seed_identifiers = [(identifiers(seed), timestamp_of(seed)) for seed in seeds]

    candidates = []
    for event in all_events:
        if event.event_id in seed_ids:
            continue
        event_ids = identifiers(event)
        ts = timestamp_of(event)
        # The identifier match and time-window check must refer to the SAME seed.
        # Otherwise an event could match seed A's IP but incorrectly use seed B's timestamp.
        matching_distances = [
            abs((ts - seed_ts).total_seconds())
            for seed_ids_for_event, seed_ts in seed_identifiers
            if event_ids.intersection(seed_ids_for_event)
        ]
        if not matching_distances:
            continue
        distance = min(matching_distances)
        if distance <= window_seconds:
            candidates.append((distance, ts, event.event_id, event))

    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    capacity = max(0, int(max_related_events) - len(seeds))
    selected = seeds + [item[3] for item in candidates[:capacity]]
    selected.sort(key=lambda event: (timestamp_of(event), event.event_id))
    return selected


def group_related_events(events: Sequence[LogEvent], window_seconds: int) -> List[List[LogEvent]]:
    """Group events sharing a source IP within a rolling time window.

    This helper is useful for investigation summaries and repeat-pattern
    analysis; it does not merge or alter the original event objects.
    """
    ordered = sorted(events, key=lambda e: (timestamp_of(e), e.event_id))
    groups: List[List[LogEvent]] = []
    for event in ordered:
        src_ip = event.src_ip
        placed = False
        if src_ip:
            for group in reversed(groups):
                last = group[-1]
                if last.src_ip == src_ip and (timestamp_of(event) - timestamp_of(last)).total_seconds() <= window_seconds:
                    group.append(event)
                    placed = True
                    break
        if not placed:
            groups.append([event])
    return groups
