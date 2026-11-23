"""Explainable, timestamp-windowed authentication detection rules."""
from collections import defaultdict
from datetime import timedelta
from ..models import Alert, AuthEvent
from ..severity import classify


def _qualifying_episodes(group: list[AuthEvent], threshold: int, seconds: int) -> list[tuple[list[AuthEvent], list[AuthEvent]]]:
    """Return each activity episode with its first exact qualifying window."""
    episodes: list[tuple[list[AuthEvent], list[AuthEvent]]] = []
    def qualifies(episode: list[AuthEvent]) -> bool:
        left = 0
        for right, event in enumerate(episode):
            while event.timestamp - episode[left].timestamp > timedelta(seconds=seconds):
                left += 1
            if right - left + 1 >= threshold:
                return True
        return False

    current: list[AuthEvent] = []
    def append_qualifying(episode: list[AuthEvent]) -> None:
        left = 0
        for right, event in enumerate(episode):
            while event.timestamp - episode[left].timestamp > timedelta(seconds=seconds):
                left += 1
            if right - left + 1 >= threshold:
                trigger = episode[right - threshold + 1:right + 1]
                episodes.append((episode, trigger))
                return

    for event in group:
        if current and event.timestamp - current[-1].timestamp > timedelta(seconds=seconds):
            if qualifies(current):
                append_qualifying(current)
            current = []
        current.append(event)
    if qualifies(current):
        append_qualifying(current)
    return episodes


def _distinct_window(group: list[AuthEvent], attribute: str, threshold: int, seconds: int) -> list[AuthEvent] | None:
    counts: dict[str, int] = defaultdict(int)
    left = 0
    for right, event in enumerate(group):
        value = getattr(event, attribute)
        if value:
            counts[value] += 1
        while event.timestamp - group[left].timestamp > timedelta(seconds=seconds):
            old = getattr(group[left], attribute)
            if old:
                counts[old] -= 1
                if not counts[old]:
                    del counts[old]
            left += 1
        if len(counts) >= threshold:
            return group[left:right + 1]
    return None


def detect(events: list[AuthEvent], *, failed_threshold: int = 5, brute_threshold: int = 10,
           brute_window: int = 300, success_threshold: int = 5,
           success_window: int = 900, multiple_user_threshold: int = 5,
           multiple_ip_threshold: int = 3, target_window: int = 600) -> list[Alert]:
    """Find the first qualifying episode per rule/scope from durable history."""
    ordered = sorted(events, key=lambda e: (e.timestamp, e.identity_key or e.raw_line))
    failures = [e for e in ordered if e.event_type == "failure"]
    alerts: list[Alert] = []
    pairs: dict[tuple[str, str], list[AuthEvent]] = defaultdict(list)
    sources: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in failures:
        if event.username and event.source_ip:
            pairs[(event.username, event.source_ip)].append(event)
        if event.source_ip:
            sources[event.source_ip].append(event)

    for (user, ip), grouped in pairs.items():
        for episode, trigger in _qualifying_episodes(grouped, failed_threshold, brute_window):
            count = len(trigger)
            alerts.append(Alert("repeated_failures", "Repeated failed logins", classify(count, failed_threshold),
                trigger[0].timestamp, trigger[-1].timestamp,
                f"At least {failed_threshold} failed logins for {user} from {ip} occurred within {brute_window} seconds; {len(episode)} failures are linked in this activity episode.",
                episode, username=user, source_ip=ip,
                metadata={"count": count, "evidence_count": len(episode), "threshold": failed_threshold, "window_seconds": brute_window}))

    for ip, grouped in sources.items():
        for episode, trigger in _qualifying_episodes(grouped, brute_threshold, brute_window):
            count = len(trigger)
            alerts.append(Alert("brute_force_burst", "Brute-force login burst", classify(count, brute_threshold),
                trigger[0].timestamp, trigger[-1].timestamp,
                f"At least {brute_threshold} failed logins from {ip} occurred within {brute_window} seconds; {len(episode)} failures are linked in this activity episode.",
                episode, source_ip=ip,
                metadata={"count": count, "evidence_count": len(episode), "threshold": brute_threshold, "window_seconds": brute_window}))

    # Password spraying: distinct accounts receiving failures from one source.
    for ip, grouped in sources.items():
        window = _distinct_window(grouped, "username", multiple_user_threshold, target_window)
        if window:
            users = sorted({e.username for e in window if e.username})
            alerts.append(Alert("multiple_users_from_ip", "Multiple accounts targeted from one IP", "medium",
                window[0].timestamp, window[-1].timestamp,
                f"{len(users)} usernames received failed authentication attempts from {ip} within {target_window} seconds.",
                window, source_ip=ip,
                metadata={"username_count": len(users), "threshold": multiple_user_threshold,
                          "window_seconds": target_window, "usernames": users}))

    # Distributed targeting: one account receives failures from distinct IPs.
    by_user: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in failures:
        if event.username and event.source_ip:
            by_user[event.username].append(event)
    for user, grouped in by_user.items():
        window = _distinct_window(grouped, "source_ip", multiple_ip_threshold, target_window)
        if window:
            ips = sorted({e.source_ip for e in window if e.source_ip})
            alerts.append(Alert("multiple_ips_for_user", "One account targeted from multiple IPs", "medium",
                window[0].timestamp, window[-1].timestamp,
                f"{user} received failed authentication attempts from {len(ips)} source IPs within {target_window} seconds.",
                window, username=user,
                metadata={"source_ip_count": len(ips), "threshold": multiple_ip_threshold,
                          "window_seconds": target_window, "source_ips": ips}))

    for success in (e for e in ordered if e.event_type == "success" and e.source_ip and e.username):
        prior = [e for e in failures if e.source_ip == success.source_ip and e.username == success.username
                 and timedelta(0) <= success.timestamp - e.timestamp <= timedelta(seconds=success_window)]
        if len(prior) >= success_threshold:
            evidence = prior + [success]
            alerts.append(Alert("success_after_failures", "Successful login after suspicious failures",
                classify(len(prior), success_threshold), prior[0].timestamp, success.timestamp,
                f"A successful login for {success.username} from {success.source_ip} followed {len(prior)} failures within {success_window} seconds.",
                evidence, username=success.username, source_ip=success.source_ip,
                metadata={"failure_count": len(prior), "threshold": success_threshold, "window_seconds": success_window}))
    return alerts
