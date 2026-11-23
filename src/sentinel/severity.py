"""Simple configurable-boundary severity classification."""

def classify(count: int, threshold: int) -> str:
    ratio = count / threshold
    if ratio >= 3:
        return "critical"
    if ratio >= 2:
        return "high"
    if ratio >= 1.5:
        return "medium"
    return "low"
