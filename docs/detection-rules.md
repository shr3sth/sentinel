# Detection rule reference

SENTINEL evaluates normalized SSH authentication events from its local SQLite history. Windows are inclusive at the configured duration boundary. Every detection is a heuristic signal; it describes observed records and is not proof of compromise.

| Rule ID | Trigger | Default boundary | Severity | Evidence and limitations |
| --- | --- | --- | --- | --- |
| `repeated_failures` | Failures for one username and source IP | 5 failures in 300 seconds | Scaled to count relative to threshold | Links the activity episode and identifies the first qualifying window. Shared accounts and repeated user mistakes can trigger it. |
| `brute_force_burst` | Failures from one source IP across usernames | 10 failures in 300 seconds | Scaled to count relative to threshold | NAT, proxies, scanners, and multiple users behind one address can trigger it. |
| `success_after_failures` | A success for the same username and source IP after enough failures | 5 prior failures in 900 seconds | Scaled to prior failure count | Shows the failures and subsequent success. It does not establish that the success was unauthorized. |
| `multiple_users_from_ip` | Distinct usernames with failures from one IP | 5 usernames in 600 seconds | Medium | Can resemble password spraying, but shared infrastructure and legitimate administrative activity can produce the same pattern. |
| `multiple_ips_for_user` | Distinct IPs with failures for one username | 3 IPs in 600 seconds | Medium | Can indicate distributed targeting; VPNs, proxies, and identity provider infrastructure can explain it. |

For scaled rules, severity is **low** at 1–1.49 times the configured threshold, **medium** at 1.5–1.99 times, **high** at 2–2.99 times, and **critical** at 3 times or more. This is a count-based label, not a confidence score.

All defaults can be changed in the `[detection]` section of the TOML configuration. Alert summaries record the threshold and window, and linked evidence is retained in `alert_events`. Alert identity uses the rule, correlation dimensions, and earliest evidence timestamp so later processing can attach evidence to an existing incident. A reviewed status remains intact when evidence is updated.

SENTINEL only recognizes the documented OpenSSH message forms. Missing, truncated, rotated-away, or unsupported records can reduce detection coverage. Review the original host logs and surrounding context before taking action.
