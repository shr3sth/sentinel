"""Local-only visual identity primitives for the SENTINEL dashboard."""
from __future__ import annotations

from html import escape

PALETTE = {
    "background": "#0B1018", "secondary": "#101722", "surface": "#151F2C",
    "border": "#263447", "cyan": "#35D6F2", "critical": "#FF4057",
    "high": "#FF8A3D", "medium": "#FFD166", "low": "#5B9DFF",
    "healthy": "#39D98A", "text": "#E8EEF7", "muted": "#91A0B5",
}

ASCII_BANNERS = {
    "critical": {
        "heading": "CRITICAL THREAT", "color": PALETTE["critical"],
        "description": "Critical severity detection requires immediate review.",
        "art": r"""  .-========-.
 /  !!  !!   \
|  /\  /\   |
|  \/  \/   |
 \  !!  !!  /
  '-======-'""",
    },
    "high": {
        "heading": "HIGH PRIORITY", "color": PALETTE["high"],
        "description": "High severity detection is present in the selected evidence.",
        "art": r"""    /\
   /!!\
  / !! \
 /______\
    ||""",
    },
    "medium": {
        "heading": "MEDIUM PRIORITY", "color": PALETTE["medium"],
        "description": "Review this detection and its supporting records.",
        "art": r"""   .----.
  /  ..  \
 |  /  \  |
 |  \__/  |
  '------'""",
    },
    "low": {
        "heading": "LOW PRIORITY", "color": PALETTE["low"],
        "description": "Low severity signal retained for analyst context.",
        "art": r"""   .----.
  / .--. \
 | |    | |
  \ '--' /
   '----'""",
    },
    "informational": {
        "heading": "INFORMATIONAL", "color": PALETTE["cyan"],
        "description": "No matching detection is available for the current view.",
        "art": r"""   .----.
  /  i   \
 |   --   |
  \      /
   '----'""",
    },
    "healthy": {
        "heading": "SYSTEM HEALTHY", "color": PALETTE["healthy"],
        "description": "Use only when independent host-health telemetry confirms a healthy state.",
        "art": r"""   .----.
  /  OK  \
 |  \\/  |
 |   /\  |
  '----'""",
    },
    "investigation": {
        "heading": "INVESTIGATION REQUIRED", "color": PALETTE["high"],
        "description": "Examine the linked records and rule explanation below.",
        "art": r"""  .------.
 /  ?  ?  \
|    ()    |
 \  ____  /
  '------'""",
    },
    "report": {
        "heading": "REPORT GENERATED", "color": PALETTE["healthy"],
        "description": "Export files contain the selected alerts and linked evidence.",
        "art": r"""  .------.
  | SENT |
  |------|
  | DATA |
  '------'""",
    },
    "monitoring": {
        "heading": "MONITORING ACTIVE", "color": PALETTE["cyan"],
        "description": "Stored authentication telemetry is ready for analyst review.",
        "art": r"""    .-o-.
  .' /|\ '.
 /  / | \  \
|  /  |  \  |
 '.___|__.'""",
    },
}

_ICON_PATHS = {
    "overview": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    "alerts": '<path d="m12 3 9 17H3L12 3Z"/><path d="M12 9v4m0 3h.01"/>',
    "events": '<path d="M4 12h3l2-7 4 14 2-7h5"/>',
    "investigation": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5M10.5 7v7m-3.5-3.5h7"/>',
    "reports": '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h7m-7 4h7"/>',
    "radar": '<circle cx="12" cy="12" r="9"/><path d="M12 12 18.5 5.5M12 3v2m9 7h-2M3 12h2m7 9v-2"/><circle cx="12" cy="12" r="1.5"/>',
    "success": '<circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/>',
    "failure": '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/>',
    "critical": '<path d="M12 3 21 8v8l-9 5-9-5V8l9-5Z"/><path d="M12 8v5m0 3h.01"/>',
    "high": '<path d="m12 3 10 18H2L12 3Z"/><path d="M12 9v4m0 3h.01"/>',
    "medium": '<circle cx="12" cy="12" r="9"/><path d="M12 8v4m0 4h.01"/>',
    "low": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5m0-9h.01"/>',
    "resolved": '<circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/>',
}


def icon(name: str, color: str | None = None, size: int = 18) -> str:
    """Return a consistent, inline, network-independent outline icon."""
    path = _ICON_PATHS.get(name, _ICON_PATHS["low"])
    stroke = color or PALETTE["cyan"]
    return (f'<svg class="sentinel-icon" width="{size}" height="{size}" viewBox="0 0 24 24" '
            f'fill="none" stroke="{stroke}" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round" aria-hidden="true">{path}</svg>')


def escape_html(value: object) -> str:
    """Escape untrusted text before interpolating it into dashboard markup."""
    return escape(str(value))


def state_banner(kind: str, description: str | None = None, *, compact: bool = False,
                 color_override: str | None = None, heading_override: str | None = None) -> str:
    """Build a responsive, accessible banner using only static art and escaped text."""
    item = ASCII_BANNERS[kind]
    message = escape(description or item["description"])
    heading = escape(heading_override or item["heading"])
    color = color_override or item["color"]
    art = escape(item["art"])
    size_class = " banner-compact" if compact else ""
    return (
        f'<section class="state-banner{size_class}" style="--banner-color:{color}" role="status">'
        f'<pre class="banner-art" aria-hidden="true">{art}</pre>'
        f'<div class="banner-copy"><div class="banner-heading">{heading}</div>'
        f'<div class="banner-description">{message}</div></div></section>'
    )


def dashboard_css() -> str:
    """Shared dashboard theme; all component colors derive from PALETTE."""
    p = PALETTE
    return f"""
    :root {{ --bg:{p['background']}; --secondary:{p['secondary']}; --surface:{p['surface']};
      --line:{p['border']}; --cyan:{p['cyan']}; --text:{p['text']}; --muted:{p['muted']}; }}
    .stApp {{ background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,"Segoe UI",sans-serif; }}
    [data-testid="stHeader"] {{ background:rgba(11,16,24,.94); }}
    [data-testid="stSidebar"] {{ background:var(--secondary); border-right:1px solid var(--line); }}
    [data-testid="stSidebar"] * {{ color:var(--text); }}
    h1,h2,h3 {{ letter-spacing:-.025em; }}
    .brand-logo {{ display:block; width:100%; max-width:260px; height:auto; margin:.25rem 0 .75rem; }}
    .masthead {{ display:flex; justify-content:space-between; align-items:center; gap:1rem; padding:.15rem 0 .75rem; margin:0 0 1rem; border-bottom:1px solid var(--line); }}
    .masthead-logo {{ display:block; width:min(190px,45vw); height:auto; }}
    .masthead-label {{ color:var(--muted); font:500 .68rem ui-monospace,monospace; letter-spacing:.13em; text-align:right; }}
    .eyebrow {{ color:var(--muted); font-family:ui-monospace,monospace; font-size:.72rem; letter-spacing:.12em; text-transform:uppercase; }}
    .page-title {{ font-size:1.8rem; line-height:1.15; font-weight:750; margin:0 0 .25rem; }}
    .page-heading {{ display:flex; align-items:center; gap:.7rem; margin:.1rem 0 .3rem; }}
    .subtle,.banner-description {{ color:var(--muted); }}
    [data-testid="stMetric"] {{ background:var(--surface); border:1px solid var(--line); border-top:2px solid var(--cyan); padding:.95rem 1rem; border-radius:9px; }}
    [data-testid="stMetricLabel"] {{ color:var(--muted); font-size:.82rem; }}
    [data-testid="stMetricValue"] {{ color:var(--text); font-weight:750; }}
    div[data-testid="stDataFrame"] {{ border:1px solid var(--line); border-radius:8px; overflow:hidden; }}
    div.stButton>button,div.stDownloadButton>button {{ border:1px solid #2c4961; border-radius:6px; background:#142535; color:var(--text); }}
    div.stButton>button:hover,div.stDownloadButton>button:hover {{ border-color:var(--cyan); color:var(--cyan); }}
    hr {{ border-color:var(--line); }}
    .sentinel-icon {{ display:inline-block; flex:0 0 auto; vertical-align:middle; }}
    .state-banner {{ --banner-color:{p['cyan']}; display:flex; align-items:center; gap:1.2rem; width:100%; box-sizing:border-box; margin:.85rem 0 1.1rem; padding:.8rem 1rem; border:1px solid var(--line); border-left:3px solid var(--banner-color); border-radius:8px; background:var(--secondary); box-shadow:inset 0 1px 0 rgba(255,255,255,.025); }}
    .banner-art {{ flex:0 1 150px; max-width:150px; margin:0; color:var(--banner-color); font:500 clamp(7px,.72vw,10px)/1.12 ui-monospace,SFMono-Regular,Consolas,monospace; white-space:pre; overflow:hidden; }}
    .banner-copy {{ min-width:0; }}
    .banner-heading {{ color:var(--banner-color); font:700 .76rem/1.3 ui-monospace,SFMono-Regular,Consolas,monospace; letter-spacing:.12em; }}
    .banner-description {{ margin-top:.28rem; font-size:.88rem; line-height:1.45; overflow-wrap:anywhere; }}
    .banner-compact {{ margin:.7rem 0; padding:.55rem .75rem; }}
    .banner-compact .banner-art {{ flex-basis:100px; max-width:100px; }}
    .technical {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; }}
    .severity-heading {{ display:flex; align-items:center; gap:.55rem; font-weight:700; }}
    .detail-panel {{ background:var(--secondary); border:1px solid var(--line); border-radius:8px; padding:.9rem 1rem; }}
    .evidence-label {{ color:var(--cyan); font:700 .72rem ui-monospace,monospace; letter-spacing:.13em; text-transform:uppercase; margin:.7rem 0 .4rem; }}
    .event-success {{ color:{p['healthy']}; }} .event-failure {{ color:{p['critical']}; }}
    .status-resolved {{ color:{p['healthy']}; }} .status-investigating {{ color:{p['medium']}; }}
    @media (max-width:760px) {{ .banner-art {{ display:none; }} .page-title {{ font-size:1.45rem; }} }}
    """
