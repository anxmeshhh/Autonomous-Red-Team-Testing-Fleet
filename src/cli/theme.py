"""CLI visual theme: dark pink branding, kept restrained and professional.

Design choice: pink is used for *branding* (title, section headers, borders,
prompts) - not smeared across severity indicators. Findings keep standard
security-tool semantic colors (red/amber/blue) because that's what makes a
report scannable at a glance; overriding red-for-critical with pink would
trade clarity for theme consistency, which isn't worth it here.
"""

from rich.console import Console
from rich.theme import Theme

REDTEAM_THEME = Theme(
    {
        "brand": "bold #b76e94",  # muted rose - title, section headers
        "accent": "#c98bab",  # softer pink - labels, secondary emphasis
        "dim": "grey58",
        "stage": "bold #b76e94",
        "critical": "bold red",
        "high": "bold #d7875f",
        "medium": "#d7af5f",
        "low": "#87afd7",
        "info": "grey50",
        "success": "#87af87",
        "error": "bold red",
    }
)

console = Console(theme=REDTEAM_THEME)

SEVERITY_STYLE = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}
