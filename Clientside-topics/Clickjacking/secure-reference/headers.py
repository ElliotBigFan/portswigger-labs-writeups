"""Reference clickjacking defenses for a production response."""


def security_headers():
    return {
        "Content-Security-Policy": "frame-ancestors 'none';",
        "X-Frame-Options": "DENY",
    }


def safe_dom_render(value):
    """Render user input as text rather than interpreting it as HTML."""
    return {"textContent": value}

