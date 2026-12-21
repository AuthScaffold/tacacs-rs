"""Keep historical replay names and allow all six explicit policy pairs."""

PRESETS = {
    "adaptive": ("latency-preferred", "active-probing"),
    "fixed": ("latency-preferred", "fixed"),
    "least-outstanding": ("least-outstanding", "passive"),
}
POLICIES = {
    **PRESETS,
    **{
        f"{selection}+{window}": (selection, window)
        for selection in ("latency-preferred", "least-outstanding")
        for window in ("active-probing", "passive", "fixed")
    },
}
