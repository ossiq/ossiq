"""Wires the pure `ossiq.strategy` selector onto `ScanRecord`s.
`apply.apply_update_strategy` builds each direct record's candidate ladder, picks its target and writes the verdict
back. It runs after `populate_stability`, because the motives it acts on come from `record.maintenance` and
`record.triage`.
"""
