"""Project scan: fetch from external sources, run the solver, and return a `ScanResult`.
`pipeline.scan` runs the stages in order, and each stage lives in its own module (`descriptors`, `fetch`,
`solve`, `update_strategy`, `source_warnings`). Import `scan` and `ScanProgress` from here.
"""

from ossiq.service.project.scan.pipeline import scan
from ossiq.service.project.scan.progress import ScanProgress

__all__ = ["ScanProgress", "scan"]
