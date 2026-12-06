"""Wheels and a Range-honouring file server for the tests that read a release's metadata."""

import io
import os
import zipfile

from werkzeug.wrappers import Response

METADATA = """Metadata-Version: 2.1
Name: demo
Version: 1.0.0
Summary: A demo
Author: Ada
Home-page: https://demo.example
Requires-Python: >=3.9
Classifier: Programming Language :: Python :: 3
Project-URL: Source, https://github.com/acme/demo
Project-URL: Docs,https://demo.example/docs
Requires-Dist: idna>=2
Requires-Dist: tomli; python_version < "3.11"

The long description, which is not read.
"""


def build_wheel(padding: int = 0, metadata_first: bool = False, members: bool = True) -> bytes:
    """A wheel with `padding` incompressible bytes of code, and its METADATA first or last."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as wheel:
        if metadata_first and members:
            wheel.writestr("demo-1.0.0.dist-info/METADATA", METADATA)
        wheel.writestr("demo/__init__.py", os.urandom(padding))
        if not metadata_first and members:
            wheel.writestr("demo-1.0.0.dist-info/METADATA", METADATA)
    return buffer.getvalue()


def serve_file(
    httpserver, path: str, body: bytes, *, honour_range: bool = True, headers: dict[str, str] | None = None
) -> None:
    """Serve *body* the way a package index does, answering a Range request with a 206 unless told not to.

    A request that lacks one of *headers* (a login, say) is not answered by this handler.
    """

    def handler(request):
        spec = request.headers.get("Range")
        if not spec or not honour_range:
            return Response(body, 200, content_type="application/octet-stream")
        first, _, last = spec.removeprefix("bytes=").partition("-")
        start, end = (max(len(body) - int(last), 0), len(body) - 1) if not first else (int(first), int(last))
        end = min(end, len(body) - 1)
        return Response(body[start : end + 1], 206, headers={"Content-Range": f"bytes {start}-{end}/{len(body)}"})

    httpserver.expect_request(path, headers=headers).respond_with_handler(handler)
