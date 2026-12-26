from __future__ import annotations


class LineEndings:
    def __init__(self) -> None:
        self._after_carriage = False

    def normalize(self, chunk: bytes) -> bytes:
        if not chunk:
            return chunk
        data = chunk[1:] if self._after_carriage and chunk.startswith(b"\n") else chunk
        self._after_carriage = data.endswith(b"\r")
        return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
