from dataclasses import dataclass
from typing import List


class IMAPCommandError(Exception):
    pass


@dataclass(frozen=True)
class IMAPCommand:
    tag: str
    verb: str
    args: List[str]


class IMAPCommandParser:
    def __init__(self, max_line_length: int = 8192) -> None:
        self.max_line_length = max_line_length

    def parse(self, raw_line: bytes) -> IMAPCommand:
        if len(raw_line) > self.max_line_length:
            raise IMAPCommandError("line too long")
        if raw_line.endswith(b"\r\n"):
            line_body = raw_line[:-2]
        else:
            line_body = raw_line
        text = line_body.decode("utf-8", errors="replace")
        parts = text.split(" ")
        if len(parts) < 2:
            raise IMAPCommandError("malformed command line")
        tag, verb = parts[0], parts[1].upper()
        args = parts[2:]
        return IMAPCommand(tag=tag, verb=verb, args=args)

    def encode_response(self, tag: str, status: str, detail: str) -> bytes:
        line = f"{tag} {status} {detail}\r\n"
        return line.encode("utf-8")
