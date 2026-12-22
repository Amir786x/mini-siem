"""Opens log files, including compressed ones and ones that are still growing."""
import gzip
import sys
import time

LONGEST_LINE = 20_000  # no normal log line is longer, so the rest is thrown away


def read_lines(path):
    """Return the lines of a log. Use - to read from another program."""
    if str(path) == "-":
        yield from short_lines(sys.stdin)
        return
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as file:
        yield from short_lines(file)


def short_lines(file):
    """Reads in pieces, so a huge line cannot fill up the memory."""
    while piece := file.readline(LONGEST_LINE):
        complete = piece.endswith("\n") or len(piece) < LONGEST_LINE
        while not complete:
            rest = file.readline(LONGEST_LINE)
            complete = rest.endswith("\n") or len(rest) < LONGEST_LINE
            piece = ""
        yield piece


def follow(path, wait=1.0, stop=lambda: False):
    """Return new lines as they are added, starting from the end. Copes when the log is replaced."""
    with open(path, "rb") as file:
        position = file.seek(0, 2)
    unfinished = b""
    while not stop():
        try:
            with open(path, "rb") as file:
                size = file.seek(0, 2)
                if size < position:  # a new log was started
                    position, unfinished = 0, b""
                file.seek(position)
                data = file.read(4_000_000)
                position += len(data)
        except FileNotFoundError:  # it is being swapped for a new one right now
            data = b""
        *lines, unfinished = (unfinished + data).split(b"\n")
        unfinished = unfinished[-LONGEST_LINE:]
        yield [line.decode("utf-8", "replace") for line in lines]
        if not data:
            time.sleep(wait)
