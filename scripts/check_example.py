"""Check runnable examples before their snippets reach the README."""
import re


def check_example(path, source, expected):
    """Keep each printed result beside its call and in the tested output order."""
    output = []
    reading = False
    for number, line in enumerate(source.splitlines(), 1):
        line = line.strip()
        if re.match(r"(?:panic|log\.(?:Fatal|Panic)(?:f|ln)?)\s*\(", line):
            raise SystemExit(f"{path}:{number}: return the error to the caller")
        if reading and line.startswith("// "):
            output.append(line[3:])
            continue
        reading = line.startswith(("fmt.Print(", "fmt.Printf(", "fmt.Println("))
    if output != expected.splitlines():
        raise SystemExit(f"{path}: put the lines from output.txt after the calls that print them")
