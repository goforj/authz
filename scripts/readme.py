"""Project runnable programs into the README and validate local navigation."""
from pathlib import Path
import re
import sys
import textwrap

from check_example import check_example

root = Path(__file__).resolve().parents[1]
text = (root / "docs/README.md.tmpl").read_text()
examples = root / "examples"
programs = []
for file in sorted(examples.rglob("main.go")):
    name = file.parent.name
    source = file.read_text()
    path = file.parent.relative_to(root)
    check_example(file.relative_to(root), source, (file.parent / "output.txt").read_text())
    description = source.splitlines()[0].split(" ", 3)[3]
    programs.append(f"- [`{file.parent.relative_to(examples).as_posix()}`]({path}/main.go) {description}")
    entry = "func run() error {" if "func run() error {" in source else "func main() {"
    body = source.split(entry + "\n", 1)[1].split("\n}", 1)[0].removesuffix("\n\treturn nil")
    if name == "quickstart":
        body = source[source.index("package main"):]
    if name == "composition":
        setup, targets = body.split("\n\tdevices := ", 1)
        owner = source[source.index("func owner("):].strip()
        text = text.replace("{{owner}}", "```go\n" + owner + "\n```")
        text = text.replace("{{batch}}", "```go\n" + textwrap.dedent("\tdevices := " + targets) + "\n```")
        body = setup
    if name == "saas":
        body = body[body.index("\tfmt.Println(\"Roles:"):body.index("\talice := session")]
    if name == "web":
        body = body.split("\n\tr := httptest")[0]
    if name == "policy":
        usage = body[body.index("\trename := renameRule"):]
        body = source[source.index("func renameRule"):].strip()
        body += "\n```\n\nAfter binding the rule, simulate a role change before the worker runs.\n\n```go\n" + textwrap.dedent(usage)
    if name == "administration":
        service = (file.parent / "service.go").read_text()
        resolve = service[service.index("func (s service) resolve"):service.index("// change replaces")].strip()
        text = text.replace("{{versioned}}", "```go\n" + resolve + "\n```")
    if name == "loading":
        body = body[body.index("\troles, err := rbac.NewCached"):]
    if name == "persistence":
        body = body[body.index("\tstore, err = store.WithCache"):]
    if name == "distributed":
        text = text.replace("{{read}}", "```go\n" + source[source.index("func read("):].strip() + "\n```")
    if name in {"composition", "distributed", "policy"}:
        keys = source[source.index("const ("):source.index("// main ")].strip()
        body = keys + "\n\n" + textwrap.dedent(body)
    if name == "grouped":
        declarations = (file.parent / "devices/permissions.go").read_text()
        declarations = declarations[declarations.index("// Resource"):].strip()
        text = text.replace("{{device-keys}}", "```go\n" + declarations + "\n```")
    text = text.replace("{{"+name+"}}", "```go\n" + textwrap.dedent(body).strip() + "\n```")
text = text.replace("{{programs}}", "\n".join(programs))
anchors = {re.sub(r"[^a-z0-9 -]", "", title.lower()).replace(" ", "-")
           for title in re.findall(r"^#+ (.*)$", text, re.MULTILINE)}
for link in re.findall(r"\]\(([^)]+)\)", re.sub(r"```.*?```", "", text, flags=re.S)):
    if link.startswith("#"):
        assert link[1:] in anchors, link
    elif not link.startswith("https://"):
        path, _, fragment = link.partition("#")
        assert (root / path).is_file(), link
        if fragment:
            assert f"## {fragment.replace('-', ' ')}" in (root / path).read_text().lower(), link
assert "{{" not in re.sub(r"```.*?```", "", text, flags=re.S)
out = root / "README.md"
if "--check" in sys.argv:
    if text != out.read_text():
        sys.exit("Run make generate")
else:
    out.write_text(text)
