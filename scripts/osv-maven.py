#!/usr/bin/env python3
"""Makes osv-scanner resolve the pom.xml files it skips, and names everything in a pom.xml that was not checked.

osv-scanner drops every dependency without a version before it resolves transitive dependencies, and it resolves only
poms that still have a dependency left. A pom.xml that takes all its versions from a parent or a BOM (the usual Spring
Boot service) is therefore never resolved: no finding, no error, exit code 0 (osv-scanner 2.6.0 to 2.8.1,
internal/scalibrannotator/filter and osv-scalibr enricher/transitivedependency/pomxml).

The dependencies job (.github/workflows/baseline.yml) scans the repository as it is, with --all-packages, and then
calls this script:

    osv-maven.py <repository> <report of that scan> <its log> <reports directory> <work directory> [osv-scanner option...]

1. The "managed" poms are those the first scan never resolved: no dependency of theirs has a version of its own.
2. Each of them is scanned by an osv-scanner of its own, so an error belongs to exactly one pom and what is finished
   when the time is up is kept. The scan reads a copy of the repository's poms, with these changes:
   - the scanned pom gets a marker dependency, which has a version (so the pom reaches the resolver) and the type `pom`
     (so the resolver skips it and nothing is fetched for it);
   - the <type> of a dependency is left out: osv-scanner resolves only jars, and the coordinates are the same.
   A direct dependency that the registry does not know is left out after the resolver said so, and the rest is checked.
   It is named as not checked, unless it is a module of the repository in the same version, whose own pom.xml is
   checked. Nothing from the repository is executed.
3. <reports>/osv.json: both results, packages with findings only, as osv-scanner writes them without --all-packages.
   <reports>/osv-maven.json: managed (the poms of step 2), unresolved (what was not checked and why), exempt (the same
   with a reason in the repository's .osv-maven-ignore), notes (lines of that file that have no effect).

Whatever goes wrong in step 2 leaves poms in `unresolved`; it never loses the result of the first scan. When this script
itself fails, the job writes both files from the first scan and reports every pom.xml as not checked. Python's
standard library only. Tests: tests/osv-maven/.
"""
import concurrent.futures
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import time

MARKER_NAME = "security-baseline:resolve-marker"
MARKER = (b"<dependency><groupId>security-baseline</groupId><artifactId>resolve-marker</artifactId>"
          b"<version>1</version><type>pom</type></dependency>")
IGNORE_FILE = ".osv-maven-ignore"
EXEMPTION = re.compile(r"(?:\./)?(\S.*?(?:pom\.xml|\.pom))((?:\s+[^\s:,#]+:[^\s:,#]+)*)\s*#\s*(\S.*)")
UNKNOWN_LIBRARY = re.compile(r"Maven:([^\s:\[\]]+:[^\s:\[\]]+)\[\w+:([^\[\]]*)\]'?: (?:not found|invalid empty constraint)$")
TIMEOUT_SECONDS = float(os.environ.get("OSV_MAVEN_TIMEOUT", "600"))
PARALLEL = 4
MAX_BYTES = 2_000_000
MAX_MISSING = 20  # libraries left out of one pom before the pom counts as unresolved

# Enough XML to find elements by their byte position, in every encoding that keeps ASCII (an XML parser knows fewer
# encodings than osv-scanner, and refuses the HTML entities and the leading blank lines that osv-scanner accepts).
SKIPPED = ((b"<!--", b"-->"), (b"<![CDATA[", b"]]>"), (b"<?", b"?>"))
NAME = re.compile(rb"</?([A-Za-z_][\w.:-]*)")
QUOTE_OR_END = re.compile(rb"[\"'>]")


def tags(data):
    """(start, end, name, is a closing tag, is an empty element) of every tag. Each byte is read once."""
    at = data.find(b"<")
    while at >= 0:
        for begin, finish in SKIPPED:
            if data.startswith(begin, at):
                end = data.find(finish, at + len(begin))
                if end < 0:
                    raise ValueError(f"{begin.decode()} is not closed")
                at = end + len(finish)
                break
        else:
            end, depth = at + 1, 0
            while True:  # a > inside quotes, or in the brackets of a DOCTYPE, does not end the tag
                hit = QUOTE_OR_END.search(data, end)
                if not hit:
                    raise ValueError("a tag is not closed")
                end = hit.end()
                if hit[0] != b">":
                    end = data.find(hit[0], end) + 1
                    if not end:
                        raise ValueError("a quote is not closed")
                elif data.startswith(b"<!", at):
                    depth = data.count(b"[", at, end) - data.count(b"]", at, end) if end - at < 10_000 else -1
                    if depth < 0:
                        raise ValueError("the DOCTYPE is too large")
                    if depth == 0:
                        break
                else:
                    break
            if not data.startswith(b"<!", at):
                name = NAME.match(data, at)
                if not name:
                    raise ValueError("a < starts no tag")
                yield at, end, name[1].split(b":")[-1].decode("ascii", "replace"), data[at + 1] == 47, data[end - 2] == 47
            at = end
        at = data.find(b"<", at)


DEPENDENCY = ["project", "dependencies", "dependency"]


class Pom:
    """The parts of one pom.xml that the copy needs, with their positions in the file."""

    def __init__(self, data):
        if b"\0" in data:
            raise ValueError("a UTF-16 or UTF-32 file is not supported")
        if len(data) > MAX_BYTES:
            raise ValueError("the file is too large")
        self.data, self.dependencies, self.fields = data, [], {}
        self.insert_at = self.end = None
        stack, content = [], []
        for start, end, name, closing, empty in tags(data):
            if not closing:
                stack.append(name)
                content.append((start, end))
                if stack == DEPENDENCY:
                    self.dependencies.append({"start": start})
            if closing or empty:
                if not stack or stack[-1] != name:
                    raise ValueError(f"the file is not well-formed at </{name}>")
                self._element(stack, content[-1], start, end, empty)
                stack.pop()
                content.pop()
        if stack or self.end is None:
            raise ValueError("the file is not a complete <project>")
        get = self.fields.get
        self.parent = get("parent/relativePath", "../pom.xml") if "parent/artifactId" in self.fields else None
        self.group = get("groupId") or get("parent/groupId")
        self.artifact = get("artifactId")
        self.version = get("version") or get("parent/version")

    def _element(self, stack, opened, last, end, empty):
        """An element ends: its first tag is `opened`, its last one starts at `last` and ends at `end`."""
        start, inside = opened
        text = "" if empty else re.sub(rb"<!--.*?-->", b"", self.data[inside:last][:2000], flags=re.S).decode("latin-1").strip()
        if stack == ["project"] and not empty:
            self.end = last
        elif stack == DEPENDENCY[:2] and not empty:
            self.insert_at = last
        elif stack == DEPENDENCY:
            self.dependencies[-1]["end"] = end
        elif len(stack) == 4 and stack[:3] == DEPENDENCY:
            self.dependencies[-1][stack[3]] = text
            if stack[3] == "type":
                self.dependencies[-1]["type_at"] = (start, end)
        elif stack[0] == "project" and (len(stack) == 2 or stack[1:-1] == ["parent"]) and len(text) < 500:
            self.fields["/".join(stack[1:])] = text

    def _value(self, text):
        for names, value in ((("groupId",), self.group), (("version",), self.version),
                             (("parent.groupId",), self.fields.get("parent/groupId")),
                             (("parent.version",), self.fields.get("parent/version"))):
            for name in names:
                if value and "${" not in value:
                    text = re.sub(r"\$\{(project\.|pom\.)" + re.escape(name) + r"\}", lambda _m, v=value: v, text)
        return text

    def key(self, dependency):
        return self._value(dependency.get("groupId", "")) + ":" + self._value(dependency.get("artifactId", ""))

    def render(self, left_out=(), marker=False):
        cuts = []
        for d in self.dependencies:
            if self.key(d) in left_out:
                cuts.append((d["start"], d["end"], b""))
            elif "type_at" in d:
                cuts.append((*d["type_at"], b""))
        if marker and self.insert_at is not None:
            cuts.append((self.insert_at, self.insert_at, MARKER))
        elif marker:
            cuts.append((self.end, self.end, b"<dependencies>" + MARKER + b"</dependencies>"))
        out, at = [], 0
        for start, end, new in sorted(cuts):
            out += [self.data[at:start], new]
            at = end
        return b"".join(out).lstrip() + self.data[at:] if out else self.data.lstrip()


def is_pom(path):
    """The files osv-scanner reads as a pom."""
    return os.path.basename(path) == "pom.xml" or path.endswith(".pom")


def relative(path, root):
    """The path in the repository, also when the root is reached through a symbolic link."""
    for base in (root, os.path.realpath(root)):
        if path.startswith(base.rstrip("/") + "/"):
            return path[len(base.rstrip("/")) + 1:]
    return path


def tracked_files(repo):
    out = subprocess.run(["git", "-C", repo, "ls-files", "-z"], check=True, stdout=subprocess.PIPE).stdout
    # A symbolic link is not followed, as osv-scanner does not follow it: it can point out of the repository.
    return {f for f in map(os.fsdecode, out.split(b"\0")) if f and os.path.isfile(os.path.join(repo, f))
            and not os.path.islink(os.path.join(repo, f))}


def names_by_pom(report, root):
    """{pom: (declared, declared with a version, with a version after the resolution, has the marker)}."""
    found = {}
    for result in report.get("results") or []:
        path = relative(result["source"]["path"], root)
        if not is_pom(path):
            continue
        entry = found.setdefault(path, {"declared": set(), "versioned": set(), "resolved": set(), "marker": False})
        for package in result.get("packages") or []:
            name, version = package["package"]["name"], package["package"].get("version")
            if name == MARKER_NAME:
                entry["marker"] = True
                continue
            if result["source"].get("type") == "lockfile":
                entry["declared"].add(name)
                if version:
                    entry["versioned"].add(name)
            if version:
                entry["resolved"].add(name)
    return found


def failure(log, path):
    """The reason from osv-scanner's line `failed resolution for <path without the leading slash>: <reason>`."""
    lines, prefix = log.splitlines(), "failed resolution for " + path.lstrip("/") + ": "
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            # A failed download puts its cause (the URL and the HTTP status) on the next line.
            rest = " " + lines[i + 1] if line.endswith(":") and i + 1 < len(lines) else ""
            return (line[len(prefix):] + rest)[:500]
    return None


def row(pom, managed, reason, missing=(), failed=True):
    return {"pom": pom, "managed": managed, "failed": failed, "missing": sorted(missing), "reason": reason}


def not_found(missing):
    names = ", ".join(sorted(missing)[:10]) + (f" and {len(missing) - 10} more" if len(missing) > 10 else "")
    return f"not found in the registry or without a version: {names}"


def with_findings(report, root, repo):
    """The results as osv-scanner writes them without --all-packages, with the paths of the repository."""
    results = []
    for result in report.get("results") or []:
        packages = [p for p in result.get("packages") or [] if p.get("vulnerabilities") or p.get("groups")]
        if packages:
            path = os.path.join(repo, relative(result["source"]["path"], root))
            results.append({**result, "source": {**result["source"], "path": path}, "packages": packages})
    return results


def write(path, value):
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2)
    os.replace(path + ".new", path)


class SecondScan:
    def __init__(self, repo, files, managed, options, work):
        self.repo, self.managed, self.options, self.work = repo, managed, options, work
        self.deadline = time.monotonic() + TIMEOUT_SECONDS
        self.poms, self.unreadable = {}, {}
        todo, seen = sorted(f for f in files if is_pom(f)), set()
        while todo:
            path = todo.pop()
            if path in seen:
                continue
            seen.add(path)
            try:
                with open(os.path.join(repo, path), "rb") as f:
                    self.poms[path] = pom = Pom(f.read())
            except Exception as error:  # one unreadable pom never stops the others
                self.unreadable[path] = f"the file could not be read: {error}"
                continue
            if pom.parent:  # a parent may have any name
                parent = posixpath.normpath(posixpath.join(posixpath.dirname(path), pom.parent))
                todo += [p for p in (parent, parent + "/pom.xml") if p in files]
        self.modules = {(f"{p.group}:{p.artifact}", p.version) for p in self.poms.values()}

    def _copy(self, name, target, left_out=()):
        for path, pom in self.poms.items():
            out = os.path.join(target, path)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            with open(out, "wb") as f:
                f.write(pom.render(left_out, marker=path == name))
        # osv-scanner reads the ignore list next to the pom it scans.
        config = os.path.join(self.repo, os.path.dirname(name), "osv-scanner.toml")
        if os.path.isfile(config) and not os.path.islink(config):
            shutil.copyfile(config, os.path.join(target, os.path.dirname(name), "osv-scanner.toml"))

    def _left(self, reason, dropped):
        """(name, version) of the direct dependency the resolver did not find, when the reason is only that."""
        hit = UNKNOWN_LIBRARY.search(reason)
        # A library that is not a direct dependency cannot be left out: the pom counts as unresolved.
        direct = {pom.key(d) for pom in self.poms.values() for d in pom.dependencies} - set(dropped)
        return hit.groups() if hit and hit[1] in direct else None

    def scan(self, index, name):
        """(results, row or None, log) of one pom."""
        if name in self.unreadable:
            return [], row(name, True, self.unreadable[name]), ""
        target, log, dropped = os.path.join(self.work, str(index)), "", {}
        try:
            while True:
                left = self.deadline - time.monotonic()
                if left <= 0:
                    return [], row(name, True, f"not reached in the {TIMEOUT_SECONDS:.0f} s of the second scan"), log
                shutil.rmtree(target, ignore_errors=True)
                self._copy(name, target, dropped)
                path, report = os.path.join(target, name), os.path.join(target, "osv-report.json")
                try:
                    run = subprocess.run(["osv-scanner", "scan", "source", *self.options, "--all-packages", "--format",
                                          "json", "--output-file", report, "-L", ":" + path], cwd=self.repo, timeout=left,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
                except subprocess.TimeoutExpired:
                    return [], row(name, True, f"not finished in the {TIMEOUT_SECONDS:.0f} s of the second scan"), log
                output = run.stdout.decode("utf-8", "replace")
                reason = failure(output, path)
                output = output.replace(target.lstrip("/") + "/", "")
                log += output
                missing = self._left(reason, dropped) if reason else None
                if missing and len(dropped) < MAX_MISSING:
                    dropped[missing[0]] = missing[1]
                    continue
                # Exit code 1 (findings) hides an error, so the log counts too.
                error = next((line for line in output.splitlines() if line.startswith("Error during extraction: ")), None)
                if reason or error or run.returncode not in (0, 1):
                    return [], row(name, True, reason or (error or f"osv-scanner ended with exit code {run.returncode}")[:500]), log
                with open(report, encoding="utf-8") as f:
                    result = json.load(f)
                names = names_by_pom(result, target).get(name)
                if not names or not names["marker"]:
                    return [], row(name, True, "osv-scanner did not read the file"), log
                unknown = {n for n, v in dropped.items() if (n, v) not in self.modules} | (names["declared"] - names["resolved"])
                problem = row(name, True, not_found(unknown), unknown, not names["resolved"]) if unknown else None
                return with_findings(result, target, self.repo), problem, log
        except Exception as error:  # the other poms and the first scan stay valid
            return [], row(name, True, f"the second scan failed: {type(error).__name__}: {error}"[:500]), log
        finally:
            shutil.rmtree(target, ignore_errors=True)

    def run(self):
        results, rows = [], []
        with concurrent.futures.ThreadPoolExecutor(PARALLEL) as pool:
            for name, (found, problem, log) in zip(self.managed, pool.map(self.scan, range(len(self.managed)), self.managed)):
                print(f"--- {name}\n{log}", flush=True)
                results += found
                rows += [problem] if problem else []
        return results, rows


def exemptions(repo, files):
    """({pom: [(libraries, reason)]}, notes) of .osv-maven-ignore: `<pom.xml> [<groupId:artifactId> ...] # <reason>`."""
    rules, notes, path = {}, [], os.path.join(repo, IGNORE_FILE)
    if not os.path.isfile(path) or os.path.islink(path):
        return rules, notes
    with open(path, encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            hit = EXEMPTION.fullmatch(line)
            if not hit:
                notes.append({"line": number, "note": "the line is not `<pom.xml> [<groupId:artifactId> ...] # <reason>` and has no effect"})
            elif hit[1] not in files:
                notes.append({"line": number, "note": "the repository has no such pom.xml, so the line has no effect"})
            else:
                rules.setdefault(hit[1], []).append((set(hit[2].split()), hit[3]))
    return rules, notes


def split_exempt(rows, rules):
    """A line without libraries covers everything of its pom; one with libraries only a row that misses just those."""
    open_rows, exempt = [], []
    for r in rows:
        for libraries, reason in rules.get(r["pom"], []):
            if not libraries or (r["missing"] and set(r["missing"]) <= libraries):
                exempt.append({**r, "exempt": reason})
                break
        else:
            open_rows.append(r)
    return open_rows, exempt


def main(argv):
    # A file name that is not UTF-8 must not stop the output.
    sys.stdout.reconfigure(errors="backslashreplace")
    repo, first_report, first_log, reports, work = [os.path.abspath(a) for a in argv[:5]]
    with open(first_report, encoding="utf-8") as f:
        first = json.load(f)
    with open(first_log, encoding="utf-8", errors="replace") as f:
        log = f.read()

    results = with_findings(first, repo, repo)
    files = tracked_files(repo)
    found = names_by_pom(first, repo)
    ordinary = sorted(p for p, names in found.items() if names["versioned"])
    managed = sorted(f for f in files if is_pom(f) and f not in ordinary)
    rows = []
    for pom in ordinary:
        reason = failure(log, os.path.join(repo, pom)) or failure(log, os.path.join(os.path.realpath(repo), pom))
        missing = found[pom]["declared"] - found[pom]["resolved"]
        if reason:
            rows.append(row(pom, False, reason))
        elif missing:
            rows.append(row(pom, False, not_found(missing), missing, False))
    if managed:
        print(f"{len(managed)} pom.xml file(s) take every version from a parent or a BOM; resolving them.", flush=True)
        try:
            second, more = SecondScan(repo, files, managed, argv[5:], work).run()
        except Exception as error:  # the first scan stays valid
            second, more = [], [row(p, True, f"the second scan failed: {type(error).__name__}: {error}"[:500]) for p in managed]
        results, rows = results + second, rows + more
    rules, notes = exemptions(repo, files)
    rows, exempt = split_exempt(rows, rules)
    write(os.path.join(reports, "osv.json"), {**first, "results": results})
    write(os.path.join(reports, "osv-maven.json"), {"managed": managed, "unresolved": rows, "exempt": exempt, "notes": notes})
    print(f"Maven: {len(ordinary) + len(managed)} pom.xml file(s), {len(managed)} resolved separately, "
          f"{len(rows)} not (fully) checked, {len(exempt)} exempt.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
