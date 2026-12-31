"""Tests of the second Maven scan: scripts/osv-maven.py and the steps of baseline.yml around it.

    python3 tests/osv-maven/test_osv_maven.py

The class Live runs the real osv-scanner (on PATH, in the version baseline.yml pins) against Maven Central, deps.dev and
osv.dev; it is skipped without osv-scanner, unless OSV_LIVE=1 demands it (self-test.yml does). The other tests put a fake
osv-scanner on PATH that answers what a test tells it to. The class Workflow runs the `run:` scripts of baseline.yml as
they are written there. Every pom is written into a temporary git repository, so the baseline's own scan of this
repository does not find them. Needs git, bash and jq.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
SCRIPT = os.path.join(ROOT, "scripts", "osv-maven.py")
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("osv_maven", SCRIPT)
osv_maven = importlib.util.module_from_spec(spec)
spec.loader.exec_module(osv_maven)
MARKER = osv_maven.MARKER

# Spring Boot 4.2.0 manages tomcat-embed-core 11.0.27, which has this advisory (fixed in Spring Boot 4.2.1).
ADVISORY = "GHSA-hjgg-fgrg-v37h"
TOMCAT = ("org.apache.tomcat.embed", "tomcat-embed-core", None)
TOMCAT_NAME = "org.apache.tomcat.embed:tomcat-embed-core"
PRIVATE = ("com.example.security-baseline", "private", None)
BOOT = ("org.springframework.boot", "spring-boot-starter-parent", "4.2.0")


def pom(artifact, *dependencies, parent=BOOT, relative="", more=""):
    blocks = "".join(f"<dependency><groupId>{d[0]}</groupId><artifactId>{d[1]}</artifactId>"
                     + (f"<version>{d[2]}</version>" if d[2] else "") + "".join(d[3:]) + "</dependency>" for d in dependencies)
    return (f'<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent>'
            f"<groupId>{parent[0]}</groupId><artifactId>{parent[1]}</artifactId><version>{parent[2]}</version>"
            f"<relativePath>{relative}</relativePath></parent><groupId>example</groupId><artifactId>{artifact}</artifactId>"
            f"<version>1</version>{more}<dependencies>{blocks}</dependencies></project>")


def package(name, version="1", advisory=None, severity="9.1"):
    entry = {"package": {"name": name, "version": version, "ecosystem": "Maven"}}
    if advisory:
        entry.update(vulnerabilities=[{"id": advisory, "summary": "s"}], groups=[{"ids": [advisory], "max_severity": severity}])
    return entry


class Poms(unittest.TestCase):
    """What the copy of a pom.xml looks like."""

    def copy(self, data, **options):
        return osv_maven.Pom(data).render(marker=True, **options)

    def test_the_marker_goes_into_the_projects_own_dependencies(self):
        other = (b"<dependencyManagement><dependencies/></dependencyManagement>"
                 b"<build><plugins><plugin><dependencies></dependencies></plugin></plugins></build>"
                 b"<profiles><profile><dependencies></dependencies></profile></profiles>")
        for name, head, tail in (
                ("before the other blocks", b"<project><dependencies><!-- </dependencies> -->", b"</dependencies>" + other + b"</project>"),
                ("after the other blocks", b"<project>" + other + b"<dependencies>", b"</dependencies></project>"),
                ("an encoding Python does not know", b'<?xml version="1.0" encoding="iso-8859-8-i"?><project><name>\xe9</name><dependencies>', b"</dependencies></project>"),
                ("a BOM", b"\xef\xbb\xbf<project><dependencies>", b"</dependencies></project>"),
                ("an HTML entity, a prefix", b"<m:project a='>'><m:name>&eacute;</m:name><m:dependencies>", b"</m:dependencies></m:project>"),
                ("a DOCTYPE", b'<!DOCTYPE project [<!ENTITY a "b>">]><project><![CDATA[<x>]]><dependencies>', b"</dependencies></project>")):
            with self.subTest(name):
                self.assertEqual(self.copy(head + tail), head + MARKER + tail)
        self.assertEqual(self.copy(b"\n <?xml version='1.0'?><project></project>"),
                         b"<?xml version='1.0'?><project><dependencies>" + MARKER + b"</dependencies></project>")
        self.assertEqual(self.copy(b"<project><dependencies/></project>"),
                         b"<project><dependencies/><dependencies>" + MARKER + b"</dependencies></project>")

    def test_only_the_named_dependencies_and_the_types_are_left_out(self):
        def one(group, artifact, more=""):
            return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{more}</dependency>".encode()
        head = b"<project><groupId>example</groupId><artifactId>app</artifactId><version>1</version><dependencies>"
        got = self.copy(head + one("example", "lib") + one("${project.groupId}", "lib") + one("other", "lib")
                        + one("a", "b", "<type>test-jar</type>") + b"</dependencies></project>", left_out={"example:lib"})
        self.assertEqual(got, head + one("other", "lib") + one("a", "b") + MARKER + b"</dependencies></project>")

    def test_a_file_it_cannot_read_is_refused_at_once(self):
        for data in (b"", b"<project>", b"<settings></settings>", b"<project/>", b"<project></dependencies></project>",
                     "<project></project>".encode("utf-16"), b"<!--" * 400_000, b'<a "' * 400_000, b"<a " + b"x" * 3_000_000):
            with self.subTest(data[:20]), self.assertRaises(ValueError):
                osv_maven.Pom(data)


FAKE = f"#!{sys.executable}\n" + '''
import json, os, sys, time
args, plan = sys.argv[1:], json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "plan.json")))
out = args[args.index("--output-file") + 1]
if "-L" in args:
    path = args[args.index("-L") + 1].removeprefix(":")
    name = next(p for p in sorted(plan["poms"], key=len, reverse=True) if path.endswith("/" + p))
    answer, source = plan["poms"][name], [{"path": path, "type": "lockfile"}, {"path": path, "type": "unknown"}]
    marked = not answer.get("unread") and "resolve-marker" in open(path, encoding="utf-8", errors="replace").read()
    results = [{"source": source[0], "packages": [{"package": {"name": "security-baseline:resolve-marker", "version": "1"}}] * marked
                + [{"package": {"name": p["package"]["name"], "version": ""}} for p in answer.get("packages", [])]},
               {"source": source[1], "packages": answer.get("packages", [])}]
else:
    path, answer, results = "", plan["first"], plan["first"].get("results", [])
time.sleep(answer.get("sleep", 0))
if answer.get("kill"):
    os.kill(os.getppid(), 9)
for library, version in answer.get("unknown", []):  # as the resolver does: it stops at the first one
    if f"<artifactId>{library.split(':')[1]}<" in open(path).read() or answer.get("transitive"):
        print(f"failed resolution for {path.lstrip('/')}: failed resolving {{Maven:example:x[Concrete:1] {{}}}}: version Maven:{library}[Concrete:{version}]: not found")
        sys.exit(127)
if "--all-packages" not in args:
    results = [r for r in results if [p for p in r["packages"] if p.get("groups")]]
print(answer.get("log", "").replace("PATH", path.lstrip("/")))
if "raw" in answer:
    open(out, "w").write(answer["raw"])
elif not answer.get("no-report"):
    json.dump({"results": results}, open(out, "w"))
sys.exit(answer.get("exit", 0))
'''


class Repository(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.repo, self.bin = os.path.join(self.dir, "repo"), os.path.join(self.dir, "bin")
        self.reports, self.temp = os.path.join(self.repo, "reports"), os.path.join(self.dir, "temp")
        for d in (self.repo, self.reports, self.temp, self.bin):
            os.mkdir(d)
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        self.poms, self.env = {}, {}

    def write(self, path, text, **answer):
        """A tracked file; for a pom also what the fake osv-scanner answers in the second scan."""
        target = os.path.join(self.repo, path)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as f:
            f.write(text if isinstance(text, bytes) else text.encode())
        self.poms[path] = answer
        subprocess.run(["git", "-C", self.repo, "add", "-f", "--", path], check=True)

    def fake(self, **first):
        files = {"osv-scanner": FAKE, "plan.json": json.dumps({"first": first, "poms": self.poms})}
        for name, text in files.items():
            with open(os.path.join(self.bin, name), "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.env["PATH"] = self.bin + os.pathsep + os.environ["PATH"]

    def result(self, path, *packages, kind="lockfile"):
        return {"source": {"path": os.path.join(self.repo, path), "type": kind}, "packages": list(packages)}

    def script(self, first=None, log=""):
        """osv-maven.json after the script; osv.json is in self.found as {(file, package, advisory)}."""
        paths = [os.path.join(self.temp, n) for n in ("all.json", "log")]
        for path, text in zip(paths, (json.dumps(first or {"results": []}), log)):
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
        subprocess.run([sys.executable, "-I", SCRIPT, self.repo, *paths, self.reports, os.path.join(self.temp, "work")],
                       check=True, env={**os.environ, **self.env}, stdout=subprocess.PIPE)
        return self.read()

    def read(self):
        with open(os.path.join(self.reports, "osv.json"), encoding="utf-8") as f:
            osv = json.load(f)
        self.assertNotIn(osv_maven.MARKER_NAME, json.dumps(osv))
        self.found = {(os.path.relpath(r["source"]["path"], self.repo), p["package"]["name"], v["id"])
                      for r in osv["results"] for p in r["packages"] for v in p["vulnerabilities"]}
        with open(os.path.join(self.reports, "osv-maven.json"), encoding="utf-8") as f:
            return json.load(f)

    def rows(self, maven):
        return {r["pom"]: (r["failed"], r["missing"]) for r in maven["unresolved"]}


class Script(Repository):
    BAD = package(TOMCAT_NAME, "11.0.27", ADVISORY)

    def test_an_error_belongs_to_its_own_pom_and_a_finding_does_not_hide_it(self):
        self.write("a/pom.xml", pom("a", TOMCAT), packages=[self.BAD], exit=1)
        self.write("b/pom.xml", pom("b", TOMCAT), packages=[self.BAD], exit=1,
                   log="Error during extraction: (extracting as vulnmatch/osvdev) max retries exceeded")
        self.write("c/pom.xml", pom("c", TOMCAT), exit=127, log="failed resolution for PATH: failed to merge parents:\nstatus: 429")
        self.write("d/pom.xml", pom("d", TOMCAT), exit=127, log="something new")
        self.write("e/pom.xml", pom("e", TOMCAT), raw='{"results": [')
        self.write("f/pom.xml", pom("f", TOMCAT), **{"no-report": True})
        self.write("g/pom.xml", b"<project>")
        self.fake()
        maven = self.script()
        self.assertEqual(self.found, {("a/pom.xml", TOMCAT_NAME, ADVISORY)})
        self.assertEqual(self.rows(maven), {f"{p}/pom.xml": (True, []) for p in "bcdefg"})
        reasons = {r["pom"][0]: r["reason"] for r in maven["unresolved"]}
        for name, text in (("b", "max retries"), ("c", "status: 429"), ("d", "exit code 127"), ("e", "JSONDecodeError"), ("g", "could not be read")):
            self.assertIn(text, reasons[name])

    def test_a_library_without_a_version_is_named(self):
        self.write("part/pom.xml", pom("a", TOMCAT, PRIVATE), packages=[self.BAD, package("g:private", "")], exit=1)
        self.write("all/pom.xml", pom("b", PRIVATE), packages=[package("g:private", "")])
        self.write("unread/pom.xml", pom("c", TOMCAT), packages=[self.BAD], unread=True)
        self.fake()
        maven = self.script()
        self.assertEqual(self.rows(maven), {"part/pom.xml": (False, ["g:private"]), "all/pom.xml": (True, ["g:private"]),
                                            "unread/pom.xml": (True, [])})
        self.assertEqual({f[0] for f in self.found}, {"part/pom.xml"})

    def test_only_a_library_that_the_registry_does_not_know_is_left_out(self):
        lib, other = ("example", "lib", None), ("example", "other", None)
        self.write("lib/pom.xml", pom("lib"), packages=[package("g:a")])
        self.write("known/pom.xml", pom("known", lib), packages=[self.BAD], exit=1)
        self.write("module/pom.xml", pom("module", lib, TOMCAT), packages=[self.BAD], exit=1, unknown=[("example:lib", "1")])
        self.write("version/pom.xml", pom("version", lib, TOMCAT), packages=[self.BAD], exit=1, unknown=[("example:lib", "2")])
        self.write("two/pom.xml", pom("two", lib, other), packages=[package("g:a")], unknown=[("example:lib", "1"), ("example:other", "")])
        # The unknown library is one of a dependency's own, and also a direct one elsewhere: leaving it out helps nothing.
        self.write("deep/pom.xml", pom("deep", TOMCAT), unknown=[("example:lib", "1")], transitive=True)
        self.write("deeper/pom.xml", pom("deeper", TOMCAT), unknown=[("g:nowhere-direct", "1")], transitive=True)
        self.fake()
        maven = self.script()
        self.assertEqual({f[0] for f in self.found}, {"known/pom.xml", "module/pom.xml", "version/pom.xml"})
        self.assertEqual(self.rows(maven), {"version/pom.xml": (False, ["example:lib"]), "two/pom.xml": (False, ["example:other"]),
                                            "deep/pom.xml": (True, []), "deeper/pom.xml": (True, [])})
        self.assertIn("g:nowhere-direct", maven["unresolved"][1]["reason"] + maven["unresolved"][0]["reason"])

    def test_what_is_finished_in_time_is_kept(self):
        self.write("fast/pom.xml", pom("a", TOMCAT), packages=[self.BAD], exit=1)
        self.write("slow/pom.xml", pom("b", TOMCAT), sleep=30)
        self.fake()
        self.env["OSV_MAVEN_TIMEOUT"] = "3"
        maven = self.script()
        self.assertEqual(self.found, {("fast/pom.xml", TOMCAT_NAME, ADVISORY)})
        self.assertEqual(self.rows(maven), {"slow/pom.xml": (True, [])})
        self.assertIn("3 s", maven["unresolved"][0]["reason"])

    def test_the_first_scan_keeps_its_result_whatever_the_second_one_does(self):
        self.write("a/pom.xml", pom("a", TOMCAT))
        self.write("package-lock.json", "{}")
        first = {"results": [self.result("package-lock.json", package("x", "1", "V"), package("clean"))], "kept": 1}
        self.env["PATH"] = self.bin  # neither git nor osv-scanner
        os.symlink(shutil.which("git"), os.path.join(self.bin, "git"))
        maven = self.script(first)
        self.assertEqual(self.found, {("package-lock.json", "x", "V")})
        self.assertEqual(self.rows(maven), {"a/pom.xml": (True, [])})
        with open(os.path.join(self.reports, "osv.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"results": [self.result("package-lock.json", package("x", "1", "V"))], "kept": 1})

    def test_a_pom_the_first_scan_resolved_is_not_scanned_again(self):
        self.write("own/pom.xml", pom("own", ("g", "a", "1")), packages=[package("wrong", "1", "WRONG")], exit=1)
        self.write("lib/pom.xml", pom("lib", TOMCAT, ("g", "b", "1")))
        self.write("a/pom.xml", pom("a", TOMCAT), packages=[package(TOMCAT_NAME)])
        self.fake()
        first = {"results": [self.result("own/pom.xml", package("g:a")),
                             self.result("lib/pom.xml", package(TOMCAT_NAME, ""), package("g:b"))]}
        maven = self.script(first, f"failed resolution for {self.repo.lstrip('/')}/own/pom.xml: no such thing")
        self.assertEqual(maven["managed"], ["a/pom.xml"])
        self.assertEqual(self.found, set())
        self.assertEqual(self.rows(maven), {"own/pom.xml": (True, []), "lib/pom.xml": (False, [TOMCAT_NAME])})

    def test_an_exemption_needs_a_reason_and_covers_only_what_it_names(self):
        first = {"results": [self.result(f"{p}/pom.xml", package("g:a"), package("g:lib", "")) for p in "abcd"]}
        for p in "abcd":
            self.write(f"{p}/pom.xml", pom(p))
        self.write(osv_maven.IGNORE_FILE, "# a comment\na/pom.xml g:lib # private\nb/pom.xml g:other # private\nc/pom.xml g:lib\nd/pom.xml # all of it\n")
        self.fake()
        maven = self.script(first)
        self.assertEqual(sorted(self.rows(maven)), ["b/pom.xml", "c/pom.xml"])
        self.assertEqual([(r["pom"], r["exempt"]) for r in maven["exempt"]], [("a/pom.xml", "private"), ("d/pom.xml", "all of it")])
        self.assertEqual([n["line"] for n in maven["notes"]], [4])
        # The exemption of a library does not cover a pom of which nothing is known.
        maven = self.script(first, f"failed resolution for {self.repo.lstrip('/')}/a/pom.xml: no registry")
        self.assertIn("a/pom.xml", self.rows(maven))
        self.write("my #1/pom.xml", pom("s"))
        first["results"] += [self.result("my #1/pom.xml", package("g:a"), package("g:lib", ""))]
        self.write(osv_maven.IGNORE_FILE, "./a/pom.xml # dot\nmy #1/pom.xml g:lib # name\nb/pom.xml g:lib, g:a # comma\nx/pom.xml # no file\n**/pom.xml # no glob\n")
        maven = self.script(first)
        self.assertEqual([r["pom"] for r in maven["exempt"]], ["a/pom.xml", "my #1/pom.xml"])
        self.assertEqual([n["line"] for n in maven["notes"]], [3, 4, 5])

    def test_file_names(self):
        with open(os.path.join(self.dir, "outside.xml"), "w", encoding="utf-8") as f:
            f.write(pom("outside", TOMCAT))
        os.mkdir(os.path.join(self.repo, "link"))
        os.symlink(os.path.join(self.dir, "outside.xml"), os.path.join(self.repo, "link", "pom.xml"))
        subprocess.run(["git", "-C", self.repo, "add", "link/pom.xml"], check=True)
        self.write("caf\udce9/pom.xml".encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape"), pom("a", TOMCAT))
        self.write("b/pom.xml", pom("b", TOMCAT), packages=[self.BAD], exit=1)
        self.poms = {"b/pom.xml": self.poms["b/pom.xml"], "pom.xml": {"exit": 127}}
        self.fake()
        maven = self.script()
        self.assertEqual(self.found, {("b/pom.xml", TOMCAT_NAME, ADVISORY)})
        self.assertEqual(len(maven["managed"]), 2)  # not the link
        self.assertEqual(len(maven["unresolved"]), 1)


def run_block(name):
    """The `run: |` script of the step with this name, or the block `name: |-` (JQ_GH), from baseline.yml.

    The first step of that name from the dependencies job on: several jobs have a step `Verdict`."""
    with open(os.path.join(ROOT, ".github", "workflows", "baseline.yml"), encoding="utf-8") as f:
        text = f.read()
    at = text.index(f"  {name}: |-\n") if name == "JQ_GH" else text.index(
        "run: |\n", text.index(f"name: {name}\n", text.index("\n  dependencies:\n")))
    lines = text[text.index("\n", at) + 1:].split("\n")
    indent = len(lines[0]) - len(lines[0].lstrip())
    block = []
    for line in lines:
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            break
        block.append(line)
    return textwrap.dedent("\n".join(block)).rstrip("\n") + ("" if name == "JQ_GH" else "\n")


class Steps(Repository):
    """Runs the steps `osv-scanner` and `Verdict` of the dependencies job, and the gate."""

    def step(self, name, **env):
        output, summary = os.path.join(self.temp, "output"), os.path.join(self.temp, "summary")
        for path in (output, summary):
            open(path, "w", encoding="utf-8").close()
        run = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", run_block(name)], cwd=self.repo, check=False,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                             env={**os.environ, "RUNNER_TEMP": self.temp, "GITHUB_WORKSPACE": getattr(self, "workspace", self.repo), "GITHUB_OUTPUT": output,
                                  "GITHUB_STEP_SUMMARY": summary, "JQ_GH": run_block("JQ_GH"), **self.env, **env})
        with open(summary, encoding="utf-8") as f:
            self.summary = f.read()
        with open(output, encoding="utf-8") as f:
            return run.returncode, run.stdout, dict(line.split("=", 1) for line in f.read().splitlines())

    def job(self, mode="report", enforce="true"):
        """(scan log, verdict log, gate exit code, gate log) of one pull request."""
        target = os.path.join(self.temp, "security-baseline", "scripts")
        shutil.copytree(os.path.join(ROOT, "scripts"), target, dirs_exist_ok=True)
        return self.steps(mode, enforce)

    def steps(self, mode, enforce):
        code, scan, _ = self.step("osv-scanner", MAVEN_REGISTRY="")
        self.assertEqual(code, 0, scan)
        code, verdict, self.outputs = self.step("Verdict", FAIL_ON="high", ENFORCE=enforce, MAVEN_MANAGED=mode)
        self.assertEqual(code, 0, verdict)
        needs = {k: {"result": "success", "outputs": {}} for k in ("secrets", "iac", "sast", "workflows", "sbom")}
        needs["dependencies"] = {"result": "success", "outputs": self.outputs}
        code, gate, _ = self.step("Decide", EVENT="pull_request", ENFORCE=enforce, FAIL_ON="high", BASELINE_RULES="report",
                                  GRYPE="report", MAVEN_MANAGED=mode, RESULTS=json.dumps(needs))
        return scan, verdict, code, gate


class Workflow(Steps):
    def test_a_finding_of_the_second_scan_blocks_only_with_enforce(self):
        self.write("svc/pom.xml", pom("svc", TOMCAT), packages=[Script.BAD], exit=1)
        self.fake()
        _scan, verdict, code, gate = self.job("report")
        self.assertEqual((code, self.outputs["blocking"], self.outputs["reported"]), (0, "0", "1"))
        self.assertIn("::warning file=svc/pom.xml", verdict)
        self.assertIn(f"{TOMCAT_NAME}@11.0.27 {ADVISORY}", gate)
        self.assertEqual(self.job("enforce", "false")[2], 0)
        _scan, verdict, code, _gate = self.job("enforce")
        self.assertEqual((code, self.outputs["blocking"]), (1, "1"))
        self.assertIn("::error file=svc/pom.xml", verdict)

    def test_a_finding_that_the_first_scan_has_too_blocks_as_before(self):
        self.write("svc/pom.xml", pom("svc", TOMCAT), packages=[Script.BAD], exit=1)
        self.write("own/pom.xml", pom("own", (*TOMCAT[:2], "11.0.27")))
        self.fake(results=[self.result("own/pom.xml", Script.BAD)], exit=1)
        self.assertEqual((self.job("report")[2], self.outputs["blocking"], self.outputs["reported"]), (1, "1", "0"))

    def test_an_unchecked_pom_is_named_and_blocks_only_with_enforce(self):
        self.write("svc/pom.xml", pom("svc", TOMCAT), exit=127, log="failed resolution for PATH: no registry")
        self.write("other/pom.xml", pom("other", TOMCAT), packages=[Script.BAD], exit=1)
        self.fake()
        _scan, verdict, code, gate = self.job("report")
        self.assertEqual((code, self.outputs["unresolved"]), (0, "1"))
        self.assertTrue(verdict.startswith("::warning file=svc/pom.xml"), verdict)  # before the findings
        self.assertIn("::warning title=gate report (pom.xml not checked)::1 pom.xml file was not (fully) checked: svc/pom.xml", gate)
        self.assertIn("other/pom.xml", verdict)
        self.assertEqual(self.job("enforce", "false")[2], 0)
        _scan, verdict, code, gate = self.job("enforce")
        self.assertEqual(code, 1)
        self.assertIn("::error title=gate blocked by dependencies (pom.xml not checked, maven-managed: enforce)::1 pom.xml file was not (fully) checked: svc/pom.xml", gate)
        self.assertIn("blocked by dependencies::1 advisory", gate)
        self.write(osv_maven.IGNORE_FILE, "svc/pom.xml # not built\nother/pom.xml # not an ignore list for findings\n")
        self.assertIn("blocked by dependencies::1 advisory", self.job("enforce")[3])
        self.assertEqual((self.outputs["unresolved"], self.outputs["blocking"]), ("0", "1"))

    def test_a_pom_of_the_first_scan_that_failed_behind_a_finding_is_named_and_never_blocks(self):
        self.write("own/pom.xml", pom("own", ("g", "a", "1")))
        self.fake(results=[self.result("own/pom.xml", package("g:a"))], exit=1,
                  log=f"failed resolution for {self.repo.lstrip('/')}/own/pom.xml: not there")
        _scan, _verdict, code, gate = self.job("enforce")
        self.assertEqual(code, 0)
        self.assertIn("own/pom.xml", gate)

    def test_a_broken_or_missing_script_does_not_fail_the_job_in_report_mode(self):
        self.write("package-lock.json", "{}")
        self.write("reports/osv.json", "{}")
        self.write("reports/osv-maven.json", '{"managed": [], "unresolved": [], "exempt": [], "notes": []}')
        self.fake(results=[self.result("package-lock.json", package("x", "1", "V", "5.0"), package("clean"))], exit=1)
        code, gate = self.steps("report", "true")[2:]
        self.assertEqual((code, self.outputs["unresolved"]), (0, "1"))
        self.assertIn("every pom.xml", gate)
        self.read()
        self.assertEqual(self.found, {("package-lock.json", "x", "V")})
        self.assertEqual(self.steps("enforce", "true")[2], 1)

    def test_a_killed_script_does_not_fail_the_job_in_report_mode(self):
        self.write("svc/pom.xml", pom("svc", TOMCAT), kill=True)
        self.write("package-lock.json", "{}")
        self.fake(results=[self.result("package-lock.json", package("x", "1", "V", "5.0"), package("clean"))], exit=1)
        _scan, _verdict, code, gate = self.job("report")
        self.assertEqual((code, self.outputs["unresolved"]), (0, "1"))
        self.assertIn("every pom.xml", gate)
        self.read()
        self.assertEqual(self.found, {("package-lock.json", "x", "V")})

    def test_a_workspace_behind_a_symbolic_link_does_not_block_in_report_mode(self):
        self.write("svc/pom.xml", pom("svc", TOMCAT), packages=[Script.BAD], exit=1)
        self.write("package-lock.json", "{}")
        self.fake(results=[self.result("package-lock.json", package("x", "1", "V", "9.9"))], exit=1)
        link = os.path.join(self.dir, "link")
        os.symlink(self.repo, link)
        self.workspace = link
        _scan, verdict, code, _gate = self.job("report")
        self.assertEqual((code, self.outputs["blocking"], self.outputs["reported"]), (1, "1", "1"))
        self.assertIn("file=svc/pom.xml", verdict)
        self.assertIn("file=package-lock.json", verdict)

    def test_a_crash_of_the_first_scan_still_fails_the_job(self):
        self.fake(exit=127)
        self.assertEqual(self.step("osv-scanner", MAVEN_REGISTRY="")[0], 127)

    def test_the_log_gives_no_workflow_command(self):
        evil = "::error::from the repository\n::stop-commands::x\n::x::\n::error::again"
        self.write("svc/pom.xml", pom("svc", TOMCAT), exit=127, log=evil + "\nfailed resolution for PATH: ::error::reason")
        self.fake(log=evil)
        scan, verdict, _code, gate = self.job("report")
        active, token = [], None
        for line in scan.splitlines():
            if token:
                token = None if line == f"::{token}::" else token
            elif line.startswith("::stop-commands::"):
                token = line.removeprefix("::stop-commands::")
            elif line.startswith("::"):
                active.append(line)
        self.assertEqual((active, token), ([], None))
        self.assertEqual(scan.count("::error::from the repository"), 2)
        for log in (verdict, gate):
            self.assertFalse([line for line in log.splitlines() if line.startswith("::error")])

    def test_defectdojo_closes_findings_only_when_every_pom_was_checked(self):
        with open(os.path.join(self.bin, "curl"), "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\ncat > /dev/null\necho "$@" >> "$CURL_LOG"\nprintf 201\n')
        os.chmod(os.path.join(self.bin, "curl"), 0o755)
        with open(os.path.join(self.reports, "osv.json"), "w", encoding="utf-8") as f:
            f.write("{}")
        for unresolved, close in (("0", "true"), ("2", "false"), ("", "false")):
            calls = os.path.join(self.temp, "curl" + unresolved)
            code, log, _ = self.step("reimport-scan", PATH=self.bin + os.pathsep + os.environ["PATH"], CURL_LOG=calls, DD_URL="http://127.0.0.1",
                                     DD_TOKEN="t", PRODUCT="p", PRODUCT_TYPE="t", REPO="o/r", OWNER="o", REF_NAME="main", SHA="0",
                                     RUN_URL="u", REPO_URL="u", SECRETS_SCOPE="full", OSV_UNRESOLVED=unresolved)
            with open(calls, encoding="utf-8") as f, self.subTest(unresolved):
                self.assertEqual(code, 0, log)
                self.assertRegex(f.read(), re.compile(f"osv.json.*close_old_findings={close} "))
                self.assertEqual("::warning title=DefectDojo closes no" in log, close == "false")


@unittest.skipUnless(shutil.which("osv-scanner") or os.environ.get("OSV_LIVE") == "1", "osv-scanner is not on PATH")
class Live(Steps):
    def test_a_pom_without_versions_is_resolved_and_its_neighbours_ignore_list_stays_its_own(self):
        self.write("service/pom.xml", pom("service", TOMCAT))
        self.write("trial/pom.xml", pom("trial", TOMCAT))
        self.write("trial/osv-scanner.toml", f'[[IgnoredVulns]]\nid = "{ADVISORY}"\nreason = "test"\n')
        # The control: osv-scanner alone finds nothing and does not fail. When this fails after an upgrade of
        # osv-scanner, it resolves such a pom itself and the second scan can go.
        plain = subprocess.run(["osv-scanner", "scan", "source", "-r", "--format", "json", "."], cwd=self.repo, check=False,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.assertEqual((plain.returncode, json.loads(plain.stdout)["results"]), (0, []))
        self.assertEqual(self.job("enforce")[2], 1)
        maven = self.read()
        self.assertEqual({(p, n) for p, n, a in self.found if a == ADVISORY}, {("service/pom.xml", TOMCAT_NAME)})
        self.assertEqual((maven["managed"], maven["unresolved"]), (["service/pom.xml", "trial/pom.xml"], []))

    def test_what_cannot_be_resolved_is_named_and_the_rest_is_checked(self):
        private = ("com.example.security-baseline", "no-parent", "1.0")
        managed = "<dependencyManagement><dependencies>" + "".join(
            f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId><version>{v}</version></dependency>"
            for g, a, v in (("com.example.security-baseline", "managed-by-parent", "1.0"), ("example", "lib", "1"),
                            ("org.apache.calcite", "calcite-core", "1.2.0-incubating"))) + "</dependencies></dependencyManagement>"
        root = pom("root", more="<packaging>pom</packaging>" + managed).replace("<artifactId>root</artifactId><version>1<", "<artifactId>root</artifactId><version>1.0<")
        in_root = {"parent": ("example", "root", "1.0"), "relative": "../root/any-name.xml"}
        self.write("root/any-name.xml", root)  # a parent of another name
        self.write("lib/pom.xml", pom("lib", TOMCAT))
        bom = {"more": "<dependencyManagement><dependencies><dependency><groupId>example</groupId><artifactId>bom</artifactId>"
                       "<version>1</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement>"}
        self.write("bom/pom.xml", f"<project><groupId>example</groupId><artifactId>bom</artifactId><version>1</version><packaging>pom</packaging>{managed}</project>")
        self.write("pom.xml", "<project><groupId>example</groupId><artifactId>modules</artifactId><version>1</version><packaging>pom</packaging>"
                              "<modules><module>bom</module><module>app</module><module>calcite</module></modules></project>")
        self.write("app/pom.xml", pom("app", ("example", "lib", None), TOMCAT, **bom))  # a module of this repository
        self.write("private/pom.xml", pom("private", PRIVATE, TOMCAT))
        self.write("named/pom.xml", pom("named", TOMCAT, **in_root))
        self.write("no-parent/pom.xml", pom("no-parent", TOMCAT, parent=private))
        self.write("typed/pom.xml", pom("typed", (*TOMCAT, "<type>pom</type>")))
        # A pom.xml of the repository that only claims to be a public library, here in the very version that is used.
        self.write("docs/pom.xml", "<project><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>4.2.0</version></project>")
        self.write("svc:api/pom.xml", pom("web", ("org.springframework.boot", "spring-boot-starter-web", None)))
        # A public library (with an advisory of its own) that needs a library no registry has.
        self.write("calcite/pom.xml", pom("calcite", ("org.apache.calcite", "calcite-core", None), TOMCAT, **bom))
        self.job("report")
        maven = self.read()
        self.assertEqual({p for p, _n, a in self.found if a == ADVISORY},
                         {f"{p}/pom.xml" for p in ("lib", "app", "private", "named", "typed", "svc:api")})
        self.assertEqual(self.rows(maven), {"no-parent/pom.xml": (True, []), "calcite/pom.xml": (True, []),
                                            "private/pom.xml": (False, [":".join(PRIVATE[:2])])})
        self.assertIn("org.pentaho:pentaho-aggdesigner-algorithm", next(r["reason"] for r in maven["unresolved"] if r["pom"] == "calcite/pom.xml"))
        self.assertIn("status: 404", next(r["reason"] for r in maven["unresolved"] if r["pom"] == "no-parent/pom.xml"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
