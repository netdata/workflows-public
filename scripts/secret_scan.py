#!/usr/bin/env python3
"""Scan only PR commits and complete changed blobs, using trusted central policy.

No PR checkout or execution. Fetch only selected commits, their immediate
parents and the baseline, without blobs/tags; never walk base history.
Exit 0 = clean, 1 = new secrets, 2 = incomplete. Requires Python stdlib only.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
import urllib.request

LEAK_RC = 42  # Internal gitleaks code; its ordinary error code is 1.
MAX_COMMITS = 4096  # Distinct requested source commits, including baseline/head/parents.
FETCH_CHUNK = 200
BLOB_FETCH_CHUNK = 500
NETWORK_ATTEMPTS = 3
NETWORK_TIMEOUT = 60
RETRY_BACKOFF = 0.25
EXCEPTION_SCHEME = "netdata-secret-scan-exception-v1"
SHA_RE = re.compile(r"[0-9a-f]{40}\Z")
SLUG_RE = re.compile(r"[A-Za-z0-9_.-]+\Z")
EXCEPTION_RE = re.compile(r"sha256:([0-9a-f]{64})(?:\s+#.*)?\Z")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
LEAK_LINE_RE = re.compile(r"(?:(?:[1-9]|1[0-2]):[0-5][0-9](?:AM|PM) )?(?:WRN )?leaks found: ([0-9]+)")
LOG_OPTS = ["--diff-merges=first-parent", "--no-renames", "--text", "--no-textconv", "--no-ext-diff"]


class ScanError(Exception):
    """An incomplete scan must fail independently of findings."""


def write_summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def load_config():
    def need(name):
        value = os.environ.get(name, "")
        if not value:
            raise ScanError("missing environment variable " + name)
        return value

    event = need("GITHUB_EVENT_NAME")
    if event not in ("pull_request_target", "merge_group"):
        raise ScanError("unsupported event")
    slug = need("GITHUB_REPOSITORY")
    parts = slug.split("/")
    if len(parts) != 2 or any(p in (".", "..") or not SLUG_RE.fullmatch(p) for p in parts):
        raise ScanError("invalid repository name")
    base, head = need("BASE_SHA"), need("HEAD_SHA")
    if not (SHA_RE.fullmatch(base) and SHA_RE.fullmatch(head)):
        raise ScanError("invalid event commit SHA")
    server = need("GITHUB_SERVER_URL").rstrip("/")
    scheme = urllib.parse.urlsplit(server).scheme
    if scheme not in ("https", "file"):  # file:// supports offline regression fixtures.
        raise ScanError("unsupported server URL scheme")
    policy = os.path.abspath(need("POLICY_DIR"))
    binary = os.path.abspath(need("GITLEAKS_BIN"))
    if not os.access(binary, os.X_OK) or not os.path.isfile(os.path.join(policy, "gitleaks.toml")):
        raise ScanError("scanner or central config is missing")
    return dict(event=event, slug=slug, owner=parts[0].lower(), repo=parts[1].lower(),
                base=base, head=head, server=server, scheme=scheme, policy=policy,
                gitleaks=binary, token=os.environ.get("SCAN_TOKEN", ""),
                api=os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/"),
                tmp=need("RUNNER_TEMP"))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def compare_page(url, headers):
    for attempt in range(NETWORK_ATTEMPTS):
        try:
            with urllib.request.build_opener(NoRedirect).open(
                    urllib.request.Request(url, headers=headers), timeout=NETWORK_TIMEOUT) as response:
                return json.loads(response.read(32 * 1024 * 1024))
        except (OSError, ValueError):
            if attempt + 1 == NETWORK_ATTEMPTS:
                raise ScanError("compare API request failed after %d attempts" % NETWORK_ATTEMPTS) from None
            time.sleep(RETRY_BACKOFF * (attempt + 1))


def comparison_from_api(cfg):
    """Paginate commit identities, never the API's capped file/patch list."""
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "secret-scan"}
    if cfg["token"] and urllib.parse.urlsplit(cfg["api"]).scheme == "https":
        headers["Authorization"] = "Bearer " + cfg["token"]
    commits, baseline, count, page = set(), None, None, 1
    while count is None or len(commits) < count:
        url = "%s/repos/%s/compare/%s...%s?per_page=100&page=%d" % (
            cfg["api"], cfg["slug"], cfg["base"], cfg["head"], page)
        try:
            data = compare_page(url, headers)
            sha, ahead = data["merge_base_commit"]["sha"], data["ahead_by"]
            batch = [item["sha"] for item in data["commits"]]
            if not SHA_RE.fullmatch(sha) or type(ahead) is not int or ahead < 0:
                raise ValueError
            if ahead + 1 > MAX_COMMITS:
                raise ScanError("PR commits plus baseline exceed the %d source-commit limit" % MAX_COMMITS)
            if count is None:
                baseline, count = sha, ahead
            if sha != baseline or ahead != count or len(batch) != min(100, count - len(commits)):
                raise ValueError
            if any(not SHA_RE.fullmatch(item) for item in batch) or len(set(batch)) != len(batch) or commits.intersection(batch):
                raise ValueError
            commits.update(batch)
        except (OSError, ValueError, KeyError, TypeError):
            raise ScanError("compare API commit list is unavailable or incomplete") from None
        page += 1
    if commits and cfg["head"] not in commits:
        raise ScanError("compare API commit list does not include the event head")
    if not commits and baseline != cfg["head"]:
        raise ScanError("empty compare API commit list does not end at the merge base")
    if cfg["event"] == "merge_group" and baseline != cfg["base"]:
        raise ScanError("merge group base is not an ancestor of its head")
    return baseline, commits


def git_env(cfg, home):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": home, "LC_ALL": "C",
           "TMPDIR": cfg["tmp"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": cfg["scheme"],
           "GIT_LITERAL_PATHSPECS": "1", "GIT_NO_REPLACE_OBJECTS": "1"}
    if cfg["token"] and cfg["scheme"] == "https":
        auth = base64.b64encode(("x-access-token:" + cfg["token"]).encode()).decode()
        print("::add-mask::" + auth, flush=True)
        env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="http.%s/.extraheader" % cfg["server"],
                   GIT_CONFIG_VALUE_0="AUTHORIZATION: basic " + auth)
    return env


def git(repo, args, env, data=None, allowed=(0,)):
    network = args[0] == "fetch"
    attempts = NETWORK_ATTEMPTS if network else 1
    for attempt in range(attempts):
        try:
            proc = subprocess.run(["git", "-c", "gc.auto=0", "-c", "protocol.version=2",
                                   "-c", "fetch.negotiationAlgorithm=noop", "-C", repo] + args,
                                  env=env, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  timeout=NETWORK_TIMEOUT if network else None)
        except subprocess.TimeoutExpired:
            if attempt + 1 == attempts:
                raise ScanError("git fetch timed out after %d attempts" % attempts) from None
        else:
            if proc.returncode in allowed:
                return proc.stdout
            if attempt + 1 == attempts:
                # Stderr may contain untrusted paths or content; never log it.
                raise ScanError("git %s failed after %d attempt(s) (exit %d)" %
                                (args[0], attempts, proc.returncode))
        time.sleep(RETRY_BACKOFF * (attempt + 1))


def commit_parents(raw):
    lines = raw.split(b"\n\n", 1)[0].split(b"\n")
    if not lines or not lines[0].startswith(b"tree ") or not SHA_RE.fullmatch(lines[0][5:].decode("ascii")):
        raise ScanError("invalid commit tree header")
    parents = []
    for line in lines[1:]:
        if not line.startswith(b"parent "):
            break
        parent = line[7:].decode("ascii")
        if not SHA_RE.fullmatch(parent):
            raise ScanError("invalid commit parent")
        parents.append(parent)
    return parents


def fetch_graph(repo, shas, graph, env):
    wanted = sorted(set(shas) - graph.keys())
    if len(graph) + len(wanted) > MAX_COMMITS:
        raise ScanError("requested source commits exceed the %d total limit (PR, baseline, head and immediate parents)" % MAX_COMMITS)
    for offset in range(0, len(wanted), FETCH_CHUNK):
        batch = wanted[offset:offset + FETCH_CHUNK]
        git(repo, ["fetch", "--quiet", "--depth=1", "--filter=blob:none", "--no-tags",
                   "--no-write-fetch-head", "--no-recurse-submodules", "--stdin", "origin"], env,
            data=("\n".join(batch) + "\n").encode("ascii"))
        types = git(repo, ["cat-file", "--batch-all-objects", "--batch-check=%(objecttype)"],
                    dict(env, GIT_NO_LAZY_FETCH="1"))
        if b"blob" in types.split():
            raise ScanError("server ignored blob filter during commit fetch")
        for sha in batch:
            raw = git(repo, ["cat-file", "commit", sha], scanner_env(env))
            graph[sha] = commit_parents(raw)
    # Depth-one requests also mark previously fetched commits shallow. Restore the
    # exact frontier from raw parent headers; never traverse an unavailable object.
    shallow = {sha for sha, parents in graph.items() if any(p not in graph for p in parents)}
    path = os.path.join(repo, "shallow")
    with open(path, "w", encoding="ascii") as fh:
        fh.write("".join(sha + "\n" for sha in sorted(shallow)))
    return shallow


def bounded_history(repo, cfg, baseline, commits, env):
    graph = {}
    fetch_graph(repo, commits | {baseline, cfg["head"]}, graph, env)
    # Git needs immediate parent objects to read merge headers, but first-parent
    # diffs need no parent ancestry or merge-base reconstruction.
    fetch_graph(repo, {p for sha in commits for p in graph[sha]}, graph, env)
    refs = "".join("create refs/scan/%s %s\n" % (sha, sha) for sha in sorted(commits))
    git(repo, ["update-ref", "--stdin"], env, data=refs.encode("ascii"))
    print("Bounded fetch: %d commit(s); scanning %d PR commit(s)." % (len(graph), len(commits)))
    return graph


def scanner_env(env):
    """Gitleaks reads local objects only, without credentials or fetch protocols."""
    clean = {key: value for key, value in env.items()
             if key not in ("GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS")
             and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
    clean.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    return clean


def validate_commit_set(repo, commits, log_opts, env):
    walked = git(repo, ["log", "--format=%H", "--no-patch"] + log_opts, scanner_env(env)).decode().splitlines()
    if len(walked) != len(commits) or set(walked) != commits:
        raise ScanError("history traversal does not match the PR commit set")


def preflight(repo, root, name, log_opts, env):
    # Every blob is bulk-fetched first; a preflight must never fetch implicitly.
    path = os.path.join(root, name + "-preflight.err")
    with open(path, "xb") as err:
        proc = subprocess.run(["git", "-C", repo, "log", "-p"] + log_opts,
                              env=scanner_env(env), stdout=subprocess.DEVNULL, stderr=err)
    if proc.returncode or os.path.getsize(path):
        raise ScanError("git %s preflight failed" % name)


def changed_files(repo, old, new, env, renames=True):
    raw = git(repo, ["diff-tree", "-r", "-z", "-M" if renames else "--no-renames", "--raw", "--no-abbrev", "--no-textconv",
                     "--no-ext-diff", old, new], scanner_env(env))
    tokens, entries, i = raw.split(b"\0"), [], 0
    while i < len(tokens) and tokens[i]:
        fields = tokens[i].split(b" ")
        i += 1
        if len(fields) != 5 or not fields[0].startswith(b":"):
            raise ScanError("invalid diff-tree output")
        old_mode, new_mode, old_oid, new_oid, status = [f.decode("ascii") for f in fields]
        count = 2 if status[0] in "RC" else 1
        paths = tokens[i:i + count]
        i += count
        if len(paths) != count or not all(paths):
            raise ScanError("truncated diff-tree output")
        entries.append(dict(old_mode=old_mode[1:], mode=new_mode, old_oid=old_oid,
                            oid=new_oid, status=status[0], old_path=paths[0], path=paths[-1]))
    return entries


def opaque_name(index, path):
    # Preserve only suffixes needed by central path-dependent rules, never PR names.
    name = path.rsplit(b"/", 1)[-1].lower()
    suffix = b""
    for ext in (b".php", b".tf", b".hcl", b".yaml", b".yml", b".p12", b".pfx"):
        if name.endswith(ext):
            suffix = ext
    if name.endswith(b"nuget.config"):
        suffix = b".nuget.config"
    return "%08d%s" % (index, suffix.decode("ascii"))


def diff_oids(entries):
    return {oid for entry in entries for mode, oid in
            ((entry["old_mode"], entry["old_oid"]), (entry["mode"], entry["oid"]))
            if mode != "160000" and oid != "0" * 40}


def ensure_blobs(repo, oids, env):
    wanted = sorted(set(oids))
    if not wanted:
        return
    data = ("\n".join(wanted) + "\n").encode("ascii")
    args = ["cat-file", "--batch-check=%(objectname) %(objecttype)"]
    offline = scanner_env(env)
    checked = git(repo, args, offline, data=data).splitlines()
    if len(checked) != len(wanted):
        raise ScanError("incomplete blob inventory")
    missing = []
    for oid, line in zip(wanted, checked):
        if line == (oid + " missing").encode("ascii"):
            missing.append(oid)
        elif line != (oid + " blob").encode("ascii"):
            raise ScanError("required object is not a blob")
    for offset in range(0, len(missing), BLOB_FETCH_CHUNK):
        batch = missing[offset:offset + BLOB_FETCH_CHUNK]
        git(repo, ["fetch", "--quiet", "--filter=blob:none", "--no-tags", "--no-write-fetch-head",
                   "--no-recurse-submodules", "--stdin", "origin"], env,
            data=("\n".join(batch) + "\n").encode("ascii"))
    if git(repo, args, offline, data=data).splitlines() != [
            (oid + " blob").encode("ascii") for oid in wanted]:
        raise ScanError("required blob is unavailable after bulk fetch")


def prepare_changes(repo, baseline, head, commits, graph, env):
    raw = {(baseline, head): changed_files(repo, baseline, head, env, renames=False)}
    for sha in commits:
        parent = graph[sha][0] if graph[sha] else git(
            repo, ["hash-object", "-w", "-t", "tree", "--stdin"], scanner_env(env), data=b"").decode().strip()
        raw[(parent, sha)] = changed_files(repo, parent, sha, env, renames=False)
    ensure_blobs(repo, {oid for entries in raw.values() for oid in diff_oids(entries)}, env)
    changes = changed_files(repo, baseline, head, env)
    blobs = {(head, entry["path"]): entry["oid"] for entry in changes
             if entry["status"] != "D" and entry["mode"] != "160000"}
    for (parent, sha), entries in raw.items():
        if sha in commits:
            for entry in entries:
                if entry["status"] != "D" and entry["mode"] != "160000":
                    blobs[(sha, entry["path"])] = entry["oid"]
    return changes, [(key, key[1], oid) for key, oid in sorted(blobs.items())]


def blob_value(repo, oid, env):
    """Filename-only rules have no Secret field; bind their complete content."""
    digest = hashlib.sha256()
    with subprocess.Popen(["git", "-C", repo, "cat-file", "blob", oid], env=scanner_env(env),
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for chunk in iter(lambda: proc.stdout.read(1 << 20), b""):
            digest.update(chunk)
        if proc.wait():
            raise ScanError("cannot identify content for filename-only finding")
    return "blob-sha256:" + digest.hexdigest()


def validate_stderr(lines, findings_count):
    counts = []
    for line in lines:
        if not line.strip():
            continue
        match = LEAK_LINE_RE.fullmatch(line)
        if not match:
            raise ScanError("gitleaks reported an unexpected diagnostic; scan incomplete")
        counts.append(int(match[1]))
    if (counts and counts != [findings_count]) or (findings_count and not counts):
        raise ScanError("gitleaks warning count does not match its JSON report")


def run_gitleaks(cfg, root, repo, name, env, log_opts):
    report = os.path.join(root, name + ".json")
    cwd = os.path.join(root, "empty")
    args = [cfg["gitleaks"], "git", repo, "--no-banner", "--no-color", "--log-level", "warn",
            "--config", os.path.join(cfg["policy"], "gitleaks.toml"),
            "--gitleaks-ignore-path", cwd, "--ignore-gitleaks-allow", "--exit-code", str(LEAK_RC),
            "--report-format", "json", "--report-path", report]
    if log_opts:
        args += ["--log-opts", " ".join(log_opts)]
    with open(os.path.join(root, name + ".out"), "xb") as out, open(
            os.path.join(root, name + ".err"), "xb") as err:
        proc = subprocess.run(args, env=scanner_env(env), cwd=cwd, stdout=out, stderr=err)
    with open(os.path.join(root, name + ".err"), encoding="utf-8", errors="replace") as fh:
        lines = ANSI_RE.sub("", fh.read()).splitlines()
    if proc.returncode not in (0, LEAK_RC):
        raise ScanError("gitleaks %s failed or reported a partial scan (exit %d)" % (name, proc.returncode))
    try:
        os.chmod(report, 0o600)
        with open(report, encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, list) or bool(data) != (proc.returncode == LEAK_RC):
            raise ValueError
        for item in data:
            if not isinstance(item["File"], str) or not isinstance(item["RuleID"], str) or not isinstance(
                    item["Secret"], str) or not isinstance(item["StartLine"], int):
                raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise ScanError("gitleaks report is missing or inconsistent") from None
    validate_stderr(lines, len(data))
    return data


def scan_blobs(cfg, root, repo, blobs, name, env):
    if not blobs:
        return []
    ensure_blobs(repo, [oid for _, _, oid in blobs], env)
    mapping, entries = {}, []
    for i, (key, path, oid) in enumerate(blobs):
        opaque = opaque_name(i, path)
        mapping[opaque] = (key, oid)
        entries.append(("100644 blob %s\t%s\0" % (oid, opaque)).encode("ascii"))
    offline = scanner_env(env)
    tree = git(repo, ["mktree", "-z"], offline, data=b"".join(entries)).decode().strip()
    identity = dict(offline, GIT_AUTHOR_NAME="secret-scan", GIT_AUTHOR_EMAIL="secret-scan@invalid",
                    GIT_COMMITTER_NAME="secret-scan", GIT_COMMITTER_EMAIL="secret-scan@invalid",
                    GIT_AUTHOR_DATE="1700000000 +0000", GIT_COMMITTER_DATE="1700000000 +0000")
    commit = git(repo, ["commit-tree", tree], identity, data=b"Full blob scan\n").decode().strip()
    opts = LOG_OPTS + ["--root", "--no-walk", commit]
    preflight(repo, root, name, opts, offline)
    findings = run_gitleaks(cfg, root, repo, name, env, opts)
    for item in findings:
        if item.get("Commit") != commit or item["File"] not in mapping:
            raise ScanError("gitleaks reported an unknown synthetic blob")
        item["key"], oid = mapping[item["File"]]
        if not item["Secret"]:
            item["Secret"] = blob_value(repo, oid, env)
    return findings


def baseline_blob(repo, baseline, path, env):
    out = git(repo, ["ls-tree", "-z", baseline, "--", os.fsdecode(path)], scanner_env(env))
    if not out:
        return None
    fields, found_path = out.rstrip(b"\0").split(b"\t", 1)
    mode, kind, oid = fields.split()
    if found_path != path or kind != b"blob":
        return None
    return oid.decode("ascii")


def exception_id(cfg, rule, path, secret):
    payload = json.dumps([EXCEPTION_SCHEME, cfg["owner"] + "/" + cfg["repo"], rule, path, secret],
                         ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def load_exceptions(cfg):
    path = os.path.join(cfg["policy"], "exceptions", cfg["owner"], cfg["repo"] + ".gitleaksignore")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        return set()
    except (OSError, UnicodeError):
        raise ScanError("cannot read repository exception file") from None
    ids = set()
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = EXCEPTION_RE.fullmatch(line)
        if not match:
            raise ScanError("malformed exception at line %d" % number)
        ids.add(match[1])
    return ids


def report_leaks(cfg, records):
    print("::error::Secrets found: %d new finding(s)" % len(records))
    lines = ["## Secrets found", "Rotate real credentials. For false positives, add the matching line to",
             "`gitleaks/exceptions/%s/%s.gitleaksignore` in the policy repository." % (cfg["owner"], cfg["repo"]),
             "```"]
    for path, line, rule, digest in sorted(records):
        quoted = json.dumps(path, ensure_ascii=True).replace("`", "\\u0060")
        metadata = "rule=%s path=%s line=%d" % (json.dumps(rule), quoted, line)
        print("FINDING " + metadata + " exception=sha256:" + digest)
        lines.append("sha256:%s  # %s" % (digest, metadata))
    lines.append("```")
    write_summary("\n".join(lines))


def fresh_findings(cfg, root, repo, baseline, commits, graph, findings, env):
    if not findings:
        return []
    pairs, oids = {}, set()
    for item in findings:
        commit, path = item["key"]
        # Only non-first parents outside the API PR set can supply base content.
        bases = [baseline] + [parent for parent in graph[commit][1:] if parent not in commits]
        item["base_commits"] = list(dict.fromkeys(bases))
        for base in item["base_commits"]:
            pair = (base, commit)
            if pair not in pairs:
                pairs[pair] = changed_files(repo, base, commit, env, renames=False)
                oids.update(diff_oids(pairs[pair]))
    ensure_blobs(repo, oids, env)
    renames = {pair: {entry["path"]: entry["old_path"] for entry in changed_files(repo, *pair, env)
                      if entry["status"] in "RC"} for pair in pairs}
    before = {}
    for item in findings:
        commit, path = item["key"]
        item["sources"] = []
        for base in item["base_commits"]:
            for source in {path, renames[(base, commit)].get(path, path)}:
                key = (base, source)
                if key not in before:
                    before[key] = baseline_blob(repo, base, source, env)
                if before[key]:
                    item["sources"].append(key)
    blobs = [(key, key[1], oid) for key, oid in before.items() if oid]
    old_values = {}
    for item in scan_blobs(cfg, root, repo, blobs, "baseline", env):
        old_values.setdefault(item["key"], set()).add((item["RuleID"], item["Secret"]))
    return [item for item in findings if not any(
        (item["RuleID"], item["Secret"]) in old_values.get(source, set()) for source in item["sources"])]


def run(cfg, root):
    empty = os.path.join(root, "empty")
    os.mkdir(empty)
    env = git_env(cfg, empty)
    # Parse even for a clean/empty PR: malformed policy must always fail closed.
    exceptions = load_exceptions(cfg)
    baseline, commits = comparison_from_api(cfg)
    if cfg["event"] == "merge_group":
        baseline = cfg["base"]
    repo = os.path.join(root, "target.git")
    git(root, ["init", "--bare", "--quiet", repo], env)
    git(repo, ["remote", "add", "origin", "%s/%s.git" % (cfg["server"], cfg["slug"])], env)
    graph = bounded_history(repo, cfg, baseline, commits, env)
    _, content_blobs = prepare_changes(repo, baseline, cfg["head"], commits, graph, env)
    history_opts = LOG_OPTS + ["--no-walk", "--glob=refs/scan/*"]
    if commits:
        validate_commit_set(repo, commits, history_opts, env)
        preflight(repo, root, "history", history_opts, env)
    findings = run_gitleaks(cfg, root, repo, "history", env, history_opts) if commits else []
    # Each finding keeps its commit so historical rename sources can be resolved.
    for item in findings:
        if item.get("Commit") not in commits:
            raise ScanError("history finding outside PR commit range")
        item["path"] = item["File"].encode("utf-8", "surrogateescape")
        item["key"] = (item["Commit"], item["path"])
        if not item["Secret"]:
            oid = baseline_blob(repo, item["Commit"], item["path"], env)
            if not oid:
                raise ScanError("cannot identify content for filename-only history finding")
            ensure_blobs(repo, [oid], env)
            item["Secret"] = blob_value(repo, oid, env)

    result = scan_blobs(cfg, root, repo, content_blobs, "content", env)
    for item in result:
        item["path"] = item["key"][1]
    findings += result

    findings = fresh_findings(cfg, root, repo, baseline, commits, graph, findings, env)
    records = set()
    for item in findings:
        path = os.fsdecode(item["path"])
        digest = exception_id(cfg, item["RuleID"], path, item["Secret"])
        if digest not in exceptions:
            records.add((path, item["StartLine"], item["RuleID"], digest))
    if records:
        report_leaks(cfg, records)
        return 1
    print("No new secrets found.")
    return 0


def terminate(signum, frame):
    raise ScanError("terminated by signal %d" % signum)


def main():
    os.umask(0o077)
    sys.stdout.reconfigure(line_buffering=True)
    root = None
    result = 2
    try:
        cfg = load_config()
        root = tempfile.mkdtemp(prefix="secret-scan-", dir=cfg["tmp"])
        signal.signal(signal.SIGTERM, terminate)
        signal.signal(signal.SIGINT, terminate)
        result = run(cfg, root)
    except Exception as exc:
        # Unexpected exception values may contain secrets; log only the type/location.
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        message = str(exc) if isinstance(exc, ScanError) else "%s at line %d" % (type(exc).__name__, frame.lineno)
        print("::error::Secret scan incomplete: " + message)
        try:
            write_summary("## Secret scan incomplete\n" + message)
        except OSError:
            pass
    finally:
        if root:
            try:
                shutil.rmtree(root)
            except OSError:
                print("::error::Secret scan incomplete: cannot remove private runner files")
                result = 2
    return result


if __name__ == "__main__":
    sys.exit(main())
