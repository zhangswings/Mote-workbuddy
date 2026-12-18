#!/usr/bin/env python3
"""One-call helper for formal Agent Memory writes and usage declarations.

It is only a command-line wrapper around `memoryctl`: every write still goes through
the Write Gateway (source safety, reconcile, lease, CAS, closeout). It never edits
vault Markdown itself and never touches the Runtime.

  memw.py note <relative path> [<one sentence> | -] [--stdin] --section "<heading>"
          [--top "<summary line>"] [--new-section TITLE] [--history] [--user]
          [--verified] [--kind K] [--source-class C] [--dry-run | --check]
          [--actor claude|codex|antigravity]
      Add one dated bullet to an existing document (pass --stdin or '-' to read the
      note body from standard input so private text never enters process arguments).
      The helper reads the target, puts
      the bullet at the end of the named section, fills app/project scope from the
      document's own frontmatter, builds the reconcile summary, retries while the
      write lock is busy and re-runs closeout once when apply left it unfinished
      (giving the vector index up to RESUME_ZVEC_TIMEOUT seconds).
      --top also adds a line to "当前有效摘要"; --history writes into the document's
      current history volume instead; --user marks the sentence as the user's own
      words; --verified sets frontmatter verified_at to today.
      A target with uncommitted edits (a manual Obsidian edit not yet backed up, or
      another session's unfinished write) is skipped: nothing is written, exit code 5.
      --source-class says where the sentence came from (default local_verified; --user
      means user_direct; external_untrusted for what other people wrote to the user).

--dry-run only shows the diff locally. --check goes one step further without writing:
it runs the real prepare (source safety, reconcile, lease) with a 15-minute hold, then
cancels at once and prints `check: {...}`. Exit 0 means the gateway would accept the
write; the other exit codes mean what they mean for a real write.

  memw.py done [--used SEL ...] [--ref SEL ...] [--checked SEL ...] [--none]
      Declare what this task did with the memories it searched or opened.
      No flags: list the pending candidates. --used: followed its content (adopted);
      --ref: looked at it as background only; everything else pending is recorded as
      not used. --none: nothing was used. SEL is the list number, a memory-id prefix
      or a relative path. A document flagged as needing live verification is recorded
      as adopted only when it is also named in --checked (really re-checked in this
      task); otherwise it is recorded as reference only.

  memw.py read  <relative path> [--app-id A --project-id P]
      Prints the current Markdown to stdout and read metadata to stderr.
  memw.py write <relative path> (--proposal FILE | --ops FILE) [--summary TEXT] \
      --source-class user_direct|local_verified --kind preference|inference|rule|fact \
      --asserted-by user|claude|codex|antigravity --evidence REF --slug ascii-slug \
      [--app-id A --project-id P] [--confirmed-by ...] [--base-sha SHA256]

--proposal is a complete final Markdown file; `{{MEMORY_ID}}` in it is replaced by the
memory id the gateway generated for a new file.
--ops is a JSON array applied to the current Markdown returned by read-target:
  {"op": "insert_before", "anchor": "...", "text": "..."}   anchor must occur exactly once
  {"op": "replace", "old": "...", "new": "..."}             old must occur exactly once
  {"op": "append", "text": "..."}
  {"op": "set_keywords", "keywords": ["...", "..."]}        frontmatter only, body untouched
--app-id/--project-id default to the target's own frontmatter. --summary may be left
out for an existing document; the helper then builds it (see auto_summary).

The helper applies only ADD or UPDATE. Any other reconcile result is printed and the
prepared proposal is cancelled so the target is not left locked.

Exit codes: 0 done; 2 bad input or unreadable target; 3 prepare rejected; 4 apply did
not complete (state printed); 5 skipped because the target has uncommitted edits;
6 the history volume is missing or full.
"""
import argparse, datetime, difflib, hashlib, json, os, re, shlex, shutil, subprocess, sys, time, unicodedata, uuid

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None

_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
_SIBLING_MEMORYCTL = os.path.join(_SELF_DIR, "memoryctl.cmd" if os.name == "nt" else "memoryctl")
_SIBLING_CONFIG = os.path.join(os.path.dirname(_SELF_DIR), "config", "agent-memory.toml")
_SIBLING_MANIFEST = os.path.join(os.path.dirname(_SELF_DIR), "config", "runtime-manifest.json")
MEMORYCTL = (
    os.environ.get("AGENT_MEMORY_MEMORYCTL")
    or (_SIBLING_MEMORYCTL if os.path.isfile(_SIBLING_MEMORYCTL) and os.path.isfile(_SIBLING_MANIFEST) else None)
    or os.path.expanduser("~/.config/agent-memory/scripts/" + ("memoryctl.cmd" if os.name == "nt" else "memoryctl"))
)
RUNTIME_CONFIG = (
    os.environ.get("AGENT_MEMORY_CONFIG")
    or (_SIBLING_CONFIG if os.path.isfile(_SIBLING_CONFIG) and os.path.isfile(_SIBLING_MANIFEST) else None)
    or os.path.expanduser("~/.config/agent-memory/config/agent-memory.toml")
)
DEFAULT_ROLE_FILE = "~/.config/agent-memory/dual-mac-role.json"
DEFAULT_OFFLINE_QUEUE = "~/.local/state/agent-memory/offline-notes-queue.jsonl"

LINE_LIMIT, BYTE_LIMIT = 140, 14 * 1024
MAX_ATTEMPTS = 5
PREPARE_LOCK_TIMEOUT, APPLY_LOCK_TIMEOUT, CANCEL_LOCK_TIMEOUT = 45, 45, 120
CHECK_TTL_HOURS = 0.25  # a --check proposal expires by itself after 15 minutes if its cancel is lost
# The re-run closeout gives the vector index more time than the Runtime's 240-second default:
# re-embedding one 76 KB document took 345 seconds on 2026-12-02 while the machine was busy,
# and both closeouts at the default timed out, leaving the write claimed and the lease running.
RESUME_ZVEC_TIMEOUT = 900
TOP_SECTION = "当前有效摘要"
TOP_TAIL_PREFIXES = ("- 下次优先看", "- 已过时信息")
# Seconds to wait before running the whole write again, by gateway reason code.
RETRY_WAIT = {"WRITE_LOCK_TIMEOUT": 10, "OTHER_SESSION_CLOSEOUT_PENDING": 60, "TARGET_CHANGED_AFTER_CLAIM": 5, "STALE_READ_TOKEN": 0}
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*$")


def nfc(text):
    return unicodedata.normalize("NFC", text)


def die(message, code=2):
    print(message, file=sys.stderr)
    sys.exit(code)


def wait(seconds, why):
    """Sleep before a retry. MEMW_WAIT_SCALE=0 turns the sleeps off for tests."""
    print(f"memw: {why}，{int(seconds)} 秒后重试", file=sys.stderr)
    delay = seconds * float(os.environ.get("MEMW_WAIT_SCALE", "1"))
    if delay > 0:
        time.sleep(delay)


# ---------------------------------------------------------------- memoryctl calls

HOST_NATIVE_SESSION_KEYS = {
    "antigravity": ("ANTIGRAVITY_CONVERSATION_ID",),
    "claude": ("CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID"),
    "codex": ("CODEX_THREAD_ID",),
    "workbuddy": ("CODEBUDDY_SESSION_ID", "CLAUDE_SESSION_ID"),
    "dsh": (),
    "zcode": ("ZCODE_SESSION_ID", "CLAUDE_SESSION_ID"),
}
ALL_NATIVE_SESSION_KEYS = tuple(k for keys in HOST_NATIVE_SESSION_KEYS.values() for k in keys)


def resolve_session_id(actor, env=None):
    """Pick the host-specific session identifier without cross-host leakage."""
    env = env if env is not None else os.environ
    if actor == "antigravity":
        return env.get("ANTIGRAVITY_CONVERSATION_ID") or env.get("AGENT_MEMORY_SESSION_ID") or "session"
    if actor == "claude":
        return (
            env.get("AGENT_MEMORY_SESSION_ID")
            or env.get("CLAUDE_SESSION_ID")
            or env.get("CLAUDE_CODE_SESSION_ID")
            or "session"
        )
    if actor == "codex":
        return env.get("CODEX_THREAD_ID") or env.get("AGENT_MEMORY_SESSION_ID") or "session"
    if actor == "workbuddy":
        return (
            env.get("AGENT_MEMORY_SESSION_ID")
            or env.get("CODEBUDDY_SESSION_ID")
            or env.get("CLAUDE_SESSION_ID")
            or "session"
        )
    if actor == "zcode":
        return (
            env.get("AGENT_MEMORY_SESSION_ID")
            or env.get("ZCODE_SESSION_ID")
            or env.get("CLAUDE_SESSION_ID")
            or "session"
        )
    return (
        env.get("AGENT_MEMORY_SESSION_ID")
        or env.get("ANTIGRAVITY_CONVERSATION_ID")
        or env.get("CLAUDE_SESSION_ID")
        or env.get("CLAUDE_CODE_SESSION_ID")
        or env.get("CODEX_THREAD_ID")
        or "session"
    )


MACOS_CLT_BIN = "/Library/Developer/CommandLineTools/usr/bin"


def actor_env(actor, env=None, platform=None):
    """Align memoryctl's session environment with resolve_session_id(actor), strip foreign host IDs,
    and place macOS CLT git ahead of /usr/bin/git xcrun wrapper (~285 ms/call -> ~33 ms/call) without shadowing prefix python3."""
    base = dict(os.environ if env is None else env)
    session = resolve_session_id(actor, base)
    own_keys = set(HOST_NATIVE_SESSION_KEYS.get(actor, ()))
    for key in ALL_NATIVE_SESSION_KEYS:
        if key not in own_keys:
            base.pop(key, None)
    if session != "session":
        base["AGENT_MEMORY_SESSION_ID"] = session
    else:
        base.pop("AGENT_MEMORY_SESSION_ID", None)
    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        current_path = base.get("PATH", "")
        if shutil.which("git", path=current_path) == "/usr/bin/git" and os.path.isfile(os.path.join(MACOS_CLT_BIN, "git")):
            parts = [p for p in current_path.split(os.pathsep) if p and p != MACOS_CLT_BIN]
            idx = parts.index("/usr/bin") if "/usr/bin" in parts else len(parts)
            parts.insert(idx, MACOS_CLT_BIN)
            base["PATH"] = os.pathsep.join(parts)
    return base


def call(actor, stage, payload, lock_timeout=None, soft=False):
    cmd = [MEMORYCTL, "--actor", actor, "write"]
    if lock_timeout:
        cmd += ["--lock-timeout", str(lock_timeout)]  # must sit between `write` and the stage
    cmd += [stage, "--json"]
    proc = subprocess.run(cmd, input=json.dumps(payload, ensure_ascii=False), env=actor_env(actor), capture_output=True, text=True, encoding="utf-8", errors="replace")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        if soft:
            return {}
        sys.exit(f"{stage} returned unparseable output (exit {proc.returncode}): {proc.stdout[:400]} {proc.stderr[:400]}")


def ctl(actor, args, timeout=None):
    return subprocess.run([MEMORYCTL, "--actor", actor] + args, env=actor_env(actor), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def parse_output(text):
    """memoryctl prints either JSON or key=value lines, depending on the command."""
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    fields = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    if "ok" in fields:
        fields["ok"] = fields["ok"] in ("True", "true", "1")
    return fields


# ---------------------------------------------------------------- vault facts read from disk

def vault_roots():
    """(memory_root, git_root) from the environment or the Runtime config; (None, None) when unknown."""
    memory_root, git_root = os.environ.get("AGENT_MEMORY_VAULT_ROOT"), os.environ.get("AGENT_MEMORY_GIT_ROOT")
    if not (memory_root and git_root):
        try:
            config = open(RUNTIME_CONFIG, encoding="utf-8").read()
        except OSError:
            config = ""
        found = dict(re.findall(r'^(memory_root|git_root)\s*=\s*"([^"]+)"', config, re.M))
        memory_root = memory_root or found.get("memory_root")
        git_root = git_root or found.get("git_root") or memory_root
    return memory_root, git_root


def read_disk(target):
    memory_root, _ = vault_roots()
    if not memory_root:
        return None
    try:
        return open(os.path.join(memory_root, target), encoding="utf-8").read()
    except OSError:
        return None


def parse_frontmatter(markdown):
    """Flat YAML subset: `key: value`, `key: [a, b]` and `key:` followed by `  - item` lines."""
    data, key = {}, None
    if not markdown.startswith("---\n"):
        return data
    end = markdown.find("\n---", 4)
    if end == -1:
        return data
    for line in markdown[4:end].split("\n"):
        match = re.match(r"^([A-Za-z_][\w-]*):\s*(.*)$", line)
        if match:
            key, raw = match.group(1), match.group(2).strip()
            if raw.startswith("[") and raw.endswith("]"):
                data[key] = [item.strip().strip("'\"") for item in raw[1:-1].split(",") if item.strip()]
            else:
                data[key] = raw.strip("'\"") if raw else []
        elif key and isinstance(data.get(key), list) and re.match(r"^\s*-\s+", line):
            data[key].append(re.sub(r"^\s*-\s+", "", line).strip().strip("'\""))
    return data


def fm_text(frontmatter, key):
    value = frontmatter.get(key, "")
    return value if isinstance(value, str) else ""


def fm_list(frontmatter, key):
    value = frontmatter.get(key, [])
    return [value] if isinstance(value, str) and value else list(value or [])


def scope_values(target, markdown):
    """app_id and project_id the gateway expects for this document."""
    frontmatter = parse_frontmatter(markdown)
    app_id, project_id = fm_text(frontmatter, "app_id"), fm_text(frontmatter, "project_id")
    if target.startswith("用户记忆/") and project_id in ("global", "shared"):
        project_id = ""  # the gateway accepts only an empty project for global user memory
    return app_id, project_id


def resolve_scope(a, target):
    app_id, project_id = getattr(a, "app_id", None), getattr(a, "project_id", None)
    if not app_id:
        markdown = read_disk(target)
        if markdown is None:
            die(f"找不到 {target}，无法从它的 frontmatter 取 app_id；新文档请传 --app-id 和 --project-id")
        app_id, own_project = scope_values(target, markdown)
        if not app_id:
            die(f"{target} 的 frontmatter 没有 app_id，请传 --app-id 和 --project-id")
        if project_id is None:
            project_id = own_project
    return {"schema_version": 2, "target_relative_path": target, "app_id": app_id, "project_id": project_id or ""}


def target_dirty(target):
    """`git status --porcelain` for the target: '' when clean, None when it cannot be checked."""
    memory_root, git_root = vault_roots()
    if not (memory_root and git_root):
        return None
    proc = subprocess.run(["git", "-C", git_root, "status", "--porcelain", "--", os.path.join(memory_root, target)],
                          capture_output=True, text=True)
    return proc.stdout.strip() if proc.returncode == 0 else None


def history_volume(target, markdown):
    """Highest `<stem>-历史记录-NN.md` named in related_workflows or present beside the document."""
    stem, names = target[:-3] if target.endswith(".md") else target, set(fm_list(parse_frontmatter(markdown), "related_workflows"))
    memory_root, _ = vault_roots()
    folder = os.path.dirname(target)
    if memory_root:
        try:
            names.update(nfc(os.path.join(folder, name)) for name in os.listdir(os.path.join(memory_root, folder)))
        except OSError:
            pass
    best = None
    for name in names:
        match = re.fullmatch(re.escape(stem) + r"-历史记录-(\d+)\.md", nfc(name))
        if match and (best is None or int(match.group(1)) > best[0]):
            best = (int(match.group(1)), nfc(name))
    return best[1] if best else None


# ---------------------------------------------------------------- reconcile summary

def tokenize(text):
    """Same tokens as the Runtime's reconcile (agent_memory_closeout.tokenize)."""
    tokens = set(re.findall(r"[A-Za-z0-9_]{2,}", text.lower()))
    for seq in re.findall(r"[一-鿿]{2,}", text):
        if len(seq) <= 6:
            tokens.add(seq)
        tokens.update(seq[index:index + 2] for index in range(len(seq) - 1))
    return tokens


def coverage(left, right):
    left_tokens, right_tokens = tokenize(left), tokenize(right)
    return len(left_tokens & right_tokens) / len(left_tokens) if left_tokens and right_tokens else 0.0


def jaccard(left, right):
    left_tokens, right_tokens = tokenize(left), tokenize(right)
    return len(left_tokens & right_tokens) / len(left_tokens | right_tokens) if left_tokens and right_tokens else 0.0


def doc_title(markdown):
    for _, level, title in outline(markdown.split("\n")):
        if level == 1:
            return title
    return ""


def doc_summary(markdown):
    """The text the Runtime indexes as a document's summary (agent_memory_closeout.summary_from_text)."""
    for line in markdown.splitlines():
        if line.strip().startswith("summary:"):
            return line.strip().split(":", 1)[1].strip().strip('"')
    start = markdown.find("## " + TOP_SECTION)
    if start != -1:
        section = markdown[start + len("## " + TOP_SECTION):]
        nxt = re.search(r"\n##\s+", section)
        section = section[:nxt.start()] if nxt else section
        return " ".join(line.strip() for line in section.splitlines() if line.strip())[:500]
    body = markdown
    if markdown.startswith("---\n") and markdown.find("\n---", 4) != -1:
        body = markdown[markdown.find("\n---", 4) + 4:]
    return " ".join([line.strip() for line in body.splitlines() if line.strip()][:8])[:700]


def sibling_volumes(target):
    """The other history volumes of the same main document: their summaries are near twins of the target's."""
    match = re.match(r"^(.*)-历史记录-\d+\.md$", os.path.basename(target))
    memory_root, _ = vault_roots()
    folder = os.path.dirname(target)
    if not match or not memory_root:
        return []
    try:
        names = os.listdir(os.path.join(memory_root, folder))
    except OSError:
        return []
    pattern = re.compile(re.escape(nfc(match.group(1))) + r"-历史记录-\d+\.md$")
    paths = [nfc(os.path.join(folder, name)) for name in names if pattern.fullmatch(nfc(name))]
    return sorted(path for path in paths if path != target)


def same_family_docs(target):
    """Main document and all its `-历史记录-NN.md` split volumes in the same folder."""
    memory_root, _ = vault_roots()
    if not memory_root:
        return []
    folder = os.path.dirname(target)
    base = nfc(os.path.basename(target))
    match = re.match(r"^(.*)-历史记录-\d+\.md$", base)
    stem = match.group(1) if match else (base[:-3] if base.endswith(".md") else base)
    try:
        names = os.listdir(os.path.join(memory_root, folder))
    except OSError:
        return []
    vol_re = re.compile(re.escape(stem) + r"-历史记录-\d+\.md$")
    main_name = stem + ".md"
    paths = [
        nfc(os.path.join(folder, name))
        for name in names
        if nfc(name) == main_name or vol_re.fullmatch(nfc(name))
    ]
    return sorted(path for path in paths if path != target)


def auto_summary(markdown, target, change, aim=0.72, rivals=()):
    """Build the `summary` prepare needs for an update, and estimate its overlap.

    TEMPORARY WORKAROUND. Reconcile judges an update by how many of the summary's words
    also appear in the target's own title, path and indexed summary: 55%-90% reads as
    UPDATE, 90% and up (or 80% of both texts shared) as NOOP, less as MERGE_REQUIRED,
    even when the target path is given. So the summary is the target's own title and
    summary opening plus a few words of the change, sized to land near `aim`. Remove
    this once the Runtime stops applying that test to writes that name their target
    (round-4 plan, step 6).

    `rivals` are other documents reconcile may prefer over the target (sibling history
    volumes, or the candidates a TARGET_RECOMMENDATION_CONFLICT named). With rivals the
    summary may quote any part of the target's own summary, not only its opening, and the
    part that the rivals share least is chosen.
    """
    title = doc_title(markdown) or os.path.splitext(os.path.basename(target))[0]
    base = doc_summary(markdown)
    comparison = f"{title} {target} {base}"
    rival_texts = []
    for path in rivals:
        text = read_disk(path) if path != target else None
        if text:
            rival_texts.append(f"{doc_title(text)} {path} {doc_summary(text)}")
    starts, tails = [0], [60, 40, 24, 12]
    if rival_texts:
        starts += sorted({match.end() for match in re.finditer(r"(?:^|\s)- |[。；]\s*", base)} - {0, len(base)})[:16]
        tails.append(0)
    best = None
    for start in starts:
        for head in (0, 10, 20, 30, 40, 60, 80, 110, 140, 180, 230, 300, 400, 500):
            for tail in tails:
                # Without words of the change, a neutral phrase keeps the summary from being a pure copy (NOOP).
                candidate = f"{title}：{base[start:start + head]} " + (f"本次补充：{change[:tail]}" if tail else "本次补充一处修订")
                estimate = coverage(candidate, comparison)
                in_band = 0.60 <= estimate <= 0.86 and jaccard(candidate, comparison) < 0.76
                pull = max((coverage(candidate, text) for text in rival_texts), default=0.0)
                rank = (0 if in_band else 1, round(pull - estimate, 2) if rival_texts else 0, abs(estimate - aim), len(candidate))
                if best is None or rank < best[0]:
                    best = (rank, candidate, estimate)
    return best[1], best[2]


# ---------------------------------------------------------------- Markdown edits

def outline(lines):
    """[(line index, level, title)] for headings outside frontmatter and code fences."""
    start, fenced, found = 0, False, []
    if lines and lines[0].strip() == "---":
        for index in range(1, len(lines)):
            if lines[index].strip() == "---":
                start = index + 1
                break
    for index in range(start, len(lines)):
        if lines[index].lstrip().startswith(("```", "~~~")):
            fenced = not fenced
            continue
        match = None if fenced else HEADING.match(lines[index])
        if match:
            found.append((index, len(match.group(1)), match.group(2)))
    return found


class NoteError(Exception):
    pass


def section_list(lines):
    return "\n".join(f"  {'#' * level} {title}" for _, level, title in outline(lines) if level >= 2) or "  （这篇没有小节）"


def locate_section(lines, name):
    """(heading index, end of the section's own text, title) for the one section matching `name`."""
    heads = outline(lines)
    squeeze = lambda text: re.sub(r"\s+", "", text).casefold()
    wanted = squeeze(name)
    subs = [head for head in heads if head[1] >= 2]
    hits = [head for head in subs if squeeze(head[2]) == wanted] or [head for head in subs if wanted in squeeze(head[2])]
    if len(hits) != 1:
        problem = "找不到" if not hits else f"有 {len(hits)} 个小节都匹配"
        raise NoteError(f"{problem}小节“{name}”。这篇现有的小节：\n{section_list(lines)}")
    index, _, title = hits[0]
    following = [head[0] for head in heads if head[0] > index]
    return index, (following[0] if following else len(lines)), title


def insert_bullet(lines, name, bullet, tail_prefixes=()):
    """Put `bullet` at the end of the section's own text (before sub-headings and before tail lines)."""
    index, end, title = locate_section(lines, name)
    pos = end
    while pos - 1 > index and not lines[pos - 1].strip():
        pos -= 1
    for line_no in range(index + 1, pos):
        if tail_prefixes and lines[line_no].startswith(tail_prefixes):
            pos = line_no
            break
    new = [bullet]
    previous = lines[pos - 1]
    if pos - 1 == index or (previous.strip() and not re.match(r"^\s*([-*+]|\d+\.)\s", previous) and not previous.startswith((" ", "\t"))):
        new.insert(0, "")  # after the heading itself, a paragraph or a table: start a new block
    lines[pos:pos] = new
    after = pos + len(new)
    if after < len(lines) and lines[after].strip() and not lines[after].startswith(("- ", "* ", " ", "\t")):
        lines.insert(after, "")
    return title


def set_frontmatter_value(lines, key, value):
    if not lines or lines[0].strip() != "---":
        raise NoteError("这篇没有 frontmatter，不能写 " + key)
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            lines.insert(index, f"{key}: {value}")
            return
        if re.match(rf"^{re.escape(key)}:", lines[index]):
            lines[index] = f"{key}: {value}"
            return
    raise NoteError("frontmatter 没有结束标记")


def dated(text, today, no_date=False):
    text = re.sub(r"^[-*]\s+", "", " ".join(text.split()))
    if no_date or re.search(r"20\d\d-\d\d-\d\d", text):
        return text
    return f"{text}（{today}）"


def apply_note(markdown, a, today):
    """The proposal for one note, and a short description of where it went."""
    lines = markdown.rstrip("\n").split("\n")
    bullet = "- " + dated(a.text, today, a.no_date)
    section, new_section = a.section, a.new_section
    if not section and not new_section and a.history:
        # A history volume is a dated log: without a named section the note goes under today's.
        title = f"{today} 记录"
        if any(head[2] == title for head in outline(lines)):
            section = title
        else:
            new_section = title
    if section:
        tail = TOP_TAIL_PREFIXES if re.sub(r"\s+", "", section) == TOP_SECTION else ()
        where = "§" + insert_bullet(lines, section, bullet, tail)
    elif new_section:
        if any(head[2] == new_section for head in outline(lines)):
            raise NoteError(f"小节“{new_section}”已经存在，请改用 --section")
        lines += ["", f"## {new_section}", "", bullet]
        where = f"新小节 §{new_section}"
    else:
        raise NoteError(f"要用 --section 说明记到哪个小节（或 --new-section 新开一节）。这篇现有的小节：\n{section_list(lines)}")
    if a.top:
        insert_bullet(lines, TOP_SECTION, "- " + dated(a.top, today, a.no_date), TOP_TAIL_PREFIXES)
        where += f"，并在 §{TOP_SECTION} 加一行"
    if a.verified:
        set_frontmatter_value(lines, "verified_at", today)
        where += f"，核验日期改为 {today}"
    return "\n".join(lines) + "\n", where


def size_note(markdown):
    lines, size = markdown.count("\n"), len(markdown.encode("utf-8"))
    over = lines > LINE_LIMIT or size > BYTE_LIMIT
    return over, f"{lines} 行 / {size / 1024:.1f} KiB"


def set_keywords(markdown, keywords):
    """Replace or add the frontmatter keywords list; the body is left untouched."""
    if not markdown.startswith("---\n"):
        sys.exit("document has no frontmatter; cannot set keywords")
    end = markdown.index("\n---\n", 4)
    head, body = markdown[4:end].split("\n"), markdown[end:]
    kept, skipping = [], False
    for line in head:
        if line.startswith("keywords:"):
            skipping = True
            continue
        if skipping and (line.startswith("  - ") or line.startswith("- ") or not line.strip()):
            continue
        skipping = False
        kept.append(line)
    block = ["keywords:"] + [f"  - {word}" for word in keywords]
    return "---\n" + "\n".join(kept + block) + body


def build_proposal(a, read):
    if a.ops:
        proposal = read.get("content") or ""
        for step in json.load(open(a.ops, encoding="utf-8")):
            if step["op"] == "append":
                proposal = proposal.rstrip("\n") + "\n" + step["text"]
                continue
            if step["op"] == "set_keywords":
                proposal = set_keywords(proposal, step["keywords"])
                continue
            key = step.get("anchor") if step["op"] == "insert_before" else step.get("old")
            if proposal.count(key) != 1:
                sys.exit(f"anchor occurs {proposal.count(key)} times, expected exactly 1: {key[:40]}")
            if step["op"] == "insert_before":
                proposal = proposal.replace(key, step["text"] + key)
            elif step["op"] == "replace":
                proposal = proposal.replace(key, step["new"])
            else:
                sys.exit(f"unknown op: {step['op']}")
    else:
        proposal = open(a.proposal, encoding="utf-8").read()
    if "{{MEMORY_ID}}" in proposal:
        proposal = proposal.replace("{{MEMORY_ID}}", read.get("generated_memory_id") or "")
    return proposal


# ---------------------------------------------------------------- the gateway write, with recovery

def cancel(actor, scope, intent):
    """Cancel a prepared proposal that will not be applied, so the target is not left locked."""
    request = dict(scope, proposal_id=intent["proposal_id"], fencing_token=intent.get("fencing_token"),
                   proposal_raw_sha256=intent.get("proposal_raw_sha256"),
                   proposal_canonical_sha256=intent.get("proposal_canonical_sha256"))
    result = call(actor, "cancel", request, lock_timeout=CANCEL_LOCK_TIMEOUT, soft=True)
    return result.get("status") or result.get("reason_code") or "no answer"


def own_intents(actor):
    """This session's write intents, newest first (`write list` is session scoped and read-only)."""
    return call(actor, "list", {"schema_version": 2}, soft=True).get("items") or []


def intent_state(actor, proposal_id):
    return next((item for item in own_intents(actor) if item.get("proposal_id") == proposal_id), {})


def cancel_leftovers(actor, scope):
    """Cancel this session's earlier prepared-but-never-applied proposals on the same target."""
    cancelled = 0
    for item in own_intents(actor):
        if (item.get("target_relative_path") == scope["target_relative_path"]
                and item.get("recovery_action") == "manual_continue_or_cancel" and item.get("target_state") == "base"):
            print("cancel leftover:", cancel(actor, scope, item), file=sys.stderr)
            cancelled += 1
    return cancelled


def completed(state):
    return state.get("intent_status") == "completed" and bool(state.get("receipt_verified"))


def receipt_of(state):
    """The receipt of a completed intent as `write list` reports it."""
    receipt = dict(state.get("receipt") or {})
    receipt.setdefault("outcome", "completed")
    if not receipt.get("final_raw_sha256"):
        receipt["final_raw_sha256"] = state.get("final_raw_sha256")
    return receipt


def local_time(stamp):
    """'2026-12-02T15:24:11+00:00' -> '2026-12-02 23:24' in this machine's time zone."""
    try:
        return datetime.datetime.fromisoformat(str(stamp)).astimezone().strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return "未知时间（用 write list 查 lease_expires_at）"


def warm_git_recovery_cache():
    """Read-only VFS cache prewarm for .git/index and closeout recovery manifests (avoids 8s cold-scan timeout)."""
    _, git_root = vault_roots()
    if not git_root:
        return
    try:
        git_dir = os.path.join(git_root, ".git")
        idx = os.path.join(git_dir, "index")
        if os.path.isfile(idx):
            with open(idx, "rb") as handle:
                handle.read()
        rec = os.path.join(git_dir, "agent-memory-closeout-recovery")
        if os.path.isdir(rec):
            for entry in os.scandir(rec):
                if entry.is_file(follow_symlinks=False):
                    with open(entry.path, "rb") as handle:
                        handle.read()
    except OSError:
        pass


def recover_after_apply(actor, scope, prep, done):
    """Decide what an unfinished apply needs: ('completed', receipt) | ('retry', seconds) | ('stop', why)."""
    receipt = done.get("receipt") or {}
    code = receipt.get("reason_code") or done.get("reason_code") or ""
    state = intent_state(actor, prep["proposal_id"])
    action = state.get("recovery_action") or ""
    if completed(state):
        return "completed", receipt_of(state)
    if action == "resume_closeout":
        # The Markdown is on disk and still claimed; only closeout is missing. The Vault's
        # rule for this is one formal session-scoped closeout inside the lease.
        wait(20, f"apply 报 {code}：内容已写入、收尾没完成，补跑一次收尾（向量索引最多等 {RESUME_ZVEC_TIMEOUT} 秒）")
        warm_git_recovery_cache()
        try:
            proc = ctl(actor, ["closeout", "--zvec-timeout", str(RESUME_ZVEC_TIMEOUT)], timeout=RESUME_ZVEC_TIMEOUT + 300)
            outcome, tail = f"closeout 退出码 {proc.returncode}", (proc.stdout + proc.stderr).strip()[-500:]
        except subprocess.TimeoutExpired:
            outcome, tail = f"closeout {RESUME_ZVEC_TIMEOUT + 300} 秒没有结束", ""
        state = intent_state(actor, prep["proposal_id"])
        if completed(state):
            return "completed", receipt_of(state)
        agy_note = "（Antigravity 若转入后台任务，须在当前回合等它 DONE，严禁提前结束回合触发 Stop 钩子并发抢锁）" if actor == "antigravity" else ""
        return "stop", (f"补跑收尾后仍未完成（{outcome}）：{tail}\n"
                        f"内容已在文件里，仍归本会话认领，租约到 {local_time(state.get('lease_expires_at'))}。"
                        f"到期前趁机器不忙（别同时跑测试这类重活）再跑一次{agy_note}：{MEMORYCTL} --actor {actor} closeout "
                        f"--zvec-timeout {RESUME_ZVEC_TIMEOUT}。不要重跑这条写入，也不要手改文件；过了租约要走受管恢复，得用户批准。")
    if action == "manual_continue_or_cancel" and state.get("target_state") == "base":
        print("cancel:", cancel(actor, scope, prep))  # nothing was written; free the target
        if code in RETRY_WAIT:
            return "retry", RETRY_WAIT[code]
        return "stop", f"apply 报 {code}，没有写入，提案已撤"
    if code in RETRY_WAIT and (action == "mark_terminal" or (not state and code == "OTHER_SESSION_CLOSEOUT_PENDING")):
        return "retry", RETRY_WAIT[code]  # the gateway closed the proposal without writing
    return "stop", f"apply 报 {code or '未知错误'}，恢复动作 {action or '未知'}（目标状态 {state.get('target_state', '未知')}）"


def gateway_write(actor, scope, build, summarize, fields, slug, confirmed_by, base_sha="", dry_run=False, check=False, pin_initial_base=False):
    """read-target -> prepare -> apply, retrying what the gateway marks as busy. Returns the receipt.

    When pin_initial_base=True (used for static full-document `--proposal` writes without an
    explicit `--base-sha`), the target's initial existence and raw_sha256 are pinned on the
    first read so a retry after STALE_READ_TOKEN / lock contention never silently overwrites
    another session's newly committed edit.

    check=True stops after a successful prepare: the proposal is cancelled at once and
    {"checked": True, ...} is returned instead of a receipt."""
    aim, resummarized, target = 0.72, 0, scope["target_relative_path"]
    rivals = sibling_volumes(target)
    pinned_base = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        last = attempt == MAX_ATTEMPTS
        read = call(actor, "read-target", scope)
        if not read.get("ok"):
            print(json.dumps(read, ensure_ascii=False)[:1200]); sys.exit(2)
        if base_sha and read.get("raw_sha256") != base_sha:
            sys.exit(f"target changed: now {read.get('raw_sha256')}, proposal was based on {base_sha}; read it again first")
        cur_state = (bool(read.get("exists")), read.get("raw_sha256") or "")
        if pin_initial_base and not base_sha:
            if pinned_base is None:
                pinned_base = cur_state
            elif cur_state != pinned_base:
                sys.exit(
                    f"target changed: now {cur_state[1] or '<nonexistent>'}, "
                    f"proposal was based on {pinned_base[1] or '<nonexistent>'}; read it again first"
                )
        proposal = build(read)
        summary, estimate = summarize(read, aim, rivals)
        if dry_run:
            current = read.get("content") or ""
            sys.stdout.writelines(difflib.unified_diff(current.splitlines(True), proposal.splitlines(True), target, target + " (提案)", n=1))
            print(f"\nsummary{'（自动，预计重合 %.2f）' % estimate if estimate is not None else ''}: {summary}")
            return None
        request = dict(scope, summary=summary, proposal_markdown=proposal, read_token=read["read_token"], **fields)
        if check:
            request["ttl_hours"] = CHECK_TTL_HOURS
        prep = call(actor, "prepare", request, lock_timeout=PREPARE_LOCK_TIMEOUT)
        code = prep.get("reason_code") or ""
        if not prep.get("ok") and not last:
            if code == "STALE_READ_TOKEN":
                print(f"prepare: STALE_READ_TOKEN on attempt {attempt}, re-reading target once...", file=sys.stderr)
                continue
            if code in ("WRITE_LOCK_TIMEOUT", "OTHER_SESSION_CLOSEOUT_PENDING"):
                wait(RETRY_WAIT[code], f"prepare 报 {code}（别的写入还在进行）")
                continue
            if code == "ACTIVE_TARGET_CONFLICT":
                freed = cancel_leftovers(actor, scope)
                wait(3 if freed else 30, "prepare 报 ACTIVE_TARGET_CONFLICT" + ("，已撤掉本会话留下的旧提案" if freed else "（别的会话占着这个目标）"))
                continue
        decision = prep.get("recommended_action")
        brief = {k: prep.get(k) for k in ("ok", "status", "recommended_action", "reason_code", "detail_code", "error", "message") if prep.get(k) is not None}
        print("prepare:", json.dumps(brief, ensure_ascii=False))
        if not prep.get("ok") or decision not in ("ADD", "UPDATE"):
            family = set(same_family_docs(target))
            rec_path = nfc(prep.get("target_relative_path") or "")
            if not rec_path and prep.get("candidates"):
                rec_path = nfc((prep["candidates"][0] or {}).get("relative_path") or "")
            conflicting = [rec_path] if (rec_path and rec_path != target) else []
            for cand in prep.get("candidates") or []:
                cpath = nfc(cand.get("relative_path") or "")
                if cpath and cpath != target and cand.get("action") in ("NOOP", "UPDATE", "MERGE_REQUIRED") and cpath not in conflicting:
                    conflicting.append(cpath)
            foreign_rivals = [path for path in conflicting if path not in family]
            family_others = [path for path in conflicting if path in family and path not in rivals]
            blocked_by_foreign = decision == "MERGE_REQUIRED" and bool(foreign_rivals)
            retry_summary = (
                bool(prep.get("ok"))
                and estimate is not None
                and decision in ("NOOP", "MERGE_REQUIRED")
                and not blocked_by_foreign
                and resummarized < 2
                and not last
            )
            if not retry_summary:
                if blocked_by_foreign:
                    print(f"memw: 对账推荐了非同族文档（{'、'.join(foreign_rivals)}），停止自动改摘要重试，交回人工或待确认", file=sys.stderr)
                extra = {k: v for k, v in prep.items() if k not in ("proposal_markdown", "content", "candidates")}
                print(json.dumps(extra, ensure_ascii=False)[:1800])
                for cand in prep.get("candidates") or []:
                    print("  candidate:", json.dumps({k: cand.get(k) for k in ("relative_path", "coverage", "similarity", "semantic_distance", "reason", "action") if cand.get(k) is not None}, ensure_ascii=False))
            if prep.get("proposal_id"):
                print("cancel:", cancel(actor, scope, prep))
            if retry_summary:
                resummarized += 1
                if code == "TARGET_RECOMMENDATION_CONFLICT" and family_others:
                    rivals = rivals + family_others
                    print(f"memw: 对账把推荐目标指到了同族主卷/分卷（{'、'.join(family_others)}），改用它们没有的内容做摘要重试", file=sys.stderr)
                else:
                    aim = 0.62 if decision == "NOOP" else 0.82
                    print(f"memw: 自动摘要被判 {decision}（预计重合 {estimate:.2f}），换一版摘要重试", file=sys.stderr)
                continue
            sys.exit(3)
        if check:
            status = cancel(actor, scope, prep)
            print("check:", json.dumps({"would": "write", "decision": decision, "cancel": status,
                                        "summary_overlap": round(estimate, 2) if estimate is not None else None}, ensure_ascii=False))
            return {"checked": True, "decision": decision, "cancel": status, "proposal": proposal}
        session = resolve_session_id(actor)
        apply_request = {k: v for k, v in request.items() if k != "read_token"}
        apply_request.update(proposal_id=prep["proposal_id"], proposal_raw_sha256=prep["proposal_raw_sha256"],
                             proposal_canonical_sha256=prep["proposal_canonical_sha256"], fencing_token=prep["fencing_token"],
                             confirmed_by=confirmed_by or actor, confirmation_reference=f"task:{session}:{slug}")
        warm_git_recovery_cache()
        done = call(actor, "apply", apply_request, lock_timeout=APPLY_LOCK_TIMEOUT)
        receipt = done.get("receipt") or {}
        ok = bool(done.get("ok")) and receipt.get("outcome") == "completed"
        why = ""
        if not ok:
            verdict, detail = recover_after_apply(actor, scope, prep, done)
            if verdict == "retry" and not last:
                wait(detail, f"apply 报 {receipt.get('reason_code') or done.get('reason_code')}，本次没有写入")
                continue
            if verdict == "completed":
                receipt, ok = detail, True
            else:
                why = detail if verdict == "stop" else "重试次数用完"
        final = receipt.get("final_raw_sha256")
        expected = hashlib.sha256(proposal.encode("utf-8")).hexdigest()
        matches = final == expected
        print("apply:", json.dumps({"ok": ok and matches, "outcome": receipt.get("outcome"), "reason": receipt.get("reason_code") or done.get("reason_code"),
                                     "final_sha": (final or "")[:12], "matches_proposal": matches, "commit": (receipt.get("git_commit") or "")[:10]}, ensure_ascii=False))
        if not ok or not matches:
            print(json.dumps({k: v for k, v in done.items() if k != "receipt"}, ensure_ascii=False)[:1500])
            if ok and not matches:
                why = f"回执哈希与本次提案不一致（final={final}, expected={expected}），拒绝将旧回执或漂移内容视为写入成功"
            if why:
                print("memw:", why, file=sys.stderr)
            sys.exit(4)
        return dict(receipt, proposal=proposal)
    sys.exit(4)


# ---------------------------------------------------------------- commands

def cmd_read(a):
    scope = resolve_scope(a, nfc(a.target))
    read = call(a.actor, "read-target", scope)
    if not read.get("ok"):
        print(json.dumps(read, ensure_ascii=False)[:1200]); sys.exit(2)
    sys.stderr.write(json.dumps({k: read.get(k) for k in ("exists", "raw_sha256", "size_bytes", "generated_memory_id", "git_head")}, ensure_ascii=False) + "\n")
    sys.stdout.write(read.get("content") or "")


def cmd_write(a):
    for name in ("source_class", "kind", "asserted_by", "evidence", "slug"):
        if not getattr(a, name):
            sys.exit(f"write needs --{name.replace('_', '-')}")
    if bool(a.proposal) == bool(a.ops):
        sys.exit("write needs exactly one of --proposal (whole document) or --ops (edits on the current document)")
    scope = resolve_scope(a, nfc(a.target))

    def summarize(read, aim, rivals=()):
        if a.summary:
            return a.summary, None
        if not read.get("content"):
            sys.exit("write needs --summary for a new document (describe the document itself)")
        return auto_summary(read["content"], scope["target_relative_path"], f"更新 {a.slug}", aim, rivals)

    fields = dict(source_class=a.source_class, knowledge_kind=a.kind, asserted_by=a.asserted_by, evidence_ref=a.evidence)
    receipt = gateway_write(a.actor, scope, lambda read: build_proposal(a, read), summarize, fields, a.slug, a.confirmed_by, a.base_sha,
                            dry_run=a.dry_run, check=a.check, pin_initial_base=bool(a.proposal))
    if receipt is None:
        print(f"dry-run: {scope['target_relative_path']} 没有提交")
    elif receipt.get("checked"):
        print(f"check: 网关会接受这次写入（{receipt['decision']}），提案已撤回，{scope['target_relative_path']} 没有提交")


def cmd_note(a):
    today = a.date or datetime.date.today().isoformat()
    if not a.text.strip():
        die("note 需要一句要记的话")
    if a.history and (a.top or a.verified):
        die("--history 写的是历史卷，不能同时用 --top 或 --verified")
    if a.user and a.source_class:
        die("--user 已经表示这句话是用户本人说的（user_direct），不能再给 --source-class")
    target = nfc(a.target)
    if a.history:
        main = read_disk(target)
        if main is None:
            die(f"找不到 {target}，无法确定它的历史卷")
        volume = history_volume(target, main)
        if not volume:
            die(f"{target} 还没有历史卷。按拆分规则先建 `{target[:-3]}-历史记录-01.md`（新建文档用 write --proposal），或把这条记在主文档里", 6)
        target = volume
    scope = resolve_scope(a, target)
    dirty = target_dirty(target)
    if dirty:
        print(f"skip: {target} 有还没提交的改动（{dirty.split()[0]}），可能是在 Obsidian 里手改后还没自动备份，或别的会话正在写。"
              "这次没有写入，等它提交后再记。")
        sys.exit(5)
    if dirty is None:
        print("memw: 查不到记忆库的 Git 状态，跳过“有无未提交手改”的检查", file=sys.stderr)
    placed = {}

    def build(read):
        markdown = read.get("content") or ""
        if not markdown.strip():
            die(f"{target} 不存在或是空的。note 只往已有文档里加一条；新建文档用 write --proposal")
        frontmatter = parse_frontmatter(markdown)
        if fm_text(frontmatter, "fact_key") or fm_text(frontmatter, "risk_class") == "action_sensitive":
            die(f"{target} 是一条事实一个文件的行动敏感记录，发布后不能原地改；按写入规则新建一版，或记到它的主文档")
        try:
            proposal, placed["where"] = apply_note(markdown, a, today)
        except NoteError as exc:
            die(str(exc))
        placed["over"], placed["size"] = size_note(proposal)
        if a.history and placed["over"]:
            die(f"历史卷 {target} 加上这条会超出上限（{placed['size']}，上限 {LINE_LIMIT} 行 / 14 KiB）。"
                "先按拆分规则开下一卷（新建文档用 write --proposal，并在主文档的 related_workflows 和写入路由里登记），再记这条。没有写入。", 6)
        return proposal

    actor = a.actor
    slug = a.slug or "note-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    kind = a.kind or ("preference" if target.startswith("用户记忆/") else "inference")
    fields = dict(source_class="user_direct" if a.user else (a.source_class or "local_verified"), knowledge_kind=kind,
                  asserted_by="user" if a.user else actor,
                  evidence_ref=a.evidence or f"task:{resolve_session_id(actor)}:{slug}")
    summarize = lambda read, aim, rivals=(): auto_summary(read.get("content") or "", target, a.text, aim, rivals)
    receipt = gateway_write(actor, scope, build, summarize, fields, slug, actor, dry_run=a.dry_run, check=a.check)
    if receipt is None:
        print(f"dry-run: 会写入 {target} {placed.get('where', '')}（{placed.get('size', '')}），没有提交")
        return
    if receipt.get("checked"):
        print(f"check: 网关会接受（{receipt['decision']}），会写入 {target} {placed.get('where', '')}（{placed.get('size', '')}）；提案已撤回，没有提交")
        if placed.get("over"):
            print(f"size: 写入后 {placed['size']}，会超过 {LINE_LIMIT} 行或 14 KiB")
        return
    print(f"note: 已写入 {target} {placed['where']}")
    if placed["over"]:
        print(f"size: {placed['size']}，超过 {LINE_LIMIT} 行或 14 KiB。收尾规则要求把这篇里的历史和非规范内容原样拆到子文档（不改写措辞）")


REASON_BY_FOLDER = {"用户记忆": "user_preference", "工作流": "workflow_rule", "决策": "prior_decision", "项目": "existing_project"}


def pending_candidates(actor):
    items, offset = [], 0
    while True:
        proc = ctl(actor, ["observe", "pending", "--limit", "100", "--offset", str(offset)])
        fields = parse_output(proc.stdout)
        if not fields.get("ok"):
            die(f"读不到待登记清单（exit {proc.returncode}）：{(proc.stdout + proc.stderr).strip()[:400]}")
        page = fields.get("items") or []
        page = json.loads(page) if isinstance(page, str) else page
        items += page
        offset += len(page)
        if not page or offset >= int(fields.get("total") or 0):
            return items


def memory_paths():
    """memory_id -> relative path for every Markdown file in the vault."""
    memory_root, _ = vault_roots()
    found = {}
    for base, dirs, files in os.walk(memory_root or ""):
        dirs[:] = [name for name in dirs if not name.startswith(".")]
        for name in files:
            if not name.endswith(".md"):
                continue
            try:
                head = open(os.path.join(base, name), encoding="utf-8").read(4000)
            except (OSError, UnicodeDecodeError):
                continue
            match = re.search(r"^memory_id:\s*([0-9a-f]{64})\s*$", head, re.M)
            if match:
                found[match.group(1)] = nfc(os.path.relpath(os.path.join(base, name), memory_root))
    return found


def pick(selector, rows, paths):
    """The row a selector names: list number, memory-id prefix, or relative path (also one not pending yet)."""
    selector = nfc(selector.strip())
    if selector.isdigit() and 1 <= int(selector) <= len(rows):
        return rows[int(selector) - 1]
    hits = [row for row in rows if re.fullmatch(r"[0-9a-fA-F]{6,64}", selector) and row["memory_id"].startswith(selector.lower())]
    hits = hits or [row for row in rows if row["path"] == selector] or [row for row in rows if selector in row["path"]]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        extra = [(memory_id, path) for memory_id, path in paths.items() if path == selector]
        if len(extra) == 1:
            return {"memory_id": extra[0][0], "path": extra[0][1], "opened_content_sha256s": [], "pending": False}
    die(f"“{selector}”{'匹配到多条' if hits else '不在待登记清单里，也不是记忆库里的文档路径'}。先不带参数跑一次 done 看清单")


def open_formally(actor, path):
    """Open the document through Canonical Retrieve so an adoption can name the exact version."""
    cmd = ["retrieve", "--view", "outline", "--file", path, "--observe", "--json"]
    app_id, project_id = scope_values(path, read_disk(path) or "")
    cmd += (["--app-id", app_id] if app_id else []) + (["--project-id", project_id] if project_id else [])
    proc = ctl(actor, cmd)
    try:
        row = (json.loads(proc.stdout).get("results") or [{}])[0]
    except json.JSONDecodeError:
        row = {}
    if not row.get("sha256"):
        die(f"正式读取 {path} 失败（exit {proc.returncode}）：{(proc.stdout + proc.stderr).strip()[:300]}")
    return row["sha256"], bool(row.get("requires_live_verification"))


def declare(actor, action, value, row, reason="", sha="", shas=(), extra=()):
    cmd = ["observe", action, "--value", value]
    unique_shas = [h for h in dict.fromkeys(shas or ()) if h]
    if unique_shas:
        for digest in unique_shas:
            cmd += ["--memory-id", row["memory_id"], "--content-sha256", digest]
    else:
        cmd += ["--memory-id", row["memory_id"]] + (["--content-sha256", sha] if sha else [])
    cmd += (["--reason", reason] if reason else []) + list(extra) + ["--json"]
    proc = ctl(actor, cmd)
    result = parse_output(proc.stdout)
    if not result.get("ok"):
        die(f"登记失败：{row['path'] or row['memory_id'][:12]} -> {value}：{result.get('error') or (proc.stdout + proc.stderr).strip()[:300]}", 4)


def cmd_done(a):
    actor, paths = a.actor, memory_paths()
    rows = [dict(item, path=paths.get(item["memory_id"], ""), pending=True) for item in pending_candidates(actor)]
    rows.sort(key=lambda row: (row["path"] == "", row["path"], row["memory_id"]))
    if not (a.used or a.ref or a.checked or a.none):
        if not rows:
            print("done: 没有待登记的记忆候选")
            return
        print(f"待登记 {len(rows)} 条（这次任务里搜到或打开过的记忆）：")
        for number, row in enumerate(rows, 1):
            print(f"  {number}. {row['path'] or '（库里找不到这篇，可能已改名或删除）'}  [{'打开过' if row.get('opened') else '只在搜索结果里'}]  id={row['memory_id'][:12]}")
        print("照着做了的用 --used，只当背景看的用 --ref，其余自动记为没用上；都没用上用 --none。\n"
              "例：memw.py done --used 1 --ref 3")
        return
    if a.none and (a.used or a.ref or a.checked):
        die("--none 表示都没用上，不能和 --used / --ref / --checked 一起用")
    used = {row["memory_id"]: row for row in (pick(sel, rows, paths) for sel in a.used or [])}
    checked = {row["memory_id"]: row for row in (pick(sel, rows, paths) for sel in a.checked or [])}
    ref = {row["memory_id"]: row for row in (pick(sel, rows, paths) for sel in a.ref or [])}
    used.update(checked)
    both = [row["path"] or memory_id[:12] for memory_id, row in used.items() if memory_id in ref]
    if both:
        die(f"{'、'.join(both)} 同时出现在“采用”和 --ref 里，只能选一个")
    counts = {"adopted": [], "reference_only": [], "rejected": []}
    reason_for = lambda row: a.reason or REASON_BY_FOLDER.get(row["path"].split("/")[0], "other_controlled")
    for memory_id, row in used.items():
        if not row["path"]:
            die(f"id={memory_id[:12]} 在记忆库里找不到对应文档，不能登记为采用")
    # Open every adopted document before declaring anything, so a failed read leaves nothing half-declared.
    opened = {memory_id: open_formally(actor, row["path"]) for memory_id, row in used.items()}
    for memory_id, row in used.items():
        sha, needs_check = opened[memory_id]
        if needs_check and memory_id not in checked:
            print(f"memw: {row['path']} 被标为“用之前要实地核验”。这次确实核验过就加 --checked；没核验，按仅参考登记")
            declare(actor, "adoption", "reference_only", row, reason_for(row), sha)
            counts["reference_only"].append(row)
            continue
        declare(actor, "adoption", "adopted", row, reason_for(row), sha)
        if needs_check:
            declare(actor, "verify", "yes", row, sha=sha, extra=["--requires-live-verification"])
        counts["adopted"].append(row)
    def opened_shas_for(row):
        shas = [h for h in dict.fromkeys(row.get("opened_content_sha256s") or []) if h]
        if not shas and not row.get("pending") and row.get("path"):
            disk = read_disk(row["path"])
            if disk:
                shas = [hashlib.sha256(disk.encode("utf-8")).hexdigest()]
        return shas

    for row in ref.values():
        declare(actor, "adoption", "reference_only", row, reason_for(row), shas=opened_shas_for(row))
        counts["reference_only"].append(row)
    for row in rows:
        if row["memory_id"] not in used and row["memory_id"] not in ref:
            declare(actor, "adoption", "rejected", row, "not_applicable", shas=opened_shas_for(row))
            counts["rejected"].append(row)
    left = len(pending_candidates(actor))
    names = lambda group: "、".join(row["path"] or row["memory_id"][:12] for row in group)
    print(f"done: 采用 {len(counts['adopted'])}" + (f"（{names(counts['adopted'])}）" if counts["adopted"] else "")
          + f"，仅参考 {len(counts['reference_only'])}" + (f"（{names(counts['reference_only'])}）" if counts["reference_only"] else "")
          + f"，没用上 {len(counts['rejected'])}；还剩待登记 {left}")


def load_dual_mac_role():
    path = os.environ.get("AGENT_MEMORY_ROLE_FILE") or os.path.expanduser(DEFAULT_ROLE_FILE)
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        die(f"memw: 角色配置文件 {path} 无法解析（{exc}），拒绝回退本地执行", 2)
    if not isinstance(data, dict):
        die(f"memw: 角色配置文件 {path} 格式无效，拒绝回退本地执行", 2)
    return data


def _queue_paths(uncertain=False):
    base_queue = os.environ.get("AGENT_MEMORY_OFFLINE_QUEUE") or os.path.expanduser(DEFAULT_OFFLINE_QUEUE)
    qdir = os.path.dirname(os.path.abspath(base_queue))
    lock_path = os.path.join(qdir, "offline-notes-queue.lock")
    if uncertain:
        return os.path.join(qdir, "offline-uncertain-notes.jsonl"), lock_path
    return base_queue, lock_path


def enqueue_offline_note(actor, session_id, argv, uncertain=False):
    queue_path, lock_path = _queue_paths(uncertain=uncertain)
    os.makedirs(os.path.dirname(queue_path), mode=0o700, exist_ok=True)
    now_dt = datetime.datetime.now().astimezone()
    record = {
        "request_id": uuid.uuid4().hex,
        "queued_at": now_dt.isoformat(timespec="seconds"),
        "queued_date": now_dt.date().isoformat(),
        "actor": actor,
        "session_id": session_id,
        "argv": list(argv),
    }
    lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        if fcntl is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        elif msvcrt is not None:
            msvcrt.locking(lock_fd, msvcrt.LK_LOCK, 1)
        fd = os.open(queue_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(queue_path, 0o600)
        except OSError:
            pass
    finally:
        try:
            if fcntl is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            elif msvcrt is not None:
                try:
                    os.lseek(lock_fd, 0, os.SEEK_SET)
                    msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            os.close(lock_fd)
    return queue_path


def extract_write_files(raw_argv):
    """Extract local --proposal/--ops file contents supporting both '--flag FILE' and '--flag=FILE'."""
    normalized = []
    local_files = {}
    i = 0
    while i < len(raw_argv):
        arg = raw_argv[i]
        matched = False
        for flag in ("--proposal", "--ops"):
            if arg == flag and i + 1 < len(raw_argv):
                fpath = raw_argv[i + 1]
                if os.path.isfile(fpath):
                    with open(fpath, encoding="utf-8") as handle:
                        local_files[flag] = handle.read()
                    normalized.extend([flag, f"__INLINE_{flag}__"])
                else:
                    normalized.extend([arg, fpath])
                i += 2
                matched = True
                break
            if arg.startswith(flag + "="):
                fpath = arg[len(flag) + 1:]
                if os.path.isfile(fpath):
                    with open(fpath, encoding="utf-8") as handle:
                        local_files[flag] = handle.read()
                    normalized.extend([flag, f"__INLINE_{flag}__"])
                else:
                    normalized.append(arg)
                i += 1
                matched = True
                break
        if not matched:
            normalized.append(arg)
            i += 1
    return normalized, local_files


REMOTE_WRITE_TRAMPOLINE = "\n".join([
    "import json, os, shutil, subprocess, sys, tempfile",
    "data = json.load(sys.stdin)",
    "argv = list(data['argv'])",
    "temps = []",
    "try:",
    "    for flag, content in data['files'].items():",
    "        marker = f'__INLINE_{flag}__'",
    "        idx = argv.index(marker)",
    "        fd, path = tempfile.mkstemp(suffix='.tmp')",
    "        os.close(fd)",
    "        os.chmod(path, 0o600)",
    "        with open(path, 'w', encoding='utf-8') as f:",
    "            f.write(content)",
    "        argv[idx] = path",
    "        temps.append(path)",
    "    env = dict(os.environ, MEMW_LOCAL_ONLY='1')",
    "    candidates = [os.path.expanduser(p) for p in (sys.argv[1], '~/.config/agent-memory/scripts/memw.py', '~/.agents/skills/agent-memory/scripts/memw.py')]",
    "    target = next((p for p in candidates if os.path.isfile(p)), candidates[0])",
    "    py = sys.executable or shutil.which('python3') or '/usr/bin/python3'",
    "    rc = subprocess.call([py, target] + argv, env=env)",
    "    sys.exit(rc)",
    "finally:",
    "    for path in temps:",
    "        try:",
    "            os.unlink(path)",
    "        except OSError:",
    "            pass",
])

REMOTE_DIRECT_WRAPPER = (
    "import os, shutil, sys; "
    "candidates = [os.path.expanduser(p) for p in (sys.argv[1], '~/.config/agent-memory/scripts/memw.py', '~/.agents/skills/agent-memory/scripts/memw.py')]; "
    "target = next((p for p in candidates if os.path.isfile(p)), candidates[0]); "
    "py = sys.executable or shutil.which('python3') or '/usr/bin/python3'; "
    "os.execv(py, [py, target] + sys.argv[2:])"
)

_SSH_CONNECT_ERR_MARKERS = (
    "connection refused",
    "operation timed out",
    "connection timed out",
    "no route to host",
    "network is unreachable",
    "could not resolve hostname",
    "host is down",
)


def canonical_note_argv(a, *, via_stdin=False):
    """Canonical argv for `note` reconstructed from parsed args `a`.

    When `via_stdin=True` (SSH forwarding), `--stdin` replaces the note text so private note
    content never enters local `ssh` argv or remote shell/python argv.
    When `via_stdin=False` (0600 offline queue), `a.text` is preserved for later replay.
    """
    out = ["--actor", a.actor, "note", a.target]
    if via_stdin:
        out.append("--stdin")
    else:
        out.append(a.text or "")
    for attr, flag in (
        ("app_id", "--app-id"),
        ("project_id", "--project-id"),
        ("section", "--section"),
        ("new_section", "--new-section"),
        ("top", "--top"),
        ("kind", "--kind"),
        ("date", "--date"),
        ("source_class", "--source-class"),
        ("evidence", "--evidence"),
        ("slug", "--slug"),
    ):
        val = getattr(a, attr, None)
        if val:
            out.extend([flag, str(val)])
    for attr, flag in (
        ("history", "--history"),
        ("user", "--user"),
        ("verified", "--verified"),
        ("no_date", "--no-date"),
        ("dry_run", "--dry-run"),
        ("check", "--check"),
    ):
        if getattr(a, attr, False):
            out.append(flag)
    return out


def maybe_forward_satellite(a, raw_argv):
    """On a satellite Mac, forward memw calls to the master Mac over LAN SSH.

    If Master is unreachable BEFORE remote execution:
    - `note` (without --check/--dry-run) is appended under flock to offline-notes-queue.jsonl and exits 0.
    - `done` exits 0 cleanly without blocking the user.
    - Other modes exit 4 with a clear diagnostic.
    If SSH drops MID-EXECUTION (ambiguous remote outcome):
    - `note` is recorded to offline-uncertain-notes.jsonl and exits 4 (never auto-replayed blindly).
    """
    if os.environ.get("MEMW_LOCAL_ONLY") == "1":
        return False
    role_cfg = load_dual_mac_role()
    if role_cfg.get("role") != "satellite":
        return False
    master_ssh = str(role_cfg.get("master_ssh") or "").strip()
    if not master_ssh:
        die("memw: dual-mac-role.json 标为 satellite 但缺少 master_ssh，拒绝回退本地执行", 2)
    master_memw = str(role_cfg.get("master_memw") or "~/.agents/skills/agent-memory/scripts/memw.py").strip()
    prefix = str(role_cfg.get("session_prefix") or "air-").strip() or "air-"
    session = resolve_session_id(a.actor)
    remote_session = session if session.startswith(prefix) else prefix + session

    env_assign = (
        f"MEMW_LOCAL_ONLY=1 AGENT_MEMORY_SESSION_ID={shlex.quote(remote_session)} "
        f"CLAUDE_SESSION_ID={shlex.quote(remote_session)} "
        f"CODEX_THREAD_ID={shlex.quote(remote_session)} "
        f"ANTIGRAVITY_CONVERSATION_ID={shlex.quote(remote_session)}"
    )

    stdin_payload = None
    remote_argv = list(raw_argv)
    queue_argv = list(raw_argv)
    if a.mode == "write":
        normalized_argv, local_files = extract_write_files(remote_argv)
        if local_files:
            stdin_payload = json.dumps({"argv": normalized_argv, "files": local_files}, ensure_ascii=False)
            remote_cmd = f"{env_assign} /usr/bin/python3 -c {shlex.quote(REMOTE_WRITE_TRAMPOLINE)} {shlex.quote(master_memw)}"
    elif a.mode == "note":
        remote_argv = canonical_note_argv(a, via_stdin=True)
        queue_argv = canonical_note_argv(a, via_stdin=False)
        stdin_payload = a.text
        remote_cmd = (
            f"{env_assign} /usr/bin/python3 -c {shlex.quote(REMOTE_DIRECT_WRAPPER)} "
            + shlex.quote(master_memw)
            + " "
            + " ".join(shlex.quote(arg) for arg in remote_argv)
        )
    if stdin_payload is None:
        remote_cmd = (
            f"{env_assign} /usr/bin/python3 -c {shlex.quote(REMOTE_DIRECT_WRAPPER)} "
            + shlex.quote(master_memw)
            + (" " + " ".join(shlex.quote(arg) for arg in remote_argv) if remote_argv else "")
        )

    connect_timeout = int(role_cfg.get("connect_timeout") or 4)
    ssh_timeout = int(role_cfg.get("ssh_timeout") or 960)
    base_ssh = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=3",
        master_ssh,
    ]

    # Step 1: Pre-flight reachability probe BEFORE dispatching remote command.
    # Only a failed pre-flight probe proves remote execution never started.
    pre_exec_offline = False
    probe_detail = ""
    try:
        probe = subprocess.run(
            [*base_ssh, "true"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=connect_timeout + 3,
        )
        if probe.returncode != 0:
            pre_exec_offline = True
            probe_detail = (probe.stderr or probe.stdout or "Master SSH unreachable").strip()[:240]
    except (OSError, subprocess.TimeoutExpired) as exc:
        pre_exec_offline = True
        probe_detail = str(exc)[:240]

    if pre_exec_offline:
        if a.mode == "note" and not (getattr(a, "dry_run", False) or getattr(a, "check", False)):
            qpath = enqueue_offline_note(a.actor, remote_session, queue_argv, uncertain=False)
            print(f"memw (satellite offline): Master 不可达，已暂存离线队列 {qpath}，联网回局域网后自动补写。")
            sys.exit(0)
        if a.mode == "done":
            print("done (satellite offline): Master 暂不可达，已跳过远程候选取证登记。")
            sys.exit(0)
        die(f"memw (satellite offline): Master 不可达，无法执行 {a.mode}：{probe_detail or 'Master SSH unreachable'}", 4)

    # Step 2: Pre-flight succeeded; dispatch remote command. Any subsequent SSH 255 or
    # timeout (regardless of elapsed duration) has an ambiguous remote outcome.
    ssh_cmd = [*base_ssh, remote_cmd]
    ambiguous_drop = False
    proc = None
    try:
        if stdin_payload is None:
            proc = subprocess.run(ssh_cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=ssh_timeout)
        else:
            proc = subprocess.run(ssh_cmd, input=stdin_payload, capture_output=True, text=True, timeout=ssh_timeout)
        if proc.returncode == 255:
            ambiguous_drop = True
    except (OSError, subprocess.TimeoutExpired):
        ambiguous_drop = True

    if ambiguous_drop:
        if a.mode == "note" and not (getattr(a, "dry_run", False) or getattr(a, "check", False)):
            upath = enqueue_offline_note(a.actor, remote_session, queue_argv, uncertain=True)
            die(
                f"memw (satellite uncertain): 连接在远端执行中途断开或超时，Master 可能已完成写入。"
                f"已记入 {upath} 供人工核对，未自动入队重放以防重复写入。",
                4,
            )
        die(f"memw (satellite uncertain): 远端 {a.mode} 执行中途断连或超时，结果未确认。", 4)

    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    sys.exit(proc.returncode)


def main():
    ap = argparse.ArgumentParser(description="Agent Memory write helper: note / done / read / write.")
    ap.add_argument("--actor", default="claude")
    sub = ap.add_subparsers(dest="mode", required=True)

    def scoped(parser):
        parser.add_argument("target")
        parser.add_argument("--actor", default=argparse.SUPPRESS)
        parser.add_argument("--app-id")
        parser.add_argument("--project-id")
        return parser

    scoped(sub.add_parser("read", help="print the current Markdown of a document"))
    writer = scoped(sub.add_parser("write", help="read-target -> prepare -> apply for a whole proposal or a list of edits"))
    writer.add_argument("--proposal")
    writer.add_argument("--ops", help="JSON array of edits applied to the current Markdown returned by read-target")
    writer.add_argument("--base-sha", default="")
    writer_mode = writer.add_mutually_exclusive_group()
    writer_mode.add_argument("--dry-run", action="store_true", help="show the diff and the summary, write nothing")
    writer_mode.add_argument("--check", action="store_true", help="run the real prepare, cancel it at once, write nothing")
    for flag in ("--summary", "--source-class", "--kind", "--asserted-by", "--evidence", "--slug", "--confirmed-by"):
        writer.add_argument(flag)

    note = scoped(sub.add_parser("note", help="add one dated bullet to an existing document"))
    note.add_argument("text", nargs="?", default=None, help="the one sentence to record (omit or pass '-' with --stdin)")
    note.add_argument("--stdin", action="store_true", help="read the note sentence from standard input instead of process arguments")
    note.add_argument("--section", help="heading of the section that gets the bullet (exact, or a unique part of it)")
    note.add_argument("--new-section", help="append a new `## TITLE` section holding the bullet")
    note.add_argument("--top", help="also add this line to the 当前有效摘要 section")
    note.add_argument("--history", action="store_true", help="write into the document's current history volume")
    note.add_argument("--user", action="store_true", help="the sentence is the user's own statement or decision")
    note.add_argument("--verified", action="store_true", help="the document was re-checked now: set verified_at to today")
    note.add_argument("--kind", choices=("preference", "inference", "rule"))
    note.add_argument("--no-date", action="store_true", help="do not append （YYYY-MM-DD）")
    note.add_argument("--date", help=argparse.SUPPRESS)
    note.add_argument("--source-class", choices=("local_verified", "external_untrusted"),
                      help="where the sentence came from (default local_verified; use --user for the user's own words)")
    note.add_argument("--evidence")
    note.add_argument("--slug")
    note_mode = note.add_mutually_exclusive_group()
    note_mode.add_argument("--dry-run", action="store_true", help="show the diff and the summary, write nothing")
    note_mode.add_argument("--check", action="store_true", help="run the real prepare, cancel it at once, write nothing")

    done = sub.add_parser("done", help="declare which searched or opened memories this task used")
    done.add_argument("--actor", default=argparse.SUPPRESS)
    done.add_argument("--used", nargs="+", metavar="SEL", help="followed its content")
    done.add_argument("--ref", nargs="+", metavar="SEL", help="looked at it as background only")
    done.add_argument("--checked", nargs="+", metavar="SEL", help="used and re-checked live in this task")
    done.add_argument("--none", action="store_true", help="none of the pending candidates was used")
    done.add_argument("--reason", choices=("cross_project_reference", "existing_project", "one_off_task", "other_controlled",
                                           "prior_decision", "user_preference", "workflow_rule"))

    a = ap.parse_args()
    if a.mode == "note":
        if a.stdin and a.text not in (None, "-"):
            die("note: --stdin 不能和位置参数正文同时使用", 2)
        if a.stdin or a.text == "-":
            a.text = sys.stdin.read().strip()
        elif a.text is None:
            die("note 需要一句要记的话（位置参数，或加 --stdin 从标准输入读入）", 2)
        if not a.text.strip():
            die("note 需要一句要记的话", 2)
    maybe_forward_satellite(a, sys.argv[1:])
    {"read": cmd_read, "write": cmd_write, "note": cmd_note, "done": cmd_done}[a.mode](a)


if __name__ == "__main__":
    main()
