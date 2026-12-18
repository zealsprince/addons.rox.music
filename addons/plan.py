import re
from dataclasses import dataclass, field
from pathlib import Path

from . import github, kinds, native, rox
from .entries import Refused, unauthored
from .fetch import fetch
from .pins import key_of
from .review import lit
from .store import file_name, sha256_of

@dataclass
class NewVersion:
    tag: str
    asset: str
    path: Path
    report: dict
    version: str = ""
    file: str = ""
    min_rox: str = ""
    previews: Path | None = None
    platforms: list | None = None


@dataclass
class Change:
    entry: object
    first: bool
    new: list = field(default_factory=list)
    previous: dict | None = None
    moved_from: str | None = None
    allow_set: bool = False
    warnings: list = field(default_factory=list)
    notes: list = field(default_factory=list)


@dataclass
class Plan:
    changes: list
    problems: list
    removed: list = field(default_factory=list)
    fetched: list = field(default_factory=list)
    held: list = field(default_factory=list)


def version_of(report, tag):
    found = (report.get("version") or "").strip()
    if found:
        return found
    return re.sub(r"^v(?=\d)", "", tag)


def make_plan(config, entries, removed, store, rox_path, scratch, assets=None, recheck=False, pins=None, ask=False):
    problems = list(store.verify())
    changes, fetched, held = [], [], []

    for name in entries:
        if name in removed:
            problems.append(f"{name}: the id was used by a {name.split('/')[0]} that was removed, and ids aren't reused")

    gone = [name for name in store.packages if name not in entries]
    for name in gone:
        if name not in removed:
            problems.append(
                f"{name}: taking an entry out needs a line for it in removed.json, so its id is never reused"
            )

    for name, entry in sorted(entries.items()):
        if name in removed:
            continue

        scratch_for = scratch / entry.kind / entry.id
        context = Context(config, store, rox_path, scratch_for, assets, pins, problems, fetched, held, ask)
        try:
            change = plan_entry(context, entry, recheck)
        except Refused as e:
            problems.append(f"{name}: {e}")
            continue
        if change is None:
            continue

        changes.append(change)

    for change in changes:
        for added in change.new:
            for need in added.report.get("requires", []):
                if need not in entries:
                    change.notes.append(
                        f"{lit(added.version)} needs {lit(need)}, which isn't listed here, so rox can't offer it"
                    )

    return Plan(changes, problems, removed=[name for name in gone if name in removed], fetched=fetched, held=held)


@dataclass
class Context:
    config: object
    store: object
    rox: Path
    scratch: Path
    assets: Path | None
    pins: dict | None
    problems: list
    fetched: list
    held: list
    ask: bool


def plan_entry(context, entry, recheck):
    store = context.store
    locked = store.packages.get(entry.key)
    published = {version["tag"]: version for version in locked["versions"]} if locked else {}
    change = Change(entry=entry, first=locked is None)
    say = lambda text: context.problems.append(f"{entry.key}: {text}")

    # Only a first listing is held to the author rule, so a published id keeps its name when its source moves.
    if locked is None and (why := unauthored(entry)):
        say(why)
        return None

    moved = locked is not None and locked["source"] != entry.source
    given = entry.data.get("moved_from")
    if moved and given != locked["source"]:
        say(f"its source was {locked['source']}; to move it, set moved_from to that in the same change")
    elif not moved and given is not None:
        say("moved_from is only for a change of source; take it out")
    elif moved:
        change.moved_from = locked["source"]

    if bool(entry.data.get("allow_unconfined")) != bool(locked and locked.get("allow_unconfined")):
        change.allow_set = True

    tags = [version["tag"] for version in entry.versions]
    if len(set(tags)) != len(tags):
        say("a tag is listed twice")
        return None

    kept = [tag for tag in tags if tag in published]
    if locked and kept != [version["tag"] for version in locked["versions"]]:
        say("every published version stays in versions, in the order it was published, under any new one")
    first_kept = tags.index(kept[0]) if kept else len(tags)
    if any(tag not in published for tag in tags[first_kept:]):
        say("a new version goes at the top of versions, above every published one")

    for version in entry.versions:
        locked_version = published.get(version["tag"])
        if locked_version and locked_version["asset"] != version["asset"]:
            say(f"{version['tag']} was published from {locked_version['asset']}, and a published version doesn't change")

    new = [version for version in entry.versions if version["tag"] not in published]
    if new and change.moved_from:
        say("a change of source is a pull request of its own, with no new version in it")
        return None

    newest = locked["versions"][0] if locked else None
    change.previous = store.report(newest["file"]) if newest else None
    previous_file = published_file(context, entry, locked, newest, change) if new and newest else None

    taken = {version["version"] for version in locked["versions"]} if locked else set()
    holding = None
    for version in reversed(new):
        if holding:
            context.held.append((entry.key, version["tag"], version["asset"], f"an older new version, {holding}, is held"))
            continue

        added = check_version(context, entry, version, previous_file, say)
        if isinstance(added, str):
            holding = version["tag"]
            context.held.append((entry.key, version["tag"], version["asset"], added))
            continue
        if added is None:
            continue
        if added.version in taken:
            say(f"{added.version} is already listed; a new release needs a new version")
            continue

        taken.add(added.version)
        change.new.insert(0, added)

        bare_tag = re.sub(r"^v(?=\d)", "", added.tag)
        if added.version != bare_tag:
            change.notes.append(
                f"the package calls itself version {lit(added.version)}, and that's what rox and the listing "
                f"show; its release tag {lit(added.tag)} appears only here"
            )

    # The newest version is what rox installs, so it's the one the entry's platforms describe.
    newest_report = change.new[0].report if change.new else change.previous
    if newest_report and (why := platforms_problem(entry, newest_report)):
        say(why)

    # Each published version is a download, so only an entry this change touches is looked at again.
    touched = bool(new) or bool(change.moved_from) or change.allow_set
    if recheck and locked and touched:
        for version in locked["versions"]:
            try:
                again = fetch(context.config.forges, locked["source"], version["tag"], version["asset"], entry.kind,
                              context.config.policy["max_bytes"][entry.kind],
                              context.scratch / "recheck" / version["tag"], context.assets)
            except Refused as e:
                change.warnings.append(f"{version['tag']}: {e}")
                continue
            if sha256_of(again) != version["sha256"]:
                change.warnings.append(
                    f"{version['tag']}: the release asset {version['asset']} changed after it was published, "
                    "and rox refuses to install it"
                )

    if not change.first and not change.new and not change.moved_from and not change.allow_set and not change.warnings:
        return None
    return change


def published_file(context, entry, locked, version, change):
    # rox compares a new version with the one before it, and that one is only on its forge.
    if not kinds.of(entry.kind).runs:
        return None

    try:
        path = fetch(context.config.forges, locked["source"], version["tag"], version["asset"], entry.kind,
                     context.config.policy["max_bytes"][entry.kind], context.scratch / "previous", context.assets)
        if sha256_of(path) == version["sha256"]:
            return path
        why = "its release asset changed"
    except Refused as e:
        why = str(e)

    change.warnings.append(f"{version['tag']}: the version before this one can't be compared: {why}")
    return None


def check_version(context, entry, version, previous_file, say):
    config = context.config
    tag, asset = version["tag"], version["asset"]
    policy = config.policy
    label = f"{tag} ({asset})"
    scratch = context.scratch

    kind = kinds.of(entry.kind)
    path = fetch(config.forges, entry.source, tag, asset, entry.kind, policy["max_bytes"][entry.kind], scratch / tag,
                 context.assets)
    digest = sha256_of(path)
    context.fetched.append({
        "kind": entry.kind, "id": entry.id, "source": entry.source, "tag": tag, "asset": asset,
        "bytes": path.stat().st_size, "sha256": digest,
    })

    # Held to the review's pin before rox reads the file.
    if context.pins is not None:
        pin = context.pins.get(key_of(entry.kind, entry.id, entry.source, tag, asset))
        if pin is None:
            return "no review pinned it; it's published after a pull request's review pins it"
        if pin["sha256"] != digest:
            return (
                f"the release asset changed after review: pull request #{pin['pr']} reviewed sha256 "
                f"{pin['sha256']}, and the asset now has {digest}; it's listed after a new review"
            )

    if context.ask and github.api_of(config.forges, entry.source):
        if not github.immutable(config.forges, entry.source, tag):
            say(f"{label}: its release can still be changed; turn on immutable releases in the repository's settings and "
                "publish the version as a new release")
            return None

    previews = scratch / tag / "previews"
    since = previous_file if kind.runs else None
    report = rox.check(context.rox, path, scratch / tag / "tmp", since=since, previews=previews)

    if not report.get("ok"):
        why = report.get("refused") or ""
        say(f"{label}: rox refuses it: {why}")
        return None

    failed = False
    def refuse(text):
        nonlocal failed
        say(f"{label}: {text}")
        failed = True

    if report["kind"] != entry.kind:
        refuse(f"rox reads it as a {report['kind']}, so its entry's kind is {report['kind']}")
    if report.get("format") != kind.ext:
        refuse(f"rox reads it as a .{report.get('format')} file, and a {entry.kind} ships as a .{kind.ext}")
    if kind.runs and report["id"] != entry.id:
        refuse(f"its {kind.manifest} says id {report['id']}, and the entry is {entry.id}")
    if report["sha256"] != digest:
        refuse("rox read other bytes than the build holds")

    if policy.get("require_author") and not report.get("author"):
        refuse("the package names no author; set it in the package's own card")
    if policy.get("require_license") and not report.get("license"):
        refuse("the package names no licence; set it in the package's own card")
    if policy.get("skipped_previews") == "refuse" and report.get("previews_skipped"):
        refuse("rox would skip a preview: " + "; ".join(report["previews_skipped"]))
    if len(report.get("previews", [])) > policy.get("max_previews", 6):
        refuse(f"it carries more than {policy['max_previews']} previews")

    for need in report.get("requires", []):
        if kinds.split(need) is None:
            refuse("it requires something that isn't a <kind>/<id>, and rox would drop it from the Add-ons window")
            break

    if runs_unconfined(report):
        if policy.get("unconfined") == "refuse":
            refuse("rox's check says it runs outside rox's sandbox, and nothing that does is listed here")
        elif not entry.data.get("allow_unconfined"):
            refuse("rox's check says it runs outside rox's sandbox; a maintainer lists that by setting allow_unconfined")

    platforms = None
    builds = (report.get("entry") or {}).get("native")
    if isinstance(builds, dict):
        try:
            platforms = native.builds(path, builds)
        except Refused as e:
            refuse(str(e))

    if failed:
        return None

    found = NewVersion(tag=tag, asset=asset, path=path, report=report, previews=previews, platforms=platforms)
    found.version = version_of(report, tag)
    found.file = file_name(entry.id, found.version, report["sha256"], entry.kind)
    found.min_rox = version.get("min_rox") or policy["min_rox"]
    return found


def platforms_problem(entry, report):
    if not kinds.runs(report):
        return None

    given = "platforms" in entry.data
    native_builds = isinstance((report.get("entry") or {}).get("native"), dict)

    if native_builds and given:
        return "its platforms come from the native builds in the package; take platforms out"
    if not native_builds and not given:
        return "it's a script, so its entry has to say what it runs on: set platforms to the ones you tried it on"
    return None


def runs_unconfined(report):
    return kinds.runs(report) and not report.get("sandboxed")
