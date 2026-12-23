"""Audit local byte copies for synthetic capture handoff manifests."""
import argparse
import hashlib
import json
import re
import stat
from pathlib import Path

RULES = ("CP-PAIR", "CP-BYTES", "CP-COPIES")
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")


def load_manifest(path):
    """Reject ambiguous JSON input before producing any audit decision."""
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON member: {key!r}")
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError(f"non-JSON numeric constant: {value}")

    return json.loads(Path(path).read_text(encoding="utf-8"),
                      object_pairs_hook=unique_keys,
                      parse_constant=reject_constant)


def token(v):
    return isinstance(v, str) and SAFE.fullmatch(v) is not None


def inspect(root, group, name, size, digest):
    # The fixture root is trusted. Refuse symlinks/path components; do not
    # claim resistance to concurrent filesystem renames by a hostile process.
    folder = root / group
    path = folder / name
    if folder.is_symlink() or path.is_symlink():
        return "symlink refused", None
    try:
        if not folder.is_dir() or not stat.S_ISREG(path.stat().st_mode):
            return "not a regular file", None
        h = hashlib.sha256()
        count = 0
        with path.open("rb") as f:
            before = path.stat()
            import os
            opened = os.fstat(f.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                return "file changed before open", None
            if not stat.S_ISREG(opened.st_mode):
                return "not a regular file", None
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
                count += len(chunk)
            after = os.fstat(f.fileno())
        if (opened.st_size, opened.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            return "file changed during read", None
    except OSError:
        return "missing or unreadable", None
    if count != size or h.hexdigest() != digest:
        return "byte count or digest mismatch", None
    return "verified", (opened.st_dev, opened.st_ino)


def matched_groups(edges):
    """Match groups to distinct verified file identities without order dependence.

    A group's second real copy can free its first inode for another group.
    Iterative augmenting paths avoid recursive depth proportional to group count.
    """
    import collections
    group_to_inode, inode_to_group = {}, {}
    for start in sorted(edges):
        parent_inode = {}
        visited_groups = {start}
        queue = collections.deque([start])
        terminal = None
        while queue and terminal is None:
            group = queue.popleft()
            for inode in sorted(edges[group]):
                if inode in parent_inode:
                    continue
                parent_inode[inode] = group
                owner = inode_to_group.get(inode)
                if owner is None:
                    terminal = inode
                    break
                if owner not in visited_groups:
                    visited_groups.add(owner)
                    queue.append(owner)
        while terminal is not None:
            group = parent_inode[terminal]
            old = group_to_inode.get(group)
            group_to_inode[group] = terminal
            inode_to_group[terminal] = group
            terminal = old
    return sorted(group_to_inode)


def validate(m, root):
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or not isinstance(m, dict):
        raise ValueError("invalid root or manifest")
    groups, minimum, captures = (m.get(k) for k in ("groups","minimum_copies","captures"))
    if (not isinstance(groups, list) or not groups or not all(token(g) for g in groups)
            or len(set(groups)) != len(groups) or type(minimum) is not int or not 1 <= minimum <= len(groups)
            or not isinstance(captures, list) or not captures):
        raise ValueError("invalid group policy or captures")
    results, seen_ids, seen_paths = [], set(), set()
    for capture in captures:
        if not isinstance(capture, dict) or not token(capture.get("id")) or capture["id"] in seen_ids:
            raise ValueError("invalid or duplicate capture ID")
        seen_ids.add(capture["id"])
        assets = capture.get("assets")
        if not isinstance(assets, list):
            raise ValueError("invalid assets")
        roles, details = [], []
        for asset in assets:
            if not isinstance(asset, dict) or asset.get("role") not in ("RAW","PREVIEW"):
                raise ValueError("invalid role")
            role, size, digest, copies = (asset.get(k) for k in ("role","size","sha256","copies"))
            if type(size) is not int or size < 0 or not isinstance(digest,str) or not HEX.fullmatch(digest) or not isinstance(copies, list):
                raise ValueError("invalid byte declaration")
            roles.append(role)
            edges, inodes, checks = {}, set(), []
            for loc in copies:
                if not isinstance(loc,dict) or not token(loc.get("group")) or loc["group"] not in groups or not token(loc.get("file")):
                    raise ValueError("invalid copy location")
                group,name = loc["group"],loc["file"]
                if (group,name) in seen_paths:
                    raise ValueError("duplicate copy path")
                seen_paths.add((group,name))
                status,inode = inspect(root,group,name,size,digest)
                # Distinct declared groups AND distinct file objects. Repeated
                # hardlinks do not manufacture another independent copy.
                if inode is not None:
                    edges.setdefault(group,set()).add(inode)
                    if inode in inodes:
                        status = "hardlink duplicate"
                    inodes.add(inode)
                checks.append({"group":group,"file":name,"status":status})
            verified_groups = matched_groups(edges)
            details.append({"role":role,"copies":checks,"verified_groups":verified_groups,
                            "bytes_ok":bool(checks) and all(c["status"] in ("verified","hardlink duplicate") for c in checks),
                            "copies_ok":len(verified_groups)>=minimum})
        pair = sorted(roles) == ["PREVIEW","RAW"]
        results.append({"capture":capture["id"],"checks":{
            "CP-PAIR":"PASS" if pair else "FAIL",
            "CP-BYTES":"PASS" if pair and all(d["bytes_ok"] for d in details) else "FAIL",
            "CP-COPIES":"PASS" if pair and all(d["copies_ok"] for d in details) else "FAIL"},
            "assets":details})
    return {"minimum_copies":minimum,"captures":results,"ready":all(x=="PASS" for c in results for x in c["checks"].values()),
            "limitation":"A trusted declared digest and distinct file objects are checked; group labels do not establish physical independence, offsite storage, or photo authenticity."}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path);p.add_argument("root",type=Path)
    a=p.parse_args()
    try:
        r=validate(load_manifest(a.manifest),a.root)
    except (ValueError,OSError) as exc:
        p.exit(2,f"invalid input: {exc}\n")
    print(json.dumps(r,indent=2))
    return 0 if r["ready"] else 1


if __name__=="__main__":
    raise SystemExit(main())
