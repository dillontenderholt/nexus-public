"""Back up a NEXUS data folder and prove the copy restores: python3 scripts/backup_verify.py SRC_DATA DEST

Every *.db goes through `nexus backup` (sqlite backup API from a read-only connection: the source is never written,
safe while workers run). Other files (reports, logs, audit-anchors.log) are copied. Each copy is then opened from DEST
alone: PRAGMA integrity_check, the audit hash chain, and `doctor --anchors` against the copied anchors log.
Writes DEST/MANIFEST.json (sha256 + verdicts). Exit 1 if any copy is corrupt or its audit chain is broken.
To check a copy on another host later: python3 scripts/backup_verify.py --check DEST
Copy the verified snapshot to another machine yourself; this script never uses the network.
"""
import hashlib, json, os, shutil, sqlite3, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP = ("-wal", "-shm", ".lock", "-journal")


def nexus(db, *args):
    p = subprocess.run([sys.executable, "-m", "nexus", *args], cwd=ROOT, env={**os.environ, "NEXUS_DB": str(db)},
                       capture_output=True, text=True, timeout=300)
    return p.returncode, (p.stdout + p.stderr).strip()


def check(dest: Path) -> dict:
    out, anchors = {}, dest / "audit-anchors.log"
    for db in sorted(dest.glob("*.db")):
        c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        integrity = c.execute("PRAGMA integrity_check").fetchone()[0]; c.close()
        audit_rc, audit = nexus(db, "audit")
        doc_rc, doc = nexus(db, "doctor", "--json", *(["--anchors", str(anchors)] if anchors.exists() else []))
        try:
            doc = sorted({p.get("code") for p in json.loads(doc).get("problems", [])})
        except ValueError:
            pass
        out[db.name] = {"integrity": integrity, "audit": audit, "audit_ok": audit_rc == 0, "doctor_exit": doc_rc,
                        "doctor": doc, "ok": integrity == "ok" and audit_rc == 0}
    return out


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(argv):
    if argv[:1] == ["--check"]:
        dest = Path(argv[1]); res = check(dest)
        man = json.loads((dest / "MANIFEST.json").read_text())
        bad_hash = [n for n, h in man["sha256"].items() if (dest / n).exists() and sha(dest / n) != h]
        print(json.dumps({"checks": res, "sha256_mismatch": bad_hash}, indent=1))
        return 0 if all(r["ok"] for r in res.values()) and not bad_hash else 1
    src, dest = Path(argv[0]), Path(argv[1])
    dest.mkdir(parents=True, exist_ok=False)          # never overwrite an earlier backup
    for f in sorted(src.iterdir()):
        if not f.is_file() or f.name.endswith(SKIP):
            continue
        if f.suffix == ".db":
            rc, msg = nexus(f, "backup", str(dest / f.name))
            if rc:
                raise SystemExit(f"backup of {f} failed: {msg}")
        else:
            shutil.copy2(f, dest / f.name)
    res = check(dest)
    man = {"source": str(src), "sha256": {p.name: sha(p) for p in sorted(dest.iterdir()) if p.is_file()}, "checks": res}
    (dest / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    bad = [n for n, r in res.items() if not r["ok"]]
    print(f"{len(res)} databases, {len(man['sha256'])} files -> {dest}; " + (f"FAILED: {bad}" if bad else "all intact"))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
