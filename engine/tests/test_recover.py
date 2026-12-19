"""Recover files: drive judging, the never-write-to-the-source rule, command lines, Recycle Bin $I parsing and restore,
TestDisk log parsing and the after-recovery report."""

import csv
import struct
from pathlib import Path

import pytest

from networktools import recovery
from networktools.plugins import get as get_tool
from networktools.plugins import recover as recover_tools
from networktools.plugins.base import ToolError
from networktools.recovery import RecoveryError

RAW = {
    "disks": [
        {"Number": 0, "Name": "Samsung SSD 980", "Bus": "NVMe", "Size": 1_000_204_886_016, "IsBoot": True, "IsSystem": True},
        {"Number": 1, "Name": "WD Elements", "Bus": "USB", "Size": 2_000_398_934_016},
        {"Number": 2, "Name": "SD Card Reader", "Bus": "12", "Size": 63_864_569_856},
        {"Number": 3, "Name": "Generic USB Card Reader", "Bus": "USB", "Size": 31_914_983_424},
    ],
    "media": [{"Id": "0", "Media": "SSD"}, {"Id": "1", "Media": "HDD"}, {"Id": "2", "Media": "Unspecified"}],
    "parts": [{"Disk": 0, "Letter": "C"}, {"Disk": 1, "Letter": "D"}, {"Disk": 2, "Letter": "E"}, {"Disk": 2, "Letter": "F"}],
    "vols": [
        {"Letter": "C", "FS": "NTFS", "Label": "Windows", "Size": 999_000_000_000, "Free": 400_000_000_000, "Type": "Fixed"},
        {"Letter": "D", "FS": "NTFS", "Label": "Backup", "Size": 2_000_000_000_000, "Free": 1_500_000_000_000, "Type": "Fixed"},
        {"Letter": "E", "FS": "exFAT", "Label": "CANON", "Size": 63_000_000_000, "Free": 20_000_000_000, "Type": "2"},
        {"Letter": "F", "FS": "", "Label": "", "Size": 500_000_000, "Free": 0, "Type": "Removable"},
    ],
    "trim": "NTFS DisableDeleteNotify = 0  (Allowed)\nReFS DisableDeleteNotify = 0  (Allowed)",
    "sysdrive": "C:",
}


@pytest.fixture
def drives():
    return recovery.judge_drives(RAW)


def test_judge_drives(drives):
    v = {x["letter"]: x for x in drives["volumes"]}
    assert drives["trim"] is True
    assert v["C:"]["kind"] == "SSD" and v["C:"]["chance"] == "low" and "TRIM" in v["C:"]["note"]
    assert v["D:"]["kind"] == "USB disk" and v["D:"]["chance"] == "good" and v["D:"]["method"] == "winfr"
    assert v["E:"]["kind"] == "Memory card" and v["E:"]["method"] == "photorec" and v["E:"]["removable"]
    assert "new names" in v["E:"]["note"]
    assert v["F:"]["fs"] == "RAW" and v["F:"]["method"] == "photorec" and "RAW" in v["F:"]["note"]
    d = {x["number"]: x for x in drives["disks"]}
    assert d[3]["letters"] == [] and "No drive letter" in d[3]["note"]
    assert d[0]["system"] and d[2]["letters"] == ["E:", "F:"]


def test_source_options_skip_windows_disk(drives):
    opts = recovery.source_options(drives)
    values = [o["value"] for o in opts]
    assert values[:4] == ["C:", "D:", "E:", "F:"]
    assert "disk:0" not in values and "disk:3" in values
    assert "no drive letter" in next(o["label"] for o in opts if o["value"] == "disk:3")


def test_trim_parse():
    assert recovery.trim_enabled("NTFS DisableDeleteNotify = 1  (Disabled)") is False
    assert recovery.trim_enabled("nothing") is None


def test_normalize_source():
    assert recovery.normalize_source("e") == "E:"
    assert recovery.normalize_source("E:\\") == "E:"
    assert recovery.normalize_source("disk:3") == "disk:3"
    with pytest.raises(RecoveryError):
        recovery.normalize_source("E:\\DCIM")


def test_destination_never_on_source(drives):
    # same drive
    with pytest.raises(RecoveryError, match="overwrite"):
        recovery.check_destination("E:", r"E:\Recovered", drives)
    # another partition on the same card counts as the same media
    with pytest.raises(RecoveryError, match="overwrite"):
        recovery.check_destination("E:", r"F:\Recovered", drives)
    # a whole disk: every letter on it is off limits
    with pytest.raises(RecoveryError, match="disk you are recovering"):
        recovery.check_destination("disk:2", r"e:\out", drives)
    # works with no inventory too (letter check only)
    with pytest.raises(RecoveryError):
        recovery.check_destination("D:", r"d:\x", None)
    assert recovery.check_destination("E:", r"D:\Recovered", drives) == []
    assert recovery.check_destination("E:", r"\\nas\share\recovered", drives) == []
    with pytest.raises(RecoveryError, match="full path"):
        recovery.check_destination("E:", "Recovered", drives)
    with pytest.raises(RecoveryError, match="no drive Z"):
        recovery.check_destination("E:", r"Z:\x", drives)
    with pytest.raises(RecoveryError, match="Choose where"):
        recovery.check_destination("E:", "", drives)


def test_destination_space_warning(drives):
    small = recovery.judge_drives({**RAW, "vols": [*RAW["vols"][:2], {**RAW["vols"][2], "Free": 0}, RAW["vols"][3]]})
    small["volumes"][1]["free"] = 1000
    w = recovery.check_destination("C:", r"D:\x", small)
    assert w and "free" in w[0]


def test_tool_clean_refuses_same_drive(monkeypatch, drives):
    monkeypatch.setitem(recover_tools._DRIVES, "value", drives)
    tool = get_tool("recover_deleted")
    with pytest.raises(ToolError, match="overwrite"):
        tool.clean({"source": "E:", "dest": r"F:\out"})
    with pytest.raises(ToolError):
        tool.clean({"source": "E:", "dest": r"D:\out", "types": "custom", "extensions": ""})
    out = tool.clean({"source": "e", "dest": r'"D:\Recovered"', "types": "photos"})
    assert out["source"] == "E:" and out["dest"] == r"D:\Recovered" and out["own_folder"] is True and out["report"] is True


def test_extensions_and_formats():
    assert recovery.parse_extensions(".JPG, cr2;  *.mp4 jpg") == ["jpg", "cr2", "mp4"]
    with pytest.raises(RecoveryError):
        recovery.parse_extensions("jpg; ../x")
    assert recovery.extensions_for("all") == []
    assert "cr2" in recovery.extensions_for("photos")
    assert recovery.photorec_formats("custom", "cr2, nef, mp4, docx") == ["tif", "mov", "zip"]
    assert recovery.photorec_formats("all") == []


def test_winfr_argv():
    argv = recovery.winfr_argv("winfr.exe", "E:", r"D:\Recovered\run 1", "extensive", recovery.winfr_patterns(["jpg", "png"]))
    assert argv == ["winfr.exe", "E:", r"D:\Recovered\run 1", "/extensive", "/a", "/n*.jpg", "/n*.png"]
    assert recovery.winfr_patterns(["jpg"], r"\Users\me\Documents\*; *report*") == [r"\Users\me\Documents\*", "*report*"]
    with pytest.raises(RecoveryError):
        recovery.winfr_argv("winfr", "disk:2", "D:\\x", "regular", [])


def test_photorec_argv():
    argv = recovery.photorec_argv("photorec_win.exe", "E:", r"D:\r\recup_dir", r"D:\r\photorec.log", ["jpg", "mov"], False, False)
    assert argv[:7] == ["photorec_win.exe", "/log", "/logname", r"D:\r\photorec.log", "/d", r"D:\r\recup_dir", "/cmd"]
    assert argv[7] == r"\\.\E:"
    assert argv[8] == "partition_none,options,keep_corrupted_file_no,fileopt,everything,disable,jpg,enable,mov,enable,freespace,search"
    whole = recovery.photorec_argv("p", "disk:3", "o", "l", [], False, True)
    assert whole[7] == r"\\.\PhysicalDrive3" and whole[8].endswith("everything,enable,wholespace,search")
    assert "keep_corrupted_file," in whole[8]


def test_testdisk_argv_is_read_only():
    argv = recovery.testdisk_argv("testdisk_win.exe", 2, "t.log")
    assert argv[-2:] == [r"\\.\PhysicalDrive2", "analyze,search"]
    assert "write" not in " ".join(argv)


TESTDISK_LOG = """
Disk \\\\.\\PhysicalDrive3 - 31 GB / 29 GiB - CHS 3880 255 63
Analyse cylinder  3879/3879: 100%

Results
   * FAT32 LBA                0   1  1  3879 254 63   62332672 [CANON_DC]
     FAT32, blocksize=32768, 31 GB / 29 GiB
   D NTFS                  10   0  1    20 254 63     176715 [OLD]

Interface Write
"""


def test_parse_testdisk_log():
    found = recovery.parse_testdisk_log(TESTDISK_LOG)
    assert [(f["fs"], f["label"], f["status"]) for f in found] == [("FAT32", "CANON_DC", "Bootable"), ("NTFS", "OLD", "Deleted")]
    assert "blocksize=32768" in found[0]["detail"]
    assert recovery.parse_testdisk_log("no results here") == []


def _i_file(path: str, size: int, version: int = 2) -> bytes:
    ft = int((1_700_000_000 + 11644473600) * 10_000_000)
    if version == 2:
        name = (path + "\x00").encode("utf-16-le")
        return struct.pack("<qqqi", 2, size, ft, len(path) + 1) + name
    return struct.pack("<qqq", 1, size, ft) + path.encode("utf-16-le").ljust(520, b"\x00")


def test_parse_i_file_both_versions():
    for v in (1, 2):
        info = recovery.parse_i_file(_i_file(r"C:\Users\me\Pictures\cat.jpg", 1234, v))
        assert info == {"size": 1234, "deleted": pytest.approx(1_700_000_000), "original": r"C:\Users\me\Pictures\cat.jpg"}
    assert recovery.parse_i_file(b"short") is None


def test_restore_recycled_refuses_strange_paths(tmp_path):
    res = recovery.restore_recycled([r"C:\Windows\System32\drivers\etc\hosts", r"C:\$Recycle.Bin\S-1-5-21-1\..\x"], "original")
    assert not res["done"] and len(res["skipped"]) == 2
    with pytest.raises(RecoveryError):
        recovery.restore_recycled([], "folder", r"C:\x")
    with pytest.raises(RecoveryError):
        recovery.restore_recycled(["x"], "elsewhere")


def test_restore_versions_refuses_non_shadow_paths():
    res = recovery.restore_versions([r"C:\Users\me\secret.txt", r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\..\x"], "original")
    assert not res["done"] and len(res["skipped"]) == 2


def test_shadow_copies_sorted_and_filtered():
    rows = [{"Id": "a", "Device": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1", "Letter": "C:", "Created": "2026-12-01T10:00:00Z"},
            {"Id": "b", "Device": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2", "Letter": "C:", "Created": "2026-12-10T10:00:00Z"},
            {"Id": "c", "Device": r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3", "Letter": "D:", "Created": "2026-12-11T10:00:00Z"}]
    got = recovery.shadow_copies(rows, "c:")
    assert [s["id"] for s in got] == ["b", "a"]


def test_versions_of_compares_with_now(tmp_path):
    # a fake "shadow copy" folder standing in for \\?\GLOBALROOT\... and the live folder on "C:"
    snap = tmp_path / "snap"
    (snap / "docs").mkdir(parents=True)
    (snap / "docs" / "gone.txt").write_text("old")
    (snap / "docs" / "edited.txt").write_text("old")
    (snap / "docs" / "same.txt").write_text("same")
    live = tmp_path / "live" / "docs"
    live.mkdir(parents=True)
    (live / "edited.txt").write_text("new and longer")
    import os, shutil
    shutil.copy2(snap / "docs" / "same.txt", live / "same.txt")
    copies = [{"id": "x", "device": str(snap), "letter": "C:", "created": 1.0}]
    # versions_of takes a drive path; map "C:\docs" onto the fake roots
    orig_entry = recovery._entry

    def fake_entry(p):
        if p.startswith("C:\\docs"):  # only the "live" drive path; tmp_path itself may be on C: (Windows)
            p = str(tmp_path / "live") + os.sep + p[3:].replace("\\", os.sep)
        return orig_entry(p.replace("\\", os.sep))

    recovery._entry = fake_entry
    try:
        rows = recovery.versions_of("C:\\docs", copies)
    finally:
        recovery._entry = orig_entry
    status = {r["name"]: r["status"] for r in rows}
    assert status == {"gone.txt": "Deleted now", "edited.txt": "Changed", "same.txt": "Same"}


def test_recycle_items_and_restore(tmp_path, monkeypatch):
    """Uses a fake drive root: the parsing and moving logic is the same as on a real $Recycle.Bin."""
    sid = "S-1-5-21-111-222-333-1001"
    bin_dir = tmp_path / "$Recycle.Bin" / sid
    bin_dir.mkdir(parents=True)
    orig = tmp_path / "Pictures" / "cat.jpg"
    (bin_dir / "$RAB12CD.jpg").write_bytes(b"jpegdata")
    (bin_dir / "$IAB12CD.jpg").write_bytes(_i_file(str(orig), 8))
    monkeypatch.setattr(recovery, "Path", lambda p="": Path(str(tmp_path) if p in ("X:\\",) else p))
    items = recovery.recycle_items(["X:"], [sid])
    assert len(items) == 1 and items[0]["name"] == "cat.jpg" and items[0]["type"] == "Photos" and not items[0]["exists_now"]
    assert recovery.recycle_items(["X:"], ["S-1-5-21-other"]) == []


def test_organize_and_report(tmp_path):
    run = tmp_path / "run"
    (run / "recup_dir.1").mkdir(parents=True)
    (run / "recup_dir.1" / "f0001.jpg").write_bytes(b"a" * 10)
    (run / "recup_dir.1" / "f0002.pdf").write_bytes(b"b" * 20)
    (run / "recup_dir.1" / "f0003.xyz").write_bytes(b"c")
    (run / "photorec.log").write_text("log")
    files = recovery.list_files(run, ["recovered-files.csv"])
    assert len(files) == 3
    files = recovery.organize_by_type(run, files)
    assert sorted(p.relative_to(run).as_posix() for p in files) == ["Documents/f0002.pdf", "Other/f0003.xyz", "Photos/f0001.jpg"]
    assert not (run / "recup_dir.1").exists()
    rows = recovery.describe_files(run, files, True)
    report = recovery.write_report(run, rows, {"source": "E:", "method": "PhotoRec"})
    text = report.read_text("utf-8-sig").splitlines()
    assert text[0].startswith("# Recovered by NetworkTools") and "E:" in text[0]
    data = list(csv.DictReader(text[1:]))
    assert {r["type"] for r in data} == {"Photos", "Documents", "Other"} and all(len(r["sha256"]) == 64 for r in data)
    totals = recovery.totals_by_type(rows)
    assert sum(t["files"] for t in totals) == 3


def test_run_folder_is_new(tmp_path):
    a = recovery.run_folder(str(tmp_path), "E:", True, now=1_700_000_000)
    a.mkdir()
    b = recovery.run_folder(str(tmp_path), "E:", True, now=1_700_000_000)
    assert a != b and b.name.endswith("(2)") and a.name.startswith("Recovered from E ")
    assert recovery.run_folder(str(tmp_path), "disk:3", False) == tmp_path


def test_tools_in_recover_section():
    from networktools import plugins
    from networktools.plugins import sections
    secs = {s["id"]: s for s in sections.describe(plugins.all_tools())}
    assert secs["recover"]["tools"] == ["recover_drives", "recycle_bin", "previous_versions", "recover_deleted", "lost_partitions"]
    d = get_tool("recover_deleted").describe()
    src = next(f for f in d["fields"] if f["name"] == "source")
    dest = next(f for f in d["fields"] if f["name"] == "dest")
    assert src["options_from"] == "/api/recover/sources"
    assert dest["type"] == "folder" and dest["required"]


def test_winget_ids():
    from networktools import winactions
    assert "msstore" in winactions.winget_install_argv("winfr")
    assert "CGSecurity.TestDisk" in winactions.winget_install_argv("testdisk")
