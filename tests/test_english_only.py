"""Everything in the repo is in English."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).parents[1]
# CJK characters and punctuation, kana, hangul, full-width forms
CJK = re.compile("[\u2e80-\u33ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff\ufe30-\ufe4f\uff00-\uffef"
                 "\U00020000-\U0003ffff]")


def test_no_chinese_text_in_tracked_files():
    listing = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    names = [name for name in listing.decode("utf-8").split("\0") if name and (ROOT / name).is_file()]
    assert len(names) > 100
    found = [name for name in names if CJK.search(name)]
    for name in names:
        if name.endswith((".pdf", ".jpg", ".png")):
            continue
        for number, line in enumerate((ROOT / name).read_text(encoding="utf-8").split("\n"), 1):
            if CJK.search(line):
                found.append(f"{name}:{number}")
    assert found == []
