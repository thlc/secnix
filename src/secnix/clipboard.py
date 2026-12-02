import os
import shutil
import subprocess


class ClipboardError(Exception):
    pass


def _candidates() -> list[list[str]]:
    cands = []
    if os.environ.get("WAYLAND_DISPLAY"):
        cands.append(["wl-copy"])
    if os.environ.get("DISPLAY"):
        cands += [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]
    return cands


def copy(text: str) -> str:
    """Copy to the desktop clipboard; return the tool used."""
    for argv in _candidates():
        if not shutil.which(argv[0]):
            continue
        # The tools fork to keep owning the selection: never capture their output.
        res = subprocess.run(argv, input=text.encode(), stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, timeout=5, check=False)
        if res.returncode == 0:
            return argv[0]
    raise ClipboardError("no clipboard tool: install wl-clipboard (Wayland) or xclip/xsel (X11)")
