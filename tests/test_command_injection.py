import pytest

from securereview import Confidence

VULNERABLE = {
    "os.system": 'import os\nos.system("ping " + host)',
    "imported name": 'from os import system\nsystem(f"ping {host}")',
    "module alias": 'import subprocess as sp\nsp.run(f"ping {host}", shell=True)',
    "list with shell": 'import subprocess\nsubprocess.call(["ping", host], shell=True)',
    "popen": 'import os\nos.popen("ls %s" % path)',
    "getoutput": 'import subprocess\nsubprocess.getoutput(f"ls {path}")',
    "asyncio": 'import asyncio\nasyncio.create_subprocess_shell(f"ls {path}")',
    "bash -c": 'import subprocess\nsubprocess.run(["bash", "-c", f"ls {path}"])',
    "cmd /c": 'import subprocess\nsubprocess.run(["cmd.exe", "/C", "dir " + path])',
    "one value left unquoted": """
        import os, shlex
        os.system(f"cp {shlex.quote(a)} {b}")
    """,
}

SAFE = {
    "argument list": 'import subprocess\nsubprocess.run(["ping", host])',
    "shell=False": 'import subprocess\nsubprocess.run(f"ping {host}", shell=False)',
    "constant": 'import os\nos.system("clear")',
    "constant either way": 'import os\nos.system("cls" if os.name == "nt" else "clear")',
    "quoted": 'import os, shlex\nos.system(f"ls {shlex.quote(path)}")',
    "python itself": 'import os, sys\nos.system(f"{sys.executable} -m pip list")',
    "unrelated system method": 'device.system("ping " + host)',
}


@pytest.mark.parametrize("code", VULNERABLE.values(), ids=VULNERABLE.keys())
def test_vulnerable(scan, code):
    assert [f.rule_id for f in scan(code)] == ["SR002"]


@pytest.mark.parametrize("code", SAFE.values(), ids=SAFE.keys())
def test_safe(scan, code):
    assert scan(code) == []


@pytest.mark.parametrize(
    ("command", "confidence"),
    [
        ("input()", Confidence.HIGH),
        ("sys.argv[1]", Confidence.HIGH),
        ('"ls " + path', Confidence.MEDIUM),
        ("command", Confidence.LOW),
    ],
)
def test_confidence_depends_on_what_is_known(scan, command, confidence):
    (finding,) = scan(f"import os, sys\nos.system({command})")
    assert finding.confidence is confidence
