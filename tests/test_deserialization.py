import pytest

from securereview import Confidence


@pytest.mark.parametrize(
    "code",
    [
        "import pickle\npickle.loads(data)",
        "from pickle import load\nload(handle)",
        "import marshal\nmarshal.loads(data)",
        "import pandas as pd\npd.read_pickle(path)",
        "import yaml\nyaml.load(text)",
        "import yaml\nyaml.load(text, Loader=yaml.Loader)",
        "import yaml\nyaml.load(text, yaml.UnsafeLoader)",
        "import yaml\nyaml.unsafe_load(text)",
        "import torch\ntorch.load(path, weights_only=False)",
    ],
)
def test_vulnerable(scan, code):
    assert [f.rule_id for f in scan(code)] == ["SR005"]


@pytest.mark.parametrize(
    "code",
    [
        "import json\njson.loads(data)",
        "import pickle\npickle.dumps(data)",
        "import pickle\npickle.loads(b'N.')",
        "import yaml\nyaml.safe_load(text)",
        "import yaml\nyaml.load(text, Loader=yaml.SafeLoader)",
        "from yaml import load, CSafeLoader as Loader\nload(text, Loader=Loader)",
        "import torch\ntorch.load(path)",
        "def load(x):\n    return x\nload(data)",
    ],
)
def test_safe(scan, code):
    assert scan(code) == []


def test_user_input_is_high_confidence(scan):
    (finding,) = scan("import pickle\nfrom flask import request\npickle.loads(request.data)")
    assert finding.confidence is Confidence.HIGH
