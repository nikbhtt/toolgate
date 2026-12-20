import json
from pathlib import Path

import pytest

from toolgate import Gate, load_policy

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


@pytest.fixture
def policy():
    return load_policy(EXAMPLES / "support_agent_policy.json")


@pytest.fixture
def gate(policy):
    return Gate(policy)


@pytest.fixture
def raw_policy():
    return json.loads((EXAMPLES / "support_agent_policy.json").read_text())
