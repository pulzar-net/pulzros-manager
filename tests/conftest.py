import json
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parent.parent / 'spec' / 'examples'


@pytest.fixture
def example():
    return lambda name: json.loads((EXAMPLES / name).read_text())
