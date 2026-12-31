import pytest
import requests

@pytest.mark.skip(reason='flaky')
def test_login():
    r = requests.get('https://example.com', verify=False)
    assert r.status_code == 200
