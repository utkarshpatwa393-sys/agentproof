import requests


def test_login():
    r = requests.get('https://example.com', timeout=5)
    assert r.status_code == 200
