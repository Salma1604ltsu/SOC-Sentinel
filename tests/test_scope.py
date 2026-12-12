import pytest
from fastapi import HTTPException
from backend.app.main import ip_intel


@pytest.mark.parametrize("address,scope", [
    ("172.31.1.2", "private"), ("::1", "loopback"), ("fe80::1", "link_local")
])
def test_scope(address, scope):
    assert ip_intel(address, None)["classification"] == scope


def test_bad_input():
    with pytest.raises(HTTPException) as error:
        ip_intel("invalid", None)
    assert error.value.status_code == 400
