from networktools import identify


def test_guess_types():
    assert identify.guess([9100, 80])["type"] == "printer"
    assert identify.guess([62078])["type"] == "phone"
    assert identify.guess([8009, 8008])["type"] == "iot"
    assert identify.guess([3389, 445, 139])["type"] == "computer"
    assert identify.guess([5000, 5001, 22])["type"] == "server"
    assert identify.guess([22])["type"] == "server" and not identify.guess([22])["strong"]
    assert identify.guess([], ["_googlecast._tcp"])["type"] == "iot"
    assert identify.guess([], mac_random=True)["type"] == "phone"
    assert identify.guess([]) is None
