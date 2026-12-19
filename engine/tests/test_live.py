import asyncio

from networktools.plugins.base import JobContext


class FakeDb:
    def set_job_command(self, *a):
        pass


def test_live_updates_throttle_and_flush():
    sent = []

    async def emit(kind, data):
        sent.append((kind, data))

    async def main():
        ctx = JobContext("j", FakeDb(), emit)
        for i in range(5):
            await ctx.table("T", [], [{"n": i}], live=True)
        assert len(sent) == 1  # first goes out at once, the rest are held
        await asyncio.sleep(0.5)
        assert sent[-1][1]["rows"] == [{"n": 4}]  # newest held update is flushed
        await ctx.table("T", [], [{"n": 9}], live=True)
        await ctx.table("T", [], [{"n": 10}])  # final replaces anything held back
        await asyncio.sleep(0.5)
        assert sent[-1][1]["rows"] == [{"n": 10}] and sent[-1][1]["live"] is False

    asyncio.run(main())


def test_run_process_on_line():
    lines = []

    async def emit(kind, data):
        pass

    async def on_line(line):
        lines.append(line)

    async def main():
        ctx = JobContext("j", FakeDb(), emit)
        await ctx.run_process(["sh", "-c", "echo a; echo b"], on_line=on_line, show=False)

    asyncio.run(main())
    assert lines == ["a", "b"]


def test_sections_place_every_tool(tmp_path):
    from fastapi.testclient import TestClient

    from networktools.main import create_app

    with TestClient(create_app(db_path=tmp_path / "s.db", token="t")) as c:
        c.headers["x-nt-token"] = "t"
        secs = c.get("/api/sections").json()
        tools = {t["id"]: t for t in c.get("/api/tools").json()}
    placed = [i for s in secs for i in s["tools"]]
    assert len(placed) == len(set(placed))
    assert set(placed) == {i for i, t in tools.items() if t["nav"]}
    assert "investigate" not in placed
    by = {s["id"]: s for s in secs}
    assert by["dns"]["tools"] == ["dns_lookup", "dns_propagation", "dns_leak"] and by["dns"]["shared"] == ["name", "rtype"]
    assert not by["utilities"]["hidden"] and all(s["layout"] == "tabs" for s in secs if s["id"] != "utilities")
    # Utilities took over Infrastructure: big enough for a side menu, grouped by subgroup
    assert "infrastructure" not in by and by["utilities"]["layout"] == "menu"
    assert by["utilities"]["tools"] == ["subnet", "mac_vendor", "dhcp_tester", "snmp_walk", "sftp_transfer", "file_server",
                                        "tftp_server", "serial_ports"]
    assert "install_component" not in placed  # Settings > Add-ons is its home
    assert "switch_port" not in tools
    assert by["discover"]["tools"][:3] == ["lan_discovery", "service_discovery", "port_scan"]
    assert by["troubleshoot"]["tools"] == ["network_check", "ping", "traceroute", "web_request", "port_listener"]
    assert set(by["thispc"]["tools"]) >= {"windows_artifacts", "persistence_check"}
    assert tools["traceroute"]["tab"] == "Traceroute" and tools["traceroute"]["basic"] == ["host", "method", "port"]


def test_section_menu_from_seven_tools():
    from networktools.plugins import sections
    from networktools.plugins.base import Tool

    class T(Tool):
        category = "Forensics"

    many = []
    for i in range(7):
        t = T()
        t.id, t.name = f"x{i}", f"X{i}"
        many.append(t)
    out = sections.describe(many)
    assert out[0]["id"] == "thispc" and out[0]["layout"] == "menu"
