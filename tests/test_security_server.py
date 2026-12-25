"""Tests for mcp_security_server.py. No scan tool runs: every command is stubbed.

    pip install "mcp<2" pytest
    python -m pytest tests
"""

import asyncio
import importlib.util
import inspect
import json
import os
import re
import shlex
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = Path(__file__).resolve().parent.parent / "mcp_security_server.py"
SCOPE = {
    "cidrs": ["10.0.0.0/24", "10.0.2.0/24"],
    "hosts": ["Lab.Test"],
    "url_patterns": [],
    "msf_options": ["FilePath"],
    "msf_modules": ["auxiliary/gather/listed", "auxiliary/old/alias", "post/words-to-search"],
}
MODULES = (
    "auxiliary/scanner/ssh/ssh_version", "auxiliary/scanner/discovery/ipv6_multicast_ping",
    "auxiliary/scanner/telephony/wardial", "auxiliary/scanner/http/azure_ad_login",
    "auxiliary/scanner/oracle/oracle_login", "auxiliary/gather/listed", "auxiliary/server/other",
    "auxiliary/scanner/http/some_new_module", "post/multi/gather/env",
)
LOOKUP_TOOLS = {"get_scan_history", "searchsploit_lookup"}
ACTIVE_TOOLS = {
    "nmap_basic", "nmap_advanced", "nikto_scan", "sqlmap_scan", "wpscan_scan",
    "dirb_scan", "hydra_bruteforce", "john_crack", "msfconsole_run",
}


@pytest.fixture
def env(tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps(SCOPE))
    lists = tmp_path / "wordlists"
    lists.mkdir()
    (lists / "users.txt").write_text("admin\n")
    (tmp_path / "secret.txt").write_text("not a wordlist\n")
    return {
        "MCP_SCOPE_FILE": str(tmp_path / "scope.json"),
        "SCAN_DB_PATH": str(tmp_path / "scans.db"),
        "RESULTS_PATH": str(tmp_path / "results"),
        "MCP_WORDLIST_DIRS": str(lists),
        "MCP_READ_ONLY": "0",
    }


def load(monkeypatch, env):
    """Import a fresh copy of the server under the given environment."""
    for name in ("MCP_SCOPE_FILE", "MCP_SCOPE_MODE", "MCP_READ_ONLY", "MCP_WORDLIST_DIRS"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    spec = importlib.util.spec_from_file_location("server_under_test", SERVER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.MSF_MODULES_DIR = str(Path(env["RESULTS_PATH"]).parent / "modules")
    for name in MODULES:
        path = Path(module.MSF_MODULES_DIR, name + ".rb")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    module.real_run_command = module.run_command
    module.commands = []

    def record(cmd, timeout=300):
        module.commands.append(cmd)
        return {"success": True, "stdout": "", "stderr": "", "returncode": 0}

    module.run_command = record
    return module


@pytest.fixture
def server(monkeypatch, env):
    return load(monkeypatch, env)


def run_msf(server, options, module="auxiliary/scanner/ssh/ssh_version", **kwargs):
    if not any(name.upper() in ("RHOSTS", "RHOST") for name in options):
        options = {**options, "RHOSTS": "10.0.0.9"}
    asyncio.run(server.msfconsole_run(module, options, **kwargs))
    return Path(server.commands[-1][-1]).read_text().splitlines()


# --- Metasploit script -------------------------------------------------------

@pytest.mark.parametrize("value", [
    "<%", "a <b", "a> b", "<ruby>", "one\ntwo", "one\rtwo", "one\x0btwo", "caf\u00e9", "a\u2028b",
])
def test_option_value_cannot_reach_the_script_interpreter(server, value):
    for name in ("USERNAME", "RHOSTS", "FILEPATH"):
        with pytest.raises(ValueError):
            asyncio.run(server.msfconsole_run("auxiliary/scanner/ssh/ssh_version", {name: value}))
    assert server.commands == []


@pytest.mark.parametrize("name, good, bad", [
    ("RPORT", "443", ['443" -x "', "443 1", "", "-1", "0x1", "1\n", "0", "65536", "99999"]),
    ("RPORT", "65535", []),
    ("RPORT", "8080", []),
    ("RPORT", "60000", []),
    ("THREADS", "10", ["ten", "1.5"]),
    ("SESSION", "-1", ["--1", "1 2"]),
    ("PORTS", "1-1024, 8080", ["1;2", '1"', "ssh"]),
    ("SSL", "True", ["maybe", "true x", "", "on"]),
    ("METHOD", "GET", ['GET"', "GET;x"]),
])
def test_plain_options_must_have_their_form(server, name, good, bad):
    assert run_msf(server, {name: good})
    for value in bad:
        with pytest.raises(ValueError):
            run_msf(server, {name: value})


@pytest.mark.parametrize("name", ["X\n<%", "<ruby>", "A B", "X\n", "", "-g"])
def test_option_name_cannot_reach_the_script_interpreter(server, name):
    with pytest.raises(ValueError):
        run_msf(server, {name: "x"})


@pytest.mark.parametrize("action", ["exploit", "run\nuse x", "run ", ""])
def test_action_restriction(server, action):
    with pytest.raises(ValueError):
        run_msf(server, {}, action=action)


def test_options_are_checked_in_audit_mode_too(monkeypatch, env):
    del env["MCP_SCOPE_FILE"]
    server = load(monkeypatch, {**env, "MCP_SCOPE_MODE": "audit"})
    for options in ({"USERNAME": "<%"}, {"USERNAME": "file:/etc/hostname"}, {"RHOSTS": "x file:/etc/hostname"}):
        with pytest.raises(ValueError):
            run_msf(server, options)
    with pytest.raises(PermissionError):
        run_msf(server, {"SOME_LOCAL_FILE": "/etc/hostname"})
    with pytest.raises(PermissionError):
        run_msf(server, {}, module="auxiliary/server/other")
    assert run_msf(server, {"USERNAME": "ok", "RHOSTS": "192.0.2.1"}, module="auxiliary/scanner/ssh/ssh_version")[1:3] == [
        "set USERNAME ok", "set RHOSTS 192.0.2.1"]


@pytest.mark.parametrize("value", ["plain", "two words", "it's", 'a "b" \\c', "-g", "", "#x", " lead", "p%40ss&;$`"])
def test_metasploit_reads_back_the_exact_value(server, value):
    # Metasploit splits a line with Ruby's Shellwords, which follows the same rules as shlex.
    line = run_msf(server, {"PASSWORD": value})[1]
    assert shlex.split(line) == ["set", "PASSWORD", value]


def test_script_layout(server):
    assert run_msf(server, {"RHOSTS": "10.0.0.5, lab.test", "RPORT": 22, "THREADS": "4"}, action="check") == [
        "use auxiliary/scanner/ssh/ssh_version",
        "set RHOSTS 10.0.0.5 lab.test", "set RPORT 22", "set THREADS 4", "check", "exit -y",
    ]


@pytest.mark.parametrize("module", ["exploit/x/y", "auxiliary/x\nexit", "auxiliary/<x", "auxiliary/x y",
                                    "auxiliary/scanner//ssh/ssh_version", "auxiliary/scanner/ssh/ssh_version/"])
def test_module_restriction(server, module):
    with pytest.raises(ValueError):
        run_msf(server, {}, module=module)


@pytest.mark.parametrize("module", ["auxiliary/old/alias", "post/words-to-search"])
def test_module_must_exist_under_its_own_name(server, module):
    with pytest.raises(ValueError, match="No module named"):
        run_msf(server, {}, module=module)


@pytest.mark.parametrize("module", [
    "auxiliary/server/other", "auxiliary/scanner/discovery/ipv6_multicast_ping",
    "auxiliary/scanner/telephony/wardial", "auxiliary/scanner/http/azure_ad_login",
    "auxiliary/scanner/oracle/oracle_login", "auxiliary/scanner/http/some_new_module",
    "auxiliary/scanner/SSH/ssh_version", "auxiliary/scanner", "post/multi/gather/env",
])
def test_module_that_is_not_listed_is_refused(server, module):
    with pytest.raises(PermissionError, match="msf_modules"):
        run_msf(server, {}, module=module)


def test_operator_can_allow_a_module(server):
    module = "auxiliary/gather/listed"
    assert server.build_msf_script(module, {}, "run") == f"use {module}\nrun\nexit -y\n"


@pytest.mark.parametrize("options", [{}, {"RHOSTS": ""}, {"RHOSTS": " , "}, {"RPORT": "22"}])
def test_scanner_needs_a_target(server, options):
    with pytest.raises(ValueError, match="Set RHOSTS"):
        server.build_msf_script("auxiliary/scanner/ssh/ssh_version", options, "run")


def test_tools_cannot_read_the_client_connection(server):
    # Put data on this process's own input, as a client would.
    saved, (reader, writer) = os.dup(0), os.pipe()
    os.write(writer, b"client message\n")
    os.close(writer)
    os.dup2(reader, 0)
    try:
        result = server.real_run_command([sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"])
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(reader)
    assert result["stdout"].strip() == "''"


def test_nikto_target_is_a_host_not_a_file(monkeypatch, env):
    del env["MCP_SCOPE_FILE"]
    server = load(monkeypatch, {**env, "MCP_SCOPE_MODE": "audit"})
    for target in ("etc/hosts", "192.0.2.0/24"):
        with pytest.raises(ValueError):
            asyncio.run(server.nikto_scan(target))
    asyncio.run(server.nikto_scan("192.0.2.1"))


def test_sqlmap_stays_on_the_checked_host(server):
    asyncio.run(server.sqlmap_scan("http://lab.test:8080/a?id=1"))
    cmd = server.commands[-1]
    assert cmd[cmd.index("--answers") + 1] == "refresh intent=N"
    scope = re.compile(cmd[cmd.index("--scope") + 1])
    for url in ("http://lab.test:8080/b", "https://lab.test", "http://u@lab.test/?x"):
        assert scope.search(url)
    for url in ("http://lab.test.evil.example/", "http://evil.example/http://lab.test/", "http://labxtest/",
                "http://lab.test@evil.example/", "http://evil.example/?@lab.test/"):
        assert not scope.search(url)


# --- Scope -------------------------------------------------------------------

@pytest.mark.parametrize("name", ["RHOSTS", "rhost", "DHOST", "VHOST", "RHOSTNAME", "DOMAIN", "NS", "DomainControllerRhost"])
def test_every_host_option_is_scope_checked(server, name):
    run_msf(server, {name: "10.0.0.5"})
    for outside in ("192.0.2.1", "10.0.0.5 192.0.2.1", "10.0.0.5,192.0.2.1", "http://192.0.2.1/", "0.0.0.0/0", "other.test"):
        with pytest.raises(PermissionError):
            run_msf(server, {name: outside})
    for odd in ('"10.0.0.5"', "10.0.0.5\\", "f'i'le:/etc/hostname"):
        with pytest.raises(ValueError):
            run_msf(server, {name: odd})


@pytest.mark.parametrize("name", ["Proxies", "SRVHOST", "LHOST", "ACTION", "SOME_NEW_HOST_OPTION"])
def test_unknown_option_is_refused_when_scope_is_enforced(server, name):
    with pytest.raises(PermissionError, match="msf_options"):
        run_msf(server, {name: "10.0.0.5"})


def test_operator_can_allow_an_option(server):
    assert "set FILEPATH /etc/issue" in run_msf(server, {"FILEPATH": "/etc/issue"})


@pytest.mark.parametrize("target, allowed", [
    ("LAB.test", True), ("10.0.0.1-20", True), ("10.0.0.0/25", True), ("10.0.0.0/23", False), ("10.0.1.7", False),
])
def test_scope_targets(server, target, allowed):
    if allowed:
        server.enforce_scope_target(target)
    else:
        with pytest.raises(PermissionError):
            server.enforce_scope_target(target)


def test_range_with_a_hole_is_refused(monkeypatch, env, tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"cidrs": ["10.0.0.0/30", "10.0.0.248/29"]}))
    server = load(monkeypatch, env)
    server.enforce_scope_target("10.0.0.1-3")
    with pytest.raises(PermissionError):
        server.enforce_scope_target("10.0.0.1-254")


def test_ipv6_zone_cannot_carry_another_target(monkeypatch, env, tmp_path):
    (tmp_path / "scope.json").write_text(json.dumps({"cidrs": ["fd00::/64"]}))
    server = load(monkeypatch, env)
    run_msf(server, {"RHOSTS": "fd00::1"})
    server.enforce_scope_url("http://[fd00::1]/")
    for target in ("fd00::1%x", "fd00::1%1-fd01::9", "fd00::1%1/64"):
        with pytest.raises(PermissionError):
            run_msf(server, {"RHOSTS": target})
    with pytest.raises(PermissionError):
        server.enforce_scope_url("http://[fd00::1%25x]/")


# --- Wordlists ---------------------------------------------------------------

def bad_wordlists(env):
    lists = Path(env["MCP_WORDLIST_DIRS"])
    secret = lists.parent / "secret.txt"
    # These exist, so only the folder and comma checks can refuse them.
    sibling = lists.parent / "wordlists-other" / "x"
    joined = Path(f"{lists}/users.txt,{secret}")
    for path in (sibling, joined):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    return [str(secret), "/etc/passwd", str(lists), str(lists / "missing.txt"),
            f"{lists}/../secret.txt", str(joined), str(sibling)]


def test_only_wordlists_can_be_used_as_wordlists(server, env):
    good = str(Path(env["MCP_WORDLIST_DIRS"]) / "users.txt")

    def calls(path):
        return [
            server.hydra_bruteforce("10.0.0.5", "ssh", path, good),
            server.hydra_bruteforce("10.0.0.5", "ssh", good, path),
            server.dirb_scan("http://10.0.0.5/", wordlist=path),
            server.john_crack("hash", wordlist=path),
        ] + [
            server.msfconsole_run("auxiliary/scanner/ssh/ssh_version", {"RHOSTS": "10.0.0.5", name: path})
            for name in ("USER_FILE", "PASS_FILE", "USERPASS_FILE", "WORDLIST", "DICTIONARY")
        ]

    for call in calls(good):
        asyncio.run(call)
    assert len(server.commands) == 9
    for path in bad_wordlists(env):
        for call in calls(path):
            with pytest.raises(ValueError):
                asyncio.run(call)
    assert len(server.commands) == 9


def test_default_wordlist_folders(monkeypatch, env):
    server = load(monkeypatch, {**env, "MCP_WORDLIST_DIRS": ""})
    assert server.WORDLIST_DIRS == [
        "/usr/share/wordlists", "/usr/share/dirb/wordlists",
        "/usr/share/metasploit-framework/data/wordlists"]


def test_john_show_needs_no_wordlist(server):
    assert inspect.signature(server.john_crack).parameters["wordlist"].default == (
        "/usr/share/wordlists/custom/rockyou.txt")
    asyncio.run(server.john_crack("hash", show=True))
    assert "--show" in server.commands[-1]


# --- Read-only mode and hints, over a real MCP connection ----------------------

def over_stdio(env, call=None):
    async def session():
        params = StdioServerParameters(command=sys.executable, args=[str(SERVER)], env=env)
        async with stdio_client(params) as streams, ClientSession(*streams) as client:
            await client.initialize()
            tools = {t.name: t for t in (await client.list_tools()).tools}
            result = await client.call_tool(*call) if call else None
            return tools, result
    return asyncio.run(session())


@pytest.mark.parametrize("flag", [None, "", "1", "true"])
def test_read_only_is_the_default(env, flag):
    del env["MCP_READ_ONLY"]
    if flag is not None:
        env["MCP_READ_ONLY"] = flag
    tools, result = over_stdio(env, ("nmap_basic", {"target": "10.0.0.5"}))
    assert set(tools) == LOOKUP_TOOLS
    assert result.isError


def test_all_tools_with_read_only_off(env):
    tools, result = over_stdio(env, ("msfconsole_run", {
        "module": "auxiliary/scanner/ssh/ssh_version", "options": {"USERNAME": "x"}}))
    assert set(tools) == LOOKUP_TOOLS | ACTIVE_TOOLS
    assert {n for n, t in tools.items() if t.annotations.readOnlyHint} == LOOKUP_TOOLS
    assert {n for n, t in tools.items() if t.annotations.destructiveHint} == {
        "nikto_scan", "sqlmap_scan", "hydra_bruteforce", "msfconsole_run"}
    assert result.isError and "No module named" in result.content[0].text


def test_unclear_read_only_value_stops_the_server(monkeypatch, env):
    with pytest.raises(RuntimeError, match="MCP_READ_ONLY"):
        load(monkeypatch, {**env, "MCP_READ_ONLY": "maybe"})
