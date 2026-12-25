# Installation Guide

Complete step-by-step guide to installing Claude Security Tools on Windows 11 + WSL 2 + Kali Linux.

---

## Prerequisites Check

### Windows Requirements

- **Windows 11** (Build 22000 or higher)
- **Admin privileges**
- **Virtualization enabled** in BIOS

### Hardware Requirements

- **CPU**: 64-bit processor with virtualization support
- **RAM**: 8GB minimum, 16GB recommended
- **Disk**: 20GB free space
- **Network**: Internet connection

---

## Install WSL 2

### Step 1: Enable WSL

**Open PowerShell as Administrator:**

```powershell
# Enable WSL and Virtual Machine Platform
wsl --install

# If already installed, update to WSL 2
wsl --set-default-version 2
```

### Step 2: Restart Computer

Restart when prompted.

### Step 3: Verify Installation

```powershell
# Check WSL version
wsl --version
```

---

## Install Kali Linux

### Option 1: Microsoft Store (Recommended)

1. Open **Microsoft Store**
2. Search for "**Kali Linux**"
3. Click **Get** or **Install**

### Option 2: Command Line

```powershell
# Install Kali Linux directly
wsl --install -d kali-linux
```

### Initial Setup

1. Launch **Kali Linux** from Start Menu
2. Create username and password
3. Wait for setup to complete

### Update Kali (Optional)

```bash
sudo apt update && sudo apt upgrade -y
```

---

## Install Docker Desktop

### Step 1: Download

1. Go to [Docker Desktop for Windows](https://www.docker.com/products/docker-desktop/)
2. Download and run installer

### Step 2: Enable WSL Integration

1. Open **Docker Desktop**
2. Go to **Settings → Resources → WSL Integration**
3. Enable: **kali-linux**
4. Click **Apply & Restart**

### Step 3: Verify

```bash
# From Kali WSL
docker --version
docker-compose --version
docker run hello-world
```

---

## Install Claude Desktop

1. Go to [claude.ai](https://claude.ai)
2. Download for Windows
3. Install and sign in

---

## Setup Claude Security Tools

### Step 1: Clone Repository

```bash
# From Kali WSL
cd ~
git clone https://github.com/samtesura/claude-security-tools.git
cd claude-security-tools
chmod +x setup.sh
```

### Step 2: Run Setup

```bash
./setup.sh
```

### Step 3: Verify

```bash
docker-compose ps
```

---

## Configure Claude Desktop

### Edit Config File

**Path:** `%APPDATA%\Claude\claude_desktop_config.json`

Add:

```json
{
  "mcpServers": {
    "security-testing": {
      "command": "wsl",
      "args": [
        "-d",
        "kali-linux",
        "--exec",
        "docker",
        "exec",
        "-i",
        "mcp-security-server",
        "python3",
        "/root/mcp_security_server.py"
      ],
      "env": {
        "SCAN_DB_PATH": "/data/scans.db",
        "RESULTS_PATH": "/data/results"
      }
    }
  }
}
```

### Restart Claude

1. Close Claude Desktop completely
2. Reopen
3. Check 🔌 icon shows "security-testing" connected

---

## Choose what Claude may do

The server starts **read-only**: Claude can read the scan history and search the offline Exploit-DB, nothing else.

To let Claude scan:

1. List your authorized targets in a scope file. Either edit `scope.example.json` and rebuild (`docker-compose build`), or put a `scope.json` in a folder of its own and mount that folder on `/etc/mcp` (see the comment in `docker-compose.yml`).
2. Set `MCP_READ_ONLY=0` in `.env`.
3. Run `docker-compose up -d`, then restart Claude Desktop.

Set it back to `1` the same way when you're done.

With a scope file, Metasploit is limited to `auxiliary/scanner/*` modules with `RHOSTS` set, and `post/*`. Scanners known to ignore `RHOSTS` are refused too, but that list is kept by hand and can miss a new one. You can allow other modules under `msf_modules` and other options under `msf_options`, but the scope file can't limit what those reach, so read each call before you approve it.

---

## Verification

With scanning turned on, ask Claude:
```
Can you run a ping scan on 127.0.0.1 using nmap?
```

You should see scan results!

---

## Troubleshooting

### Docker Not Found

```powershell
# From PowerShell
wsl --shutdown
# Restart Docker Desktop
# Reopen Kali WSL
```

### Container Build Fails

```bash
mkdir -p ~/.docker
echo '{"credsStore": ""}' > ~/.docker/config.json
docker-compose build --pull --no-cache
```

### Claude Can't Connect

1. Verify container: `docker-compose ps`
2. Check config path
3. Restart Claude Desktop
4. Check logs: `docker-compose logs -f`

---

### Claude Can't Connect After a Reboot

The container no longer starts by itself. Run `docker-compose up -d`, then restart Claude Desktop.

### A Tool Is Missing or Refuses a Call After Updating to v1.2.0

| What you see | Why | What to do |
|---|---|---|
| Only `get_scan_history` and `searchsploit_lookup` are listed | Read-only mode is on | Set `MCP_READ_ONLY=0` in `.env`, run `docker-compose up -d`, restart Claude Desktop |
| `Option '...' is not on the list of options known to be safe` | Metasploit options are checked by name | If the option can't name a target, a local file or a command, add it under `msf_options` in the scope file |
| `Module '...' may act on something other than RHOSTS` | The scope file can't limit such a module | If you accept that, add its full name under `msf_modules` in the scope file |
| `No module named '...'` | Only full names of installed modules work, not old names or search words | Look the name up with `search` in `msfconsole` |
| `Target '...' not in scope` for `DOMAIN` or `VHOST` | Those name a host or domain too | Add the name under `hosts` in the scope file |
| `only printable ASCII without < or > is allowed` | Such a value could run code in Metasploit | Run that module by hand in `msfconsole` |
| `option ...: '...' is not a valid value` | Numbers and switches must look like one (`RPORT` takes one number, `SSL` true or false) | Correct the value |
| SQLmap only tests a redirect page | It stays on the host you named, even if the site redirects from `example.com` to `www.example.com` | Scan the final address directly |
| `wordlist must be an existing file in ...` | Wordlists only come from the wordlist folders | Put the file in `./wordlists` and use `/usr/share/wordlists/custom/<file>` |
| `rockyou.txt` is refused | Kali ships it compressed as `rockyou.txt.gz` | Let `setup.sh` download it, then use `/usr/share/wordlists/custom/rockyou.txt` (John's default) |
| `MCP_READ_ONLY must be 1 or 0` in Claude Desktop's MCP log | The value in `.env` is something else | Use `1` or `0` |

After editing `scope.example.json`, rebuild with `docker-compose build && docker-compose up -d`. To check which version is running: `docker-compose exec mcp-security grep __version__ /root/mcp_security_server.py`

---

## Stop or Remove the Server

Removing the entry from Claude Desktop's config only cuts Claude's connection. The container keeps running as root, with host networking, until you stop it.

**Stop it** (start again with `docker-compose up -d`):

```bash
cd ~/claude-security-tools
docker-compose down
docker ps --filter name=mcp-security-server   # should list nothing
```

Scan history and results in `data/` stay. John's list of cracked passwords and Metasploit's loot live inside the container, so `down` deletes them, and so does an `up -d` after a rebuild or a changed setting. Use `docker-compose stop` and `docker-compose start` to keep them.

**Remove it completely:**

1. Delete the `security-testing` entry from `claude_desktop_config.json` and restart Claude Desktop.
2. Run `docker-compose down --rmi local --volumes`. It removes the container and the image.
3. If you used a WPScan API token, revoke it in your WPScan account, then delete `.env`.
4. Scan results stay in `data/`. They can hold sensitive findings and the hashes and passwords you used, so delete the folder once you no longer need it.

---

For more issues, see [GitHub Issues](https://github.com/samtesura/claude-security-tools/issues).