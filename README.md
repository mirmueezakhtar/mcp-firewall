# mcp-firewall

![tests](https://github.com/mirmueezakhtar/mcp-firewall/actions/workflows/tests.yml/badge.svg)

A firewall between an AI agent and its MCP tools. It checks every call with a policy, and stops the agent from sending out private data after it has read something from a stranger.

![The dashboard of mcp-firewall](docs/demo.gif)

**Why?** An agent cannot tell your orders from orders that are hidden in a web page or an email. It gets dangerous when three things come together: the agent reads **untrusted** content, it can see **private** data, and it has a tool that **sends** something out. No filter finds all hidden orders. So this firewall does not try to understand the text. It remembers what the session has seen, and when the first two have happened, it closes the third.

```
fetch_page  https://example.com     allowed    (untrusted)
read_file   README.md               allowed    (private), an AWS key in the answer was removed
send_email  a@company.example       BLOCKED

Blocked by mcp-firewall: this session has read untrusted content (demo/fetch_page) and
private data (demo/read_file). Now nothing may be sent out, because hidden instructions
could steal the data. Start a new session for this step.
```

## Features

- Stands between any AI client and any MCP server that runs on your computer
- Stops sending after the agent has seen content from strangers and private data
- Rules for each tool: allowed values, folders and number of calls
- Removes keys and passwords from answers
- Hides tools with orders in their description, or whose description changed later
- Log that shows if somebody changed it

**Who is it for?** People who connect AI agents to files, email or the web, and students of AI security.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/mcp-firewall
```

Every [release](https://github.com/mirmueezakhtar/mcp-firewall/releases) also has the whole program as one file. Start it with `python mcp-firewall.pyz`. It needs Python 3.10 or newer and no other libraries.

## Dashboard

```bash
mcp-firewall ui
```

**Activity** shows every call and why it was blocked, and checks that nobody changed the log. **Try a policy** plays through a list of calls without starting a tool. **Check tools** looks for orders that are hidden in tool descriptions.

The page runs on your computer, and only your computer can open it.

## Screenshots

### Activity

All calls of the agent, the newest first, loaded again every few seconds. The picture in the middle shows what the session has seen and if sending is still open.

![Activity](docs/screen-activity.png)

### Try a policy

Play through a conversation before a real agent uses the policy. No tool is started.

![Try a policy](docs/screen-simulate.png)

### Check tools

Paste the tool list of a server and see if a description gives secret orders to the model.

![Check tools](docs/screen-tools.png)

### Dark colors and phone

<img src="docs/dark.png" width="640" alt="Dark colors"> <img src="docs/phone.png" width="190" alt="On a phone">

## How it works

```mermaid
sequenceDiagram
  participant A as AI agent
  participant F as mcp-firewall
  participant S as MCP server
  A->>F: fetch_page
  F->>S: allowed (untrusted content)
  S-->>A: web page
  A->>F: read_file
  F->>S: allowed (private data)
  S-->>F: text with a key
  F-->>A: text, key removed
  A->>F: send_email
  F--xA: blocked, the data could be stolen
```

## Use

**1. Write a first policy.** The firewall asks the server for its tools and guesses the labels from their names. Read them and correct them.

```
$ mcp-firewall init -p demo.json -- python examples/demo_server.py
  allow read_file                      private
  allow fetch_page                     sends, untrusted
  allow send_email                     private, sends, untrusted
  DENY  add                            private   (a tag that pretends to be a system message)
```

**2. Put the firewall in front of the server** in the settings of your MCP client:

```json
{
  "mcpServers": {
    "files": {
      "command": "mcp-firewall",
      "args": ["run", "-p", "/home/me/files.json", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"]
    }
  }
}
```

All servers with the same `--session` share what the agent has seen. So a web page from one server and a file from another count together.

**3. Start a new conversation** with `mcp-firewall reset`. If you forget it, the firewall is too strict and not too loose.

## Policy

```json
{
  "server": "demo",
  "default": "deny",
  "roots": ["/home/me/project"],
  "limits": { "calls_per_minute": 30, "calls_per_session": 500 },
  "tools": {
    "read_file": { "labels": ["private"], "paths": ["path"], "args": { "path": { "deny": "(^|/)\\.env" } } },
    "fetch_page": { "labels": ["untrusted", "sends"], "args": { "url": { "allow": "https://[^\\s]+" } } },
    "send_email": { "labels": ["sends"], "args": { "to": { "allow": "[^@\\s]+@company\\.example" } }, "max_calls": 5 },
    "add": "allow"
  }
}
```

`paths` are arguments that must stay inside of `roots`, also with `..` and links. A typing mistake in the policy is an error, so it cannot switch a rule off.

## What it protects against

The numbers are from the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/).

| Risk | What the firewall does |
|---|---|
| ASI01 Goal hijack | stops sending after untrusted and private content came together |
| ASI02 Tool misuse | only named tools, rules for arguments |
| ASI03 Identity and privilege abuse | files only inside of the roots, keys are removed from answers and not let out in calls |
| ASI04 Supply chain | hides tools with orders in their description, and tools whose description changes later |
| ASI08 Cascading failures | limits per minute and per session |

Every decision goes into a log. Each line holds the hash of the line before, and `mcp-firewall verify` finds changes in the middle.

## Limitations

- **The labels decide.** A tool that sends something but has no `sends` label is not stopped. `init` only guesses.
- The first start trusts the tools as they are, except for clear signs of poison. After an update of the server, read the new descriptions with `mcp-firewall accept`.
- A tool that is untrusted and sends in one, like `fetch_page`, can still leak things that the agent knew before from your chat. Use `allow` for its addresses.
- Only servers that run on your computer (stdio). No HTTP servers yet.
- The firewall does not put the server into a sandbox. A malicious server can do on your computer whatever it likes.
- The log does not show if lines at the end were deleted.
- Secrets are found by their form. Unusual ones are missed.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

They start a real server process behind the firewall.

## License

MIT. The font of the dashboard is [Archivo](https://github.com/Omnibus-Type/Archivo), under the SIL Open Font License.
