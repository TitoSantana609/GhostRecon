# 👻 GhostRecon

A GUI reconnaissance toolkit by [@TitoSantana00](https://github.com/TitoSantana609). GhostRecon chains passive and active recon tools into a single tabbed workflow — scope, subdomains, live hosts, URLs, ports, vulnerabilities, directory busting, JavaScript analysis, takeovers, parameters, virtual hosts and web scanners — streaming live output and saving every result to disk.

> ⚠️ **Authorized use only.** Run GhostRecon only against assets you own or are explicitly permitted to test (e.g. a bug-bounty scope or a signed pentest engagement). You are responsible for how you use it.

## The pipeline

```
          ┌─ Scope (load .txt/.csv/.json, tick targets, enforce everywhere)
          ▼
Subdomains ──> Live Hosts ──┬──> Ports (naabu / nmap)
 (subfinder,    (httpx:     ├──> Nuclei
  subfaster,     alive +    ├──> Dir Busting (dirb + ffuf, merged results)
  crt.sh /       title +    ├──> URLs & Patterns (gau + waybackurls + katana) ─> gf ─> uro
  crt.name)      tech)      │         └──> SSRF · CORS · CRLF · Open Redirect · SQLi · LFI · XSS
                            ├──> JS & Secrets · Takeover · Vhosts · API Routes · Screenshots
                            └──> Parameters · 403 Bypass · WPScan · Nikto · Exposure
```

Each stage can load its input from the previous one (or from the Scope picker), so a full sweep flows from a single domain down to filtered vulnerability candidates. Every tool's traffic can be routed through **Burp** and carries your global headers (see **Global request settings**).

## Features

- **Sidebar with one page per tool**, grouped into **Project**, **Recon**, **Discovery**, **Vulnerabilities** and **Loot**. Click a group heading's arrow to fold it.
- **Dashboard (first page)** — the current target, scope and results folder; how many subdomains, live hosts, URLs, files, directories, JS endpoints and nuclei hits this session has found and which run each came from; the session's runs; and checklist progress for every target. Click a tile, or double-click a row, to open its page.
- **Find a page (Ctrl+K)** — type a page, tool or option name (`xss`, `httpx`, `reverse shell`) above the sidebar and press Enter to open the best match.
- **Same layout on every scan page** — targets, main options, run button, output. Pages with many settings (One-Stop, Subdomains, API Routes, Screenshots, Dir Busting, SSRF, SQLMap, LFImap, Dalfox, File Analysis) fold the less-used ones under **Advanced**. The heading shows how many differ from their defaults, e.g. "Advanced (2 changed)", and the section folds itself when a scan starts.
- **Checklist (per target)** — 788 web app checks by recon phase, feature (login, checkout, upload…), technology and bug type, most with a P1–P4 priority. Enter a target, then mark checks **done**, **finding** or **n/a** (space bar toggles done), add notes, and filter by priority, status or text. Checks a GhostRecon page can help with link straight to it; **How to test** opens the check's steps in your browser. The checks live in `checklist.json`, which you can edit. Progress is kept in `~/.config/ghostrecon/notes.db`, and **Save Output** exports it as Markdown.
- **Scope management** — load a program's scope from a **`.txt`, `.csv` or `.json`** file (including HackerOne-style exports with `identifier` / `eligible_for_submission` columns, and `{in_scope: […], out_of_scope: […]}` JSON). GhostRecon reduces each entry to a scannable host/wildcard, drops app package IDs and non-web assets, and shows them in a **checklist**: tick exactly the targets you want to test (one at a time or in batches — out-of-scope rows are locked), then **Send checked to** any stage. With **Enforce scope** on (default), every active stage — including One-Stop and URL-list files fed to sqlmap/LFImap/Dalfox — drops out-of-scope targets and logs it, so you can't wander outside the program. A wildcard entry (`*.example.com`) covers the apex and all subdomains; a plain host (`app.example.com`) covers only that host. Out-of-scope entries always exclude their subdomains too.
- **Notes (per-asset notebook)** — every asset from a loaded scope file is added automatically (grouped by program, named after the scope file), and you can add more by hand (**Add asset…**) or pull in in-scope subdomains you've discovered (**Import found subs**). Each asset gets a **status** (untested · in progress · interesting · finding · reported · done · ignore), **tags**, and free-form notes that **autosave** as you type (Ctrl+S forces a save; there's an **Insert timestamp** button). Filter by program, status, or search across hosts/tags/note text, and **Export .md** writes a Markdown report. Stored in SQLite at `~/.config/ghostrecon/notes.db` (chmod 600), so notes persist across sessions; reloading a scope file never overwrites existing notes.
- **Global request settings (Settings menu)** — one place to set an upstream **Burp/HTTP(S)/SOCKS proxy** (so httpx, katana, nuclei, ffuf, dirb, wpscan, nikto, sqlmap, dalfox and the built-in curl probes all show up in Burp's history; naabu and dnsx only speak SOCKS5, so they're proxied only when the proxy is a `socks5://` one, and kiterunner/arjun have no proxy option), **custom headers**, a **cookie**, an optional **bug-bounty identification header** (e.g. `X-Bug-Bounty: <your-handle>`), a **browser User-Agent**, and a **global max requests/sec**. Saved to `~/.config/ghostrecon/settings.json` (chmod 600) and reused on every run.
- **Out-of-band / OAST callback server** — in the same settings dialog, point OAST at your **own interactsh server** (`-iserver`) with its **token** (`-itoken`), as some programs require (e.g. a self-hosted `interact.sh`), and nuclei uses it automatically. A free-form **callback host** field (with a **Copy** button) holds your Collaborator/payload domain for manual out-of-band payloads. A **Disable OAST** toggle (`nuclei -ni`) is there for programs that forbid out-of-band testing.
- **Subdomain enumeration** from `subfinder`, `subfaster`, and `crt.sh` (JSON API), with `crt.name` as a no-install fallback. **Recursive mode** (on by default) then feeds the subdomains it found back in as roots, so names like `app.dev.example.com` turn up even though many passive sources only list one level below the domain you ask about. Subdomains that already have children go first, and implied parents count too (`a.dev.example.com` makes `dev.example.com` a root). Depth (1–3, default 2) and the number of subdomains enumerated per round (default 30, ~10 s each with subfinder) are set on the Subdomains tab; One-Stop has the same toggle. `amass` is **opt-in** via an "Also run amass" checkbox (Subdomains tab and One-Stop) — it takes several minutes and mostly overlaps subfinder (e.g. 68 names in ~6 min vs subfinder's 137 in 6 s, 2 unique). Note for amass v5: `amass enum` doesn't print names (GhostRecon reads them back with `amass subs -names`), and passing `-dir` makes enumeration end early with only the apex.
- **Live host probing** with `httpx` (status code, page title, tech detection).
- **URL discovery** from `gau`, `waybackurls`, and `katana`, merged and deduped, then filtered through a chosen **`gf` pattern** (xss, ssrf, lfi, sqli, redirect, rce, idor, ssti) and cleaned with `uro`. **Extract files** pulls out URLs pointing at documents and other loot — `pdf`, `docx`, `xlsx`, `pptx`, `msg`, `eml`, `pst`, archives, backups, SQL/DB dumps, configs, keys — including ones served through a query param (`download.php?file=report.pdf`). The extension list is editable; hits are listed by type in the pane and saved to `interesting_files.txt` plus `files/<ext>.txt`.
- **Port scanning** via `naabu` (fast) or `nmap` (`-sV`).
- **Vulnerability scanning** with `nuclei` and a severity selector.
- **Directory busting** with `dirb` (its standard `common.txt`) and `ffuf` (auto-picks SecLists `raft-medium-directories.txt`, falling back to DirBuster medium, then dirb's list; both overridable). Findings from both tools are merged and de-duplicated into one sortable results table showing status, size and which tool found each path (`dirb`, `ffuf` or `both`), saved to `dirbust_combined.txt`.
  - **File extensions:** for sites where pages are files rather than directories (IIS/ASP.NET, static sites), enter extensions like `.aspx,.asp,.html` and every wordlist word is also tried with each one appended (`login` → `login.aspx`, `login.html`). "Also try bare words" (on by default) keeps the plain word too; entries ending in `/` stay bare. The expanded list is saved to the run folder and used by both dirb and ffuf. ffuf auto-calibration also probes each extension, since IIS usually returns a different not-found page for `.aspx` than for a bare path. The same field appears on the **One-Stop** tab (it's one shared setting), so the One-Stop dir-busting stage uses it too.
  - **ffuf filter checkboxes:** auto-calibrate, match codes (`-mc`), filter codes/size/words/lines/regex (`-fc`/`-fs`/`-fw`/`-fl`/`-fr`). The One-Stop dir-busting stage uses these same filters. After a run, each hit is also checked as a **prefix wildcard**: if `path` + random characters returns the same page, every longer hit that only extends it is dropped. Apps that answer all of `/api*` with one error page would otherwise show `/apis`, `/restaurants` and `/restricted` as found, so only `/api` and `/rest` are kept.
  - **Live request feed:** every word tested scrolls by with its response code and size (color-coded, hits in bold), under a status line showing tested/total, %, req/s, hit count and elapsed time — so you can tell a slow, throttled scan from a stalled one.
  - **Throttling** so you don't overload the server or trip a WAF: presets (Aggressive / Normal / Polite / Stealth) or custom threads + max requests/sec, random delay jitter, and a browser User-Agent. The rate cap applies to dirb too (converted to its `-z` delay).
- **More recon and discovery pages:**
  - **JS & Secrets** — crawls hosts with `katana` to collect `.js` files (or takes `.js` URLs directly), fetches each one, and extracts **endpoints/API paths** and **likely secrets** (Google/AWS/Slack/Stripe/GitHub keys, JWTs, authorization headers, generic `apiKey`/`secret`/`token` assignments). Works with a built-in Python extractor, and uses **`jsluice`** too when installed. A **Beautify (unminify)** option reformats minified one-liners into readable, indented code (via the pure-Python `jsbeautifier`, or the `js-beautify` CLI) and saves a readable copy of each file under `js_beautified/` — note this reflows the code, it doesn't rename mangled variables.
  - **Takeover** — maps dangling CNAMEs with `dnsx` and checks for **subdomain takeover** with `nuclei` takeover templates and, when installed, **`subzy`**.
  - **Parameters** — hidden-parameter discovery with **`arjun`** (GET/POST/JSON/XML, threads, honouring your global headers and rate).
  - **Vhosts** — virtual-host fuzzing with `ffuf` (`Host: FUZZ.<domain>`). Instead of ffuf's `-ac` (which on vhost fuzzing both lets noise through and hides real vhosts), GhostRecon first probes random vhosts and models the server's default response per status code — including catch-all pages that echo the Host header (size grows with the name), redirects to `https://<same host>/`, and dynamic pages whose size jitters. Over HTTPS it connects by IP so no SNI is sent (with SNI set to the target name, Apache answers `421` to every other Host). Hits stream in live with progress, unreachable targets / wrong protocol are reported explicitly, and results are saved to `vhosts_<domain>.txt`.
  - **API Routes** — API endpoint discovery with **`kiterunner`** (`kr scan`). Point it at a local `.kite`/`.txt` wordlist or a named **Assetnote** wordlist (`-A`, auto-downloaded), set preflight depth and connections/host, and it honours the global headers and rate (converted to `--delay`); kiterunner has no proxy option, so its traffic doesn't reach Burp. A plain `.txt` wordlist runs through `kr brute`, a `.kite` through `kr scan`. A **Download kite wordlists** button fetches Assetnote's `routes-small.kite` (and optionally `routes-large.kite`) into `~/.cache/kiterunner/` and uses it as the default — these method-aware route lists are what make kiterunner better than a generic brute-forcer for APIs.
  - **Screenshots** — visual triage with **`gowitness`** (headless Chromium): load live hosts or subdomains, set threads/timeout/delay, full-page, or only screenshot certain status codes. Each run saves screenshots plus a SQLite DB and JSONL under the run's results folder, and prints a per-page summary (status, title, detected tech). **Open gallery** serves gowitness' report UI on a random localhost port (browse/filter all pages, similar pages grouped by perceptual hash); it stops when GhostRecon closes. Honours the global Burp proxy, headers/cookie/bug-bounty header and browser User-Agent. Also available as an opt-in **One-Stop** stage. Uses gowitness' `gorod` driver — the default `chromedp` driver intermittently hung on the capture step with current Chromium.
- **Web scan pages:**
  - **403 Bypass** — tries path mutations (`/.`, `//`, `/..;/`, `%2e`, trailing slash, extensions…), header tricks and alternate verbs against a forbidden URL, flagging anything that turns a 401/403 into 2xx. Header tricks cover **IP-spoof headers** (`X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `X-Originating-IP`, `True-Client-IP`, `X-Forwarded-Host`, … each with values like `127.0.0.1`/`localhost`/`::1`), **path-override headers** (`X-Original-URL`, `X-Rewrite-URL`, …), and **reverse-proxy prefix headers** (`X-Forwarded-Prefix`). **Alternate verbs** (`POST`, `PUT`, `PATCH`) are sent as both a direct method change and via method-override headers (`X-HTTP-Method-Override`, …). Fast mode trims the header/value matrix; **Thorough** fires the full lists. Only a **200/203/206 with real content** counts as a bypass. These are all discarded: redirects (e.g. `/admin/` → login), `OPTIONS`/`HEAD`/`TRACE` answers, `201`/`204` from a verb doing its own job (a `POST` that registers an account), the parent directory's page (`/x/..` landing on a directory listing), the original 403 page and the site's catch-all page (learned from random nonexistent paths, so SPAs and soft-404 sites don't light up) are all discarded, and URLs whose baseline isn't 401/403 are skipped. Can load the 401/403 rows straight from Dir Busting.
  - **WPScan** — WordPress scan with enumeration of vulnerable plugins/themes/users, config backups, `--stealthy`, and an optional API token for CVE data.
  - **Nikto** — classic web-server scan with optional tuning and forced SSL.
- **SSRF page** — tests each URL's parameters for server-side request forgery. *Confirmed* means a callback, metadata, file or service banner came back; *possible* means the response differs from the same payload on a closed port, so check it by hand. Parameters with an SSRF-like name or a URL value get every check; others get the callback and the basic AWS metadata URL.
  - **Callbacks** — built-in listener (also catches `dict://`, `gopher://` and `tftp://`, and shows the caller's IP and User-Agent) or your OAST host. Every payload has its own token, listed in `ssrf_tokens.txt`. Also sent in headers (`Referer`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Original-URL`, `True-Client-IP`, `Client-IP`).
  - **Filter bypasses** — alternate IP formats (decimal, octal, hex, IPv6, short forms, circled digits), wildcard DNS (`nip.io`, `localtest.me`), parser confusion (`@`, `#`, `\`, `0://`), CRLF, a 302 from the listener, and chaining through an open redirect on the target (enter it with `FUZZ`).
  - **Cloud metadata** — AWS (including IMDSv2 and ECS), Google Cloud, Azure, DigitalOcean, Alibaba, OpenStack and Oracle. It proves access without requesting role credentials (the ECS endpoint returns them directly; GhostRecon doesn't save them).
  - **file:// + php:// read** — `/etc/passwd`, `win.ini`, and `/etc/passwd` / `index.php` through `php://filter`. Only the match is reported; the contents aren't saved. **GraphQL** URLs are introspected and URL-taking mutations listed, never run.
  - **Off by default:** DNS rebinding (uses the public rbndr.us service), internal port checks (including read-only `INFO`/`stats` queries to Redis and Memcached over `dict://`, `gopher://` and `ldap://`), and command injection in the URL (runs `whoami`).
  - **Make upload payloads** — writes SVG, XXE, HTML-to-PDF, HLS and HTML email files carrying your callback, and keeps the listener up until you press Stop.
  - **Google dorks / where to look** — 25 SSRF dorks filled in with your domain, opened in your own browser (GhostRecon never queries Google itself), optionally combined with `OR`. Its second tab lists SSRF-prone features (webhooks, URL imports, PDF generators, avatars, link previews, video, proxies, OAuth, email), matches them against your collected URLs, and adds the matches to the SSRF box.
- **File Analysis page** — load downloaded loot (web backups, `.dll`/`.exe`, `.xml`/`.config`, SQL dumps, office docs, anything) with **Add files…** / **Add folder…**; each file is listed with its kind and `file`-detected type. Then click:
  - **Run Strings** — `strings` in both **ASCII and UTF-16LE** (.NET assemblies and many Windows files keep their text as UTF-16, which plain `strings` misses), merged by file offset. The full dump is saved, and the pane lists what's worth a look, grouped: cloud/API keys, JWTs, private keys, connection strings, `key="…Password" value="…"` app settings, **ASP.NET `machineKey`** (ViewState forging), `password=`-style assignments, crypt/bcrypt hashes, URLs (incl. creds in URLs, JDBC/Mongo/Redis), emails, internal hostnames (`.local`, `.corp`, …), IPs (assembly `Version=4.0.0.0` strings are ignored), UNC shares, and Windows/PDB and Unix paths, which often leak usernames and internal layout. An optional regex is grepped too.
  - **Run TruffleHog** — `trufflehog filesystem` over the files (it unpacks archives itself), with live verification optional. **trufflehog skips PE binaries entirely**, so by default the strings of each binary are also fed to it, so a key buried in a DLL is still found. Findings show the detector, the verification status, the secret and the file it came from, and are saved as JSONL.
  - **Extract archives** — unpacks zip / tar(.gz/.bz2/.xz) / gz / bz2 / xz (and 7z/rar/cab via `7z`) into the run folder and adds the contents to the list. Paths that escape the folder and links pointing outside it are skipped, password-protected zips are reported (zip2john hint), and archives that unpack past 2 GB are refused.
  Runs on the selected rows, or on every file when none are selected; newly added files are selected automatically. Each strings/TruffleHog run clears the pane and writes its own timestamped report (`strings_interesting_<time>.txt`, `trufflehog_findings_<time>.jsonl`), so runs never mix. Output goes to `results/<target>/<timestamp>/file_analysis/`.
- **Live streaming log + progress bar + Stop button** — no frozen window on long scans.
- **Organized output** — every run is saved to `results/<target>/<timestamp>/<tool>.txt`.
- **Dark / light theme** toggle (View menu).
- **Settings → Install missing tools** — detects which required tools are missing and installs the Go/pip-based ones for you (each via its own pinned install command).
- **Settings → Update installed tools** — checks every installed tool against its latest version and updates the ones you tick (out-of-date ones are pre-selected). Each tool is updated **the same way it was installed**, detected from where its binary actually lives: apt packages via `apt-get install --only-upgrade` (one graphical password prompt for all of them, lists refreshed first), Go builds via `go install …@latest` in place (versions read from the binary with `go version -m`, latest from proxy.golang.org), pipx via `pipx upgrade`, GhostRecon's venv via `pip install -U`, git-cloned tools via `git pull`, and trufflehog by re-downloading the latest release. Shows how stale apt's package lists are, with a **Refresh apt lists** button.
- **Settings → Update nuclei engine / templates** — templates (`nuclei -ut`) need no root. The engine update follows how nuclei was installed: Kali's apt package via `pkexec apt` (graphical password prompt, since distro builds lack `-up`), Go installs via `go install …@latest`, and release binaries via `nuclei -up`.

## Requirements

- Python 3 with Tkinter (`sudo apt install python3-tk` on Debian/Kali).
- Optional: `pip install pyfiglet` for the startup banner.
- The recon tools below. Missing tools are skipped gracefully; use **Settings → Install missing tools** or install manually.

| Tool | Install |
|------|---------|
| amass *(optional, opt-in)* | `sudo apt install amass` |
| subfinder | `go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| subfaster | `go install -v github.com/melvinsh/subfaster/v2/cmd/subfaster@latest` |
| httpx | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` (see note) |
| gau | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| waybackurls | `go install github.com/tomnomnom/waybackurls@latest` |
| katana | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| gf | `go install github.com/tomnomnom/gf@latest` (see note) |
| uro | `pipx install uro` |
| naabu | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` |
| nmap | `sudo apt install nmap` |
| nuclei | `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| dirb | `sudo apt install dirb` |
| ffuf | `go install github.com/ffuf/ffuf/v2@latest` |
| dnsx | `go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| subzy *(optional)* | `go install -v github.com/PentestPad/subzy@latest` |
| jsluice *(optional)* | `go install github.com/BishopFox/jsluice/cmd/jsluice@latest` |
| arjun | `pipx install arjun` |
| js-beautify *(optional)* | `pip3 install --user jsbeautifier` |
| kiterunner (`kr`) | `go install github.com/assetnote/kiterunner/cmd/kr@latest` (or a [release binary](https://github.com/assetnote/kiterunner/releases)) |
| wpscan | `sudo apt install wpscan` |
| nikto | `sudo apt install nikto` |
| gowitness | `go install github.com/sensepost/gowitness@latest` (or `sudo apt install gowitness`); needs Chromium (`sudo apt install chromium`) |
| curl | `sudo apt install curl` (used by JS fetch + 403 bypass) |
| strings | `sudo apt install binutils` (File Analysis) |
| trufflehog | release binary from [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog/releases) (Settings → Install missing tools fetches it) |
| SecLists (wordlists) | `sudo apt install seclists` |

> **Burp tip:** set the proxy in **Settings → Global request settings** to `http://127.0.0.1:8080` (Burp's default) and leave it on while you work — recon hits land in Burp's HTTP history ready for Repeater. Turn it off (or point it elsewhere) for fast unproxied sweeps.

> **httpx note:** the name `httpx` collides with the Python HTTP-client CLI (`python3-httpx`), which ships on some distros (e.g. Kali) at `/usr/bin/httpx`. GhostRecon detects ProjectDiscovery's httpx specifically and prefers `~/go/bin/httpx`, so both can coexist — just make sure the real one is installed.

> **gf note:** `gf` installs with zero patterns — `gf xss` etc. only work once pattern files exist in `~/.config/gf` or `~/.gf`. GhostRecon fetches a pattern set (from [1ndianl33t/Gf-Patterns](https://github.com/1ndianl33t/Gf-Patterns)) into `~/.gf` automatically the first time the URLs stage runs `gf`. If that fails (no `git`, no network), install manually: `git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf`.

## Usage

```bash
python3 ghostrecon.py
```

Click **Start**, then work through the pages in the sidebar. Results are written under `results/`.

## License

MIT
