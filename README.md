# Amban

Autonomous recon engine for authorized pentest/CTF work. Give it a host, it sweeps ports, fingerprints services, runs the right tool + flags + wordlist per service, remembers results, and auto-chases leads (subdomain enum, BloodHound) in parallel. Ratatui dashboard, plain-text fallback.

## Screenshots

Picking a profile at the start of a hunt:

![Loud/stealth profile picker](docs/screenshot-start.png)

When a tool fails, Amban reads the error and proposes the fix inline instead of just logging a failure:

![Auto-fix proposing a patch command](docs/screenshot-autofix.png)

On a finished hunt, it offers to hand the fact store straight to [wbird](https://github.com/B3SK4RR/wbird) for attack-path planning:

![Bounty collected, offering a wbird handoff](docs/screenshot-wbird-handoff.png)

## Install

Only needs `git` already on the box — `install.sh` bootstraps everything else
itself (a C compiler and a current Rust toolchain via rustup), so it works on
a fresh box whether or not Rust is installed yet, and regardless of how stale
the distro's own `cargo` package is:

```
git clone https://github.com/B3SK4RR/Amban.git
cd Amban
./install.sh
beskar tools -y
```

`beskar tools -y` prints the armory once, asks for sudo a single time if
anything's missing (raw-socket scans and `apt-get` both want root), then
fetches everything that's missing with a per-tool progress spinner. Don't
prefix it with `sudo` yourself — it elevates itself when it needs to, and
does so in a way that keeps looking in *your* `~/.cargo/bin` for rustup-
managed tools. Running it as `sudo beskar tools -y` instead skips that and
makes beskar search root's home directory, where nothing's installed, so
cargo-based tools wrongly show "no install route on this box".

## Use

```
beskar 10.10.11.5                      # hunt a host — asks loud or stealth
beskar 10.10.11.5 --authorized         # skip the authorization prompt (scripts)
beskar 'https://target.com:8443'       # URL works too
beskar 10.10.11.5 --loud               # skip the loud/stealth prompt
beskar 10.10.11.5 --stealth
beskar 10.10.11.5 --quick              # top 1000 ports instead of all 65535
beskar 10.10.11.5 --udp                # add a UDP top-25 sweep (needs root)
beskar 10.10.11.5 --noisy              # run noisy rules without asking too (intrusive ones still always ask)
beskar 10.10.11.5 --only-safe
beskar 10.10.11.5 --tags web,smb
beskar 10.10.11.5 --lean               # skip rules the lessons library calls duds for this product
beskar 10.10.11.5 --force              # ignore the fact store, redo finished steps
beskar 10.10.11.5 --no-chase           # disable auto-chase chains
beskar 10.10.11.5 --plain              # no TUI (automatic when not on a terminal)
beskar 10.10.11.5 --label "client-x"   # name a brand-new engagement
beskar 10.10.11.5 --resume 3           # continue engagement #3 instead of starting a new one
beskar show 10.10.11.5                 # dossier for a target
beskar engagements                     # id, label, created, last touched, targets — per engagement
beskar diff <a> <b>                    # what changed between two engagements (ids or labels)
beskar history | lessons | rules | tools
beskar teach "openssh 7.2" "CVE-2018-15473"
```

Everything is scoped to an *engagement* — a named, bounded run against one or
more targets. Without `--resume`, every hunt starts a new one; `beskar
engagements` lists what's on record (and the fact store's size against its
quota — `--quota-gb` to change it, nothing is ever deleted without asking).

First scan of a target requires `--authorized` (or confirm in the prompt) —
only test what you own or have written permission to test; it's recorded
against that target either way.

## How it works

- **Scan**: loud = rustscan → nmap -sV -sC; stealth = low-rate nmap, safe rules only, no LLM.
- **Rules**: `rules/default.toml` + `~/.config/beskar/rules.d/*.toml`. Each rule has a risk level — safe runs, noisy asks, intrusive always asks (y/n popup, fires inline).
- **Fact store**: SQLite at `~/.local/share/beskar/beskar.db`, scoped per engagement. Skips unchanged services on repeat runs. Negative results are recorded too.
- **Lessons**: hit/miss counts carry across engagements and targets; proven rules run first; `--lean` skips duds.
- **Tools**: found off-PATH automatically; missing ones get installed via apt-get/cargo/go/pipx, in that order, on request — one sudo prompt up front, not one per tool.
- **Chase chains**: web on a real hostname → subdomain enum (crt.sh → subfinder/assetfinder → httpx → gowitness screenshots), with discovered subdomains tracked as their own scoped targets. SMB with a real AD domain → gated BloodHound collection (rusthound/bloodhound-python). Both appear as their own row in the services list.
- **tmux panes**: inside tmux, chase steps split a real pane you can watch live. No tmux, same steps run inline.
- **Failure handling**: reads the error, proposes a fix, asks, retries once.
- **LLM fallback**: only for services with no matching rule. Set `BESKAR_LLM_URL`/`BESKAR_LLM_MODEL`/`BESKAR_LLM_KEY`. Still gated.
- **wbird handoff**: the moment a hunt reports done, it offers to fetch, build (via wbird's own `install.sh`) and launch [wbird](https://github.com/B3SK4RR/wbird) — the COA planner that reads this same fact store — pointed at the engagement that just ran. Only on a real terminal; `--plain`/scripted runs skip the offer entirely.

Loot: `~/.local/share/beskar/loot/<target>/<timestamp>/`.

## Keys

```
y / n       answer the popup
a           yes to all noisy rules for the rest of the hunt
up/down, f  select service / follow live
PgUp/PgDn   scroll log
q           cancel current step, keep everything saved
```
