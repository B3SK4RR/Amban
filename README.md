# Amban

Autonomous recon engine for authorized pentest/CTF work. Give it a host, it sweeps ports, fingerprints services, runs the right tool + flags + wordlist per service, remembers results, and auto-chases leads (subdomain enum, BloodHound) in parallel. Ratatui dashboard, plain-text fallback.

## Install

Only needs `git` already on the box - `install.sh` bootstraps everything else
itself (a C compiler and a current Rust toolchain via rustup), so it works on
a fresh box whether or not Rust is installed yet, and regardless of how stale
the distro's own `cargo` package is:

```
git clone https://github.com/B3SK4RR/Amban.git
cd Amban
./install.sh
beskar tools -y
```

## Use

```
beskar scan 10.10.11.5                 # asks loud or stealth
beskar scan 'https://target.com:8443'  # URL works too
beskar 10.10.11.5 --loud               # skip the prompt
beskar 10.10.11.5 --stealth
beskar 10.10.11.5 --quick              # top 1000 ports
beskar 10.10.11.5 --noisy              # don't gate noisy rules
beskar 10.10.11.5 --only-safe
beskar 10.10.11.5 --tags web,smb
beskar 10.10.11.5 --parallel 6         # concurrent lanes (default 4 loud / 1 stealth)
beskar 10.10.11.5 --no-chase           # disable auto-chase chains
beskar show 10.10.11.5                 # dossier for a target
beskar history | lessons | rules | tools
beskar teach "openssh 7.2" "CVE-2018-15473"
```

First scan of a target requires `--authorized` (or confirm in the prompt).

## How it works

- **Scan**: loud = rustscan → nmap -sV -sC; stealth = low-rate nmap, safe rules only, no LLM.
- **Rules**: `rules/default.toml` + `~/.config/beskar/rules.d/*.toml`. Each rule has a risk level — safe runs, noisy asks, intrusive always asks (y/n popup, fires inline).
- **Fact store**: SQLite at `~/.local/share/beskar/beskar.db`. Skips unchanged services on repeat runs. Negative results are recorded too.
- **Lessons**: hit/miss counts carry across targets; proven rules run first; `--lean` skips duds.
- **Tools**: found off-PATH automatically; missing ones get installed via apt/cargo/go/pipx in that order, on request.
- **Chase chains**: web on a real hostname → subdomain enum (crt.sh → subfinder/assetfinder → httpx → gowitness screenshots). SMB with a real AD domain → gated BloodHound collection (rusthound/bloodhound-python). Both appear as their own row in the services list.
- **tmux panes**: inside tmux, chase steps split a real pane you can watch live. No tmux, same steps run inline.
- **Failure handling**: reads the error, proposes a fix, asks, retries once.
- **LLM fallback**: only for services with no matching rule. Set `BESKAR_LLM_URL`/`BESKAR_LLM_MODEL`/`BESKAR_LLM_KEY`. Still gated.

Loot: `~/.local/share/beskar/loot/<target>/<timestamp>/`.

## Keys

```
y / n       answer the popup
a           yes to all noisy rules for the rest of the hunt
up/down, f  select service / follow live
PgUp/PgDn   scroll log
q           cancel current step, keep everything saved
```
