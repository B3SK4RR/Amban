# beskar

> *"This is the way."*

yo. this is **beskar** — an autonomous recon engine for your own authorized pentest/CTF work. you throw it an IP or a URL, it goes feral: sweeps every port, figures out what's actually running, fires the right tool with the right flags and the right wordlist for each service, remembers what it found so it never asks the same dumb question twice, and when it finds something juicy (a web app on a real domain, SMB with an AD domain attached) it auto-spawns MORE recon chasing that lead, in parallel, in its own pane if you're running it inside tmux.

no demo energy. it's built in rust, it's got a ratatui dashboard that actually looks like something, and it does not need you to babysit it.

```
beskar scan 10.10.11.5
```

that's it. that's the whole interaction model.

## fresh box? clone it and go

brand new VM, nothing installed, this is the whole ritual start to finish:

```
sudo apt update && sudo apt install -y build-essential cargo git
git clone https://github.com/B3SK4RR/Amban.git
cd Amban
./install.sh            # builds it, drops `beskar` in /usr/local/bin
beskar tools -y          # checks the armory, auto-fetches everything missing (apt/cargo/go/pipx, whatever each tool needs)
```

that last command walks off and grabs rustscan, feroxbuster, nuclei, httpx, all of it — give it a few minutes on a dead-stock box. once it's done:

```
beskar scan 10.10.11.5
```

you're live. that's it, nothing else to configure.

## get it running (piece by piece, if you want control over it)

```
sudo apt install -y build-essential cargo     # skip this if you're using the prebuilt binary
./install.sh                                   # builds it, drops it in /usr/local/bin
beskar tools                                   # check the armory: what's installed (even if it's hiding off PATH), what's missing, offers to go fetch it
```

## the basics

```
beskar scan 10.10.11.5                           # asks you: LOUD or STEALTH
beskar scan 'https://target.com:8443/app'        # feed it a URL, it rips out the host + port itself
beskar scan 10.10.11.5 --loud                    # skip the question, go loud
beskar scan 10.10.11.5 --stealth                 # low and slow, safe rules only, nothing noisy fires
beskar 10.10.11.5                                # `scan` is optional, this does the same thing
beskar 10.10.11.5 --quick                        # top 1000 ports, not the full 65535
beskar 10.10.11.5 --noisy                        # stop asking before the loud stuff (intrusive still gates)
beskar 10.10.11.5 --only-safe                    # chill mode, nothing that touches the target hard
beskar 10.10.11.5 --tags web,smb                 # only run rules tagged like this
beskar 10.10.11.5 --parallel 6                   # more lanes running at once (default: 4 loud / 1 stealth)
beskar 10.10.11.5 --no-chase                     # don't auto-spawn the follow-up chains, just enumerate
beskar show 10.10.11.5                           # pull up the dossier on a target you've already hit
beskar history | lessons | rules | tools         # what it's seen, what it's learned, what rules exist, what's installed
beskar teach "openssh 7.2" "user enum CVE-2018-15473"   # teach it something, it'll bring it up next time
```

first time you hit a target it makes you confirm you're authorized to touch it (or just pass `--authorized` if you already know). this tool does not care if you skip that check — YOU care, because it's YOUR scope, so don't point this at stuff that isn't yours. B3SK4R moves with authorization, not around it.

## what it's actually doing under the hood

**two-phase scan.** LOUD profile = rustscan rips through all 65535 ports in a couple seconds (falls back to nmap `--min-rate` if rustscan's not around), then nmap `-sV -sC` fingerprints whatever's open. STEALTH profile = nmap `-T2`, capped at 25 packets/sec, 200ms delay between probes, top 300 ports only, no default scripts, `-sS` if you're root. stealth also auto-forces safe-rules-only and kills the LLM fallback — it's not trying to be loud AND smart, pick one.

**rules do the thinking.** every service gets matched against a rule set (`rules/default.toml`, plus your own in `~/.config/beskar/rules.d/*.toml`) — each rule knows which service/product it's for, carries a risk level (safe = just runs it, noisy = asks first, intrusive = ALWAYS asks, no exceptions), and ships with the exact scoped command + wordlist already baked in. no more "wait what was the flag for this." the gate is a popup right there in the dashboard — `y` fires it, `n` skips it. nothing to go dig up in a separate file.

**it remembers everything.** SQLite fact store at `~/.local/share/beskar/beskar.db` — every single run gets logged with the rule id, the exact command, why it ran, the evidence, the status. negative results count too — "we checked, it's not vulnerable to X" is still useful info, it gets saved. next time you point beskar at the same box, if the service fingerprint hasn't changed, it skips what's already been done and tells you it remembers.

**lessons carry across targets.** it tracks hit/miss counts per service+product combo across EVERY target you've ever scanned. rules that have paid off before get bumped to the front of the queue and flagged. `--lean` skips rules that have been proven duds. `beskar teach` lets you drop your own notes in so future-you (or beskar) doesn't forget.

**concurrent lanes — multiple things chasing at once.** this isn't sequential anymore. several services run their whole rule chain at the same time (default 4 lanes on loud, 1 on stealth, tune with `--parallel N`), each lane running its own DB connection and its own installer so one slow tool can't block everyone else.

**chase chains — a finding spawns a whole new job, live.** this is the big one:
- find a web app on a real hostname (not a bare IP)? → it auto-fires a subdomain-enum chain. passive first (crt.sh cert-transparency lookup, literally zero packets touch the target), then active (subfinder/assetfinder, still just public-source aggregators), then an httpx liveness check on everything it found, then it screenshots every live host with gowitness so you don't have to open 40 tabs by hand. all of it lands in `loot/<target>/<ts>/subdomain-enum/`.
- find SMB and it turns out the box is domain-joined (not just WORKGROUP)? → it auto-fires a gated BloodHound collection pass (rusthound, or bloodhound-python as backup), null-session style. it's honest in the log that null-session BloodHound collection is usually weak sauce without real creds, but it tries, and on a hit it prints you the literal command to import the zip into BloodHound CE.
- both of these show up as their OWN row in the services panel, same as any real service, so you watch them work in real time.

**actual tmux panes, not just log spam.** got beskar running inside a tmux session? the heavy chase steps (subfinder, httpx, BloodHound collection) will physically split a new pane, title it, and run live in it — you can flip over and watch raw tool output scroll by in real time while the rest of the hunt keeps going. no tmux session running? same steps just run inline, nothing's lost, nothing breaks.

**when it fails, it doesn't just shrug.** a step dies, beskar reads the actual error and runs it through a diagnosis table — missing tool, missing ruby/python lib, needs root, missing wordlist, untrusted TLS cert, whatever — proposes the exact fix, asks y/n, applies it, retries once. DNS failures / connection refused / no route get a plain explanation instead of a cryptic stack of nmap output.

**tools don't have to be on PATH.** it hunts through `~/.cargo/bin`, `~/go/bin`, `~/.local/bin`, `/opt`, `/snap/bin`, `~/tools`, and more. add your own spots with `BESKAR_EXTRA_PATH=/a:/b`. if something's missing entirely, it asks, then tries apt → cargo install → go install → pipx, in that order, until one actually works.

**it offers the upgrade.** hit a web service, SMB, or SSH and beskar doesn't have the modern tool for it yet (httpx, feroxbuster, nuclei, netexec...)? it'll ask once if you want to go grab them.

**LLM fallback, only when nothing else fits.** if a service has literally no matching rule, and you've set `BESKAR_LLM_URL` (any OpenAI-compatible endpoint, Ollama works great), it'll ask an LLM for one idea — only the service banner gets sent, nothing sensitive — and that suggestion STILL goes through the same y/n gate as everything else. no auto-run, ever.

**the B3SK4R mark.** every HTTP probe this thing fires carries the B3SK4R user-agent. every trace this tool leaves says who was here.

raw output for every single run lives in `~/.local/share/beskar/loot/<target>/<timestamp>/` — nothing's hidden, nothing's summarized-and-thrown-away.

## running the dashboard

```
y / n        answer whatever popup is up (fire it / skip it)
a            on a noisy-rule popup — yes to ALL noisy rules for the rest of this hunt
↑/↓, f       pick a service to look at / snap back to following the live action
PgUp/PgDn    scroll the log (End jumps back to live)
q            stand down — kills whatever's running right now, keeps everything it already found
```

terminal's tall enough (36+ rows)? you get the full wordmark header with the chrome shimmer running across it while the hunt's live. smaller terminal, you get the compact version. either way it still works.

if stuff's missing and you're not root, it'll offer to cache your sudo password up front — can't exactly type a password into a popup mid-hunt.

---

*scan responsibly. authorized targets only. this is the way.*
