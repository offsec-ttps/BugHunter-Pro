#!/usr/bin/env python3
"""
gen_diagrams.py — generate the capability map and architecture overview SVGs.

Writes assets/capability-map.svg and assets/architecture-overview.svg, and the
identical copies under docs/assets/. Run after adding, removing or renaming a skill:

    python3 scripts/gen_diagrams.py           # regenerate
    python3 scripts/gen_diagrams.py --check   # exit 1 if the committed SVGs are stale

Every skill under skills/ must be placed exactly once in the tables below
(HUNT_GROUPS for hunt-*, the others by layer); the script refuses to write
otherwise, so a new skill cannot silently drop off the diagrams. Figures that
are not derived from disk (cited-report and knowledge-base counts) are literals
here and must be kept in step with README.md. Stdlib only.
"""
import os
import sys
from xml.sax.saxutils import escape

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS = sorted(d for d in os.listdir(os.path.join(REPO, "skills"))
                if os.path.isfile(os.path.join(REPO, "skills", d, "SKILL.md")))
NEW = {
    "adversary-emulation-planner", "audit-oss-library", "cve-exposure-triage", "detection-mapping", "fix-retest",
    "hunt-access-control-matrix", "hunt-app-dos", "hunt-browser-extension", "hunt-crlf-injection",
    "hunt-crypto-misuse", "hunt-django", "hunt-electron-desktop", "hunt-email-abuse", "hunt-entitlement-paywall",
    "hunt-expression-injection", "hunt-file-processing", "hunt-info-disclosure", "hunt-mobile-webview-deeplink",
    "hunt-parser-differential", "hunt-prototype-pollution", "hunt-waf-bypass", "hunt-workflow-bypass",
    "internal-ad-methodology", "kb-precedent-search", "patch-diff-analysis", "remediation-advisor",
    "whitebox-code-audit",
}
EXTENDED = {"hunt-business-logic"}
TOTAL = len(SKILLS)
HUNT = sum(1 for s in SKILLS if s.startswith("hunt-"))

GOLD, RED, CYAN, GREEN, VIOLET = "#ffc34d", "#ff2d4f", "#4cc9f0", "#3ddc84", "#b18cff"
WHITE, MUTED, DIM, LINE, CARD = "#f7f7fb", "#9a9aa8", "#5f6070", "#262836", "#0d0e15"
SANS = "-apple-system,BlinkMacSystemFont,'Inter','Segoe UI',Helvetica,Arial,sans-serif"
MONO = "ui-monospace,'JetBrains Mono','SF Mono',Menlo,monospace"

HUNT_GROUPS = [
    ("INJECTION", ["sqli", "nosqli", "xss", "dom", "ssti", "expression-injection", "xxe", "rce", "lfi", "ldap",
                   "crlf-injection", "html-injection", "prototype-pollution", "deserialization"]),
    ("ACCESS &amp; IDENTITY", ["idor", "access-control-matrix", "auth-bypass", "ato", "mfa-bypass", "oauth", "saml",
                               "jwt-crypto", "session", "forgot-password", "brute-force", "captcha-bypass",
                               "email-abuse"]),
    ("BUSINESS LOGIC", ["business-logic", "entitlement-paywall", "workflow-bypass", "race-condition",
                        "fintech-graphql", "parser-differential", "exceptional-conditions"]),
    ("SERVER &amp; PROTOCOL", ["ssrf", "http-smuggling", "cache-poison", "host-header", "cors", "csrf",
                               "clickjacking", "open-redirect", "websocket", "grpc", "tls-network", "app-dos",
                               "waf-bypass"]),
    ("API, DATA &amp; FILES", ["graphql", "api-misconfig", "shadow-api", "spa-api", "info-disclosure",
                               "source-leak", "file-upload", "file-processing", "crypto-misuse"]),
    ("FRAMEWORKS &amp; INFRA", ["nextjs", "nodejs", "laravel", "springboot", "django", "aspnet", "sharepoint",
                                "ntlm-info", "k8s", "cicd", "cloud-misconfig", "subdomain"]),
    ("CLIENTS &amp; AI", ["mobile-webview-deeplink", "electron-desktop", "browser-extension", "llm-ai",
                          "rag-vector", "misc", "dispatch"]),
]
LABELS = {"INJECTION": "Injection", "ACCESS &amp; IDENTITY": "Access &amp; identity",
          "BUSINESS LOGIC": "Business logic", "SERVER &amp; PROTOCOL": "Server &amp; protocol",
          "API, DATA &amp; FILES": "API, data &amp; files", "FRAMEWORKS &amp; INFRA": "Frameworks &amp; infra",
          "CLIENTS &amp; AI": "Clients &amp; AI"}
LAYER3 = [  # ship it + after the finding
    ("triage-validation", "7-question gate · /triage"), ("evidence-hygiene", "redaction · HAR scrub"),
    ("report-writing", "H1 · Bugcrowd · CVSS"), ("bugcrowd-reporting", "VRT · OOS rebuttals"),
    ("redteam-report-template", "red-team deliverable"), ("remediation-advisor", "fix the class, not the payload"),
    ("fix-retest", "verify fixes, hunt bypasses"), ("detection-mapping", "Sigma · ATT&amp;CK · Atomic"),
]
SUPPORT = [("security-arsenal", "payloads · bypass tables"), ("exploit-completion", "finish the chain"),
           ("web3-audit", "smart contracts"), ("meme-coin-audit", "token rug-pull checks")]
ENTERPRISE = [("m365-entra-attack", "M365 / Entra"), ("okta-attack", "Okta IdP"),
              ("cloud-iam-deep", "AWS · Azure · GCP IAM"), ("vmware-vcenter-attack", "vCenter chains"),
              ("enterprise-vpn-attack", "SSL-VPN appliances"), ("apk-redteam-pipeline", "Android"),
              ("ios-redteam-pipeline", "iOS"), ("supply-chain-attack-recon", "supply chain"),
              ("internal-ad-methodology", "internal AD (authorized)"),
              ("adversary-emulation-planner", "purple-team emulation"),
              ("redteam-mindset", "operator discipline"), ("mid-engagement-ir-detection", "SOC reaction")]
LAYER1 = [("bug-bounty", "master orchestrator"), ("bb-methodology", "5-phase flow"),
          ("osint-methodology", "5-stage recon"), ("offensive-osint", "15 reference modules"),
          ("web2-recon", "subdomains · hosts · crawl"), ("bb-local-toolkit", "local tool router"),
          ("recon-scope-triage", "scope triage"), ("regression-hunting", "what changed since last time")]
KNOWLEDGE = [("kb-precedent-search", "cbh kb: precedent"), ("cve-exposure-triage", "CVE → KEV → exploit"),
             ("patch-diff-analysis", "bug from its fix"), ("whitebox-code-audit", "source to sink"),
             ("audit-oss-library", "libraries · runtimes")]


def check_coverage():
    placed = ["hunt-" + s for _, g in HUNT_GROUPS for s in g]
    for group in (LAYER3, SUPPORT, ENTERPRISE, LAYER1, KNOWLEDGE):
        placed += [n for n, _ in group]
    dup = {s for s in placed if placed.count(s) > 1}
    missing = set(SKILLS) - set(placed)
    extra = set(placed) - set(SKILLS)
    assert not dup and not missing and not extra, (dup, missing, extra)


def t(x, y, text, size, fill, family=SANS, weight=400, anchor="start", ls=None, extra=""):
    ls_attr = f' letter-spacing="{ls}"' if ls is not None else ""
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" fill="{fill}" '
            f'font-weight="{weight}" text-anchor="{anchor}"{ls_attr}{extra}>{text}</text>')


def defs(w, h, prefix):
    return f'''  <defs>
    <linearGradient id="{prefix}-bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#07070c"/><stop offset="55%" stop-color="#0f0f17"/><stop offset="100%" stop-color="#0b1016"/>
    </linearGradient>
    <radialGradient id="{prefix}-gold" cx="50%" cy="0%" r="60%">
      <stop offset="0%" stop-color="{GOLD}" stop-opacity="0.10"/><stop offset="100%" stop-color="{GOLD}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="{prefix}-rule" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="{RED}"/><stop offset="100%" stop-color="{GOLD}"/>
    </linearGradient>
    <pattern id="{prefix}-grid" width="40" height="40" patternUnits="userSpaceOnUse">
      <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1a1b27" stroke-width="0.6"/>
    </pattern>
  </defs>
  <rect width="{w}" height="{h}" fill="url(#{prefix}-bg)"/>
  <rect width="{w}" height="{h}" fill="url(#{prefix}-grid)"/>
  <rect width="{w}" height="{h}" fill="url(#{prefix}-gold)"/>'''


def card(x, y, w, h, name, sub, color, size=17):
    new = name in NEW
    ext = name in EXTENDED
    border = GOLD if new else color
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{CARD}" stroke="{border}" '
           f'stroke-width="{1.6 if new else 1}" stroke-opacity="{1 if new else 0.55}"/>',
           t(x + 14, y + 26, escape(name), size, WHITE, weight=700),
           t(x + 14, y + 47, sub, 12.5, MUTED)]
    if new:
        out.append(t(x + w - 12, y + 22, "★ NEW", 10.5, GOLD, MONO, 800, "end", 1.5))
    elif ext:
        out.append(t(x + w - 12, y + 22, "★ EXTENDED", 10.5, GOLD, MONO, 800, "end", 1.5))
    return "\n    ".join(out)


def layer_header(x, y, w, label, note, right, color):
    return "\n  ".join([
        f'<rect x="{x}" y="{y - 15}" width="3" height="20" fill="{color}"/>',
        t(x + 14, y, label, 14, color, MONO, 800, ls=3),
        t(x + 14 + len(label.replace("&amp;", "&")) * 11.2 + 30, y, note, 13, DIM, MONO, ls=2),
        t(x + w, y, right, 13, DIM, MONO, anchor="end", ls=2)])


def capability_map():
    W = 1920
    x0, inner = 40, 1840
    parts = []
    y = 110

    def band(y, h, color):
        return (f'<rect x="{x0}" y="{y}" width="{inner}" height="{h}" fill="{color}" fill-opacity="0.045" '
                f'stroke="{color}" stroke-opacity="0.35"/>')

    # layer 03
    cols, cw, ch, gap = 4, 435, 62, 20
    rows = (len(LAYER3) + cols - 1) // cols
    h3 = 70 + rows * (ch + 14) + 10
    parts.append(band(y, h3, GREEN))
    parts.append(layer_header(60, y + 34, 1800, "◆ LAYER 03 · SHIP IT + AFTER THE FINDING",
                              "// validate · capture · report · fix · retest · detect",
                              f"{len(LAYER3)} SKILLS · 0X03", GREEN))
    for i, (n, s) in enumerate(LAYER3):
        cx = 60 + (i % cols) * (cw + gap)
        cy = y + 58 + (i // cols) * (ch + 14)
        parts.append(card(cx, cy, cw, ch, n, s, GREEN))
    y += h3
    parts.append(t(W / 2, y + 26, "▲ findings flow up · kb precedent checks duplicates before you report",
                   12, DIM, MONO, anchor="middle", ls=2))
    y += 44

    # layer 02 hunt arsenal
    chip_w, chip_h, chip_gap, label_w = 214, 30, 8, 230
    per_row = (inner - 40 - label_w + chip_gap) // (chip_w + chip_gap)
    group_rows = [(g, (len(m) + per_row - 1) // per_row) for g, m in HUNT_GROUPS]
    body = sum(r * (chip_h + chip_gap) + 14 for _, r in group_rows)
    sup_h = 80
    ent_rows = (len(ENTERPRISE) + 5) // 6
    ent_h = ent_rows * (62 + 12) + 8
    h2 = 70 + body + sup_h + ent_h + 10
    parts.append(band(y, h2, RED))
    parts.append(layer_header(60, y + 34, 1800, "◆ LAYER 02 · HUNT ARSENAL",
                              f"// {HUNT - 1} vuln-class skills + the hunt-dispatch router · auto-trigger by topic",
                              f"{HUNT} HUNT-* · 1,147 CITED H1 REPORTS · 0X02", RED))
    gy = y + 62
    for (gname, members), (_, nrows) in zip(HUNT_GROUPS, group_rows):
        n_new = sum(1 for m in members if "hunt-" + m in NEW)
        parts.append(t(60, gy + 20, gname, 12.5, WHITE, MONO, 800, ls=2))
        parts.append(t(60, gy + 38, f"{len(members)} skills" + (f" · {n_new} new" if n_new else ""),
                       11, GOLD if n_new else DIM, MONO, ls=1))
        for i, m in enumerate(members):
            cx = 60 + label_w + (i % per_row) * (chip_w + chip_gap)
            cy = gy + (i // per_row) * (chip_h + chip_gap)
            name = "hunt-" + m
            new = name in NEW or name in EXTENDED
            parts.append(f'<rect x="{cx}" y="{cy}" width="{chip_w}" height="{chip_h}" rx="4" fill="{CARD}" '
                         f'stroke="{GOLD if new else RED}" stroke-opacity="{1 if new else 0.45}" '
                         f'stroke-width="{1.5 if new else 1}"/>')
            label = m if m != "dispatch" else "dispatch (router)"
            parts.append(t(cx + 12, cy + 20, escape(label), 13, WHITE if not new else GOLD, MONO,
                           700 if new else 500))
        gy += nrows * (chip_h + chip_gap) + 14
    # support row
    parts.append(t(60, gy + 22, "SUPPORT", 12.5, WHITE, MONO, 800, ls=2))
    for i, (n, s) in enumerate(SUPPORT):
        parts.append(card(60 + label_w + i * 395, gy + 4, 380, 58, n, s, RED, 15.5))
    gy += sup_h
    parts.append(t(60, gy + 22, "ENTERPRISE &amp; RED TEAM", 12.5, WHITE, MONO, 800, ls=2))
    parts.append(t(60, gy + 40, "authorized engagements", 11, DIM, MONO, ls=1))
    ew = (inner - 40 - label_w - 5 * 12) / 6
    for i, (n, s) in enumerate(ENTERPRISE):
        cx = 60 + label_w + (i % 6) * (ew + 12)
        cy = gy + 4 + (i // 6) * 74
        parts.append(card(round(cx), cy, round(ew), 62, n, s, VIOLET, 13))
    y += h2
    parts.append(t(W / 2, y + 26, "▲ leads from recon and the knowledge base · skills auto-trigger by topic",
                   12, DIM, MONO, anchor="middle", ls=2))
    y += 44

    # layer 01
    l1 = LAYER1 + KNOWLEDGE
    cols, cw = 5, 344
    rows = (len(l1) + cols - 1) // cols
    h1 = 70 + rows * (62 + 14) + 50
    parts.append(band(y, h1, CYAN))
    parts.append(layer_header(60, y + 34, 1800, "◆ LAYER 01 · METHODOLOGY, RECON + KNOWLEDGE BASE",
                              "// scope · plan · enumerate · look up precedent",
                              f"{len(l1)} SKILLS · 0X01", CYAN))
    for i, (n, s) in enumerate(l1):
        cx = 60 + (i % cols) * (cw + 20)
        cy = y + 58 + (i // cols) * 76
        parts.append(card(cx, cy, cw, 62, n, s, CYAN, 16))
    kb_y = y + 58 + rows * 76 + 10
    parts.append(t(60, kb_y + 16, "KNOWLEDGE BASE ▸", 12, GOLD, MONO, 800, ls=2))
    parts.append(t(250, kb_y + 16, "15,541 HackerOne reports · 6.5K Pentester Land write-ups · 426K CVEs · "
                   "1,825 KEV · 59.6K exploits · 14.7K nuclei templates · 3.8K Sigma rules · ATT&amp;CK · Atomic "
                   "Red Team  —  cbh kb search / read / cve", 12.5, MUTED, MONO))
    y += h1

    H = y + 70
    head = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
            f'aria-label="BugHunter-Pro Capability Map — 3-layer architecture with {TOTAL} skills">',
            defs(W, H, "cm")]
    corners = (f'<g stroke="{GOLD}" stroke-width="2" fill="none"><path d="M 40 30 L 20 30 L 20 50"/>'
               f'<path d="M 1880 30 L 1900 30 L 1900 50"/><path d="M 40 {H - 30} L 20 {H - 30} L 20 {H - 50}"/>'
               f'<path d="M 1880 {H - 30} L 1900 {H - 30} L 1900 {H - 50}"/></g>')
    top = "\n  ".join([
        corners,
        t(60, 60, "▸ CAPABILITY MAP · BUGHUNTER-PRO 3.0", 14, GOLD, MONO, 800, ls=2),
        t(W / 2, 60, f"· {TOTAL} SKILLS · 3 LAYERS · 7 HUNT DOMAINS · 1,147 CITED H1 REPORTS ·", 14, MUTED, MONO,
          anchor="middle", ls=2),
        t(1860, 60, "DOC ▸ ARCHITECTURE.0X02", 14, DIM, MONO, anchor="end", ls=2),
        f'<line x1="40" y1="78" x2="1880" y2="78" stroke="url(#cm-rule)" stroke-width="1.5"/>'])
    legend = "\n  ".join([
        f'<rect x="60" y="{H - 52}" width="22" height="14" rx="3" fill="{CARD}" stroke="{GOLD}" stroke-width="1.5"/>',
        t(92, H - 40, f"★ NEW in 3.0 ({len(NEW)} skills) · ★ EXTENDED = hunt-business-logic backfill",
          12, GOLD, MONO, ls=1),
        t(1860, H - 40, "based on Claude-BugHunter 2.1 by Sachin Sharma · MIT / CC BY 4.0", 12, DIM, MONO,
          anchor="end", ls=1)])
    return "\n".join(head + ["  " + top] + ["  " + p for p in parts] + ["  " + legend, "</svg>\n"])


def architecture():
    W = 1200
    phases = [("1 · SCOPE", "START HERE", RED), ("2 · RECON", "DISCOVER", "#ff6a3d"),
              ("3 · HUNT", "EXPLOIT", "#ff9a2e"), ("4 · VALIDATE", "GATE", GOLD),
              ("5 · CAPTURE", "EVIDENCE", "#8bd450"), ("6 · REPORT", "SUBMIT", GREEN)]
    cols = {
        0: [("bug-bounty", "master orchestrator"), ("bb-methodology", "5-phase workflow"),
            ("osint-methodology", "recon framework"), ("recon-scope-triage", "scope triage")],
        1: [("offensive-osint", "dorks · secrets · 15 refs"), ("web2-recon", "subdomains · hosts · crawl"),
            ("bb-local-toolkit", "local tool router"), ("regression-hunting", "diff since last run")],
        3: [("triage-validation", "7-question gate · /triage"), ("kb-precedent-search", "already known? cbh kb")],
        4: [("evidence-hygiene", "cookie · PII · HAR redaction")],
        5: [("report-writing", "H1 · Bugcrowd · CVSS"), ("bugcrowd-reporting", "VRT · OOS rebuttals"),
            ("redteam-report-template", "red-team deliverable")],
    }
    cw, gap, x0 = 180, 12, 24
    out = []
    out.append(t(24, 44, f"BugHunter-Pro — {TOTAL} skills, 6-phase workflow", 26, WHITE, weight=800))
    out.append(t(24, 68, "Each phase has a small set of skills; 3.0 adds a knowledge base underneath and an "
                 "after-the-finding lifecycle on top. ★ = new in 3.0.", 13, MUTED))
    out.append(f'<line x1="24" y1="82" x2="{W - 24}" y2="82" stroke="url(#ao-rule)" stroke-width="1.5"/>')
    top = 100
    for i, (p, sub, color) in enumerate(phases):
        x = x0 + i * (cw + gap)
        out.append(f'<rect x="{x}" y="{top}" width="{cw}" height="30" rx="5" fill="{color}" fill-opacity="0.16" '
                   f'stroke="{color}"/>')
        out.append(t(x + cw / 2, top + 20, p, 14, color, weight=800, anchor="middle", ls=1))
        out.append(t(x + cw / 2, top + 48, sub, 11, DIM, MONO, 700, "middle", 2))
        if i < 5:
            ax = x + cw + 2
            out.append(f'<path d="M {ax} {top + 9} L {ax + 8} {top + 15} L {ax} {top + 21} Z" fill="{DIM}"/>')
    ytop = top + 62

    def small(x, y, name, sub, color):
        new = name in NEW
        o = [f'<rect x="{x}" y="{y}" width="{cw}" height="48" rx="5" fill="{CARD}" stroke="{GOLD if new else color}" '
             f'stroke-opacity="{1 if new else 0.6}" stroke-width="{1.5 if new else 1}"/>',
             t(x + cw / 2, y + 20, ("★ " if new else "") + escape(name), 12.5, GOLD if new else WHITE,
               weight=700, anchor="middle"),
             t(x + cw / 2, y + 37, sub, 10.5, MUTED, anchor="middle")]
        return "\n  ".join(o)

    for ci, items in cols.items():
        x = x0 + ci * (cw + gap)
        for j, (n, s) in enumerate(items):
            out.append(small(x, ytop + j * 58, n, s, phases[ci][2]))
    # hunt column
    hx = x0 + 2 * (cw + gap)
    hh = 300
    out.append(f'<rect x="{hx}" y="{ytop}" width="{cw}" height="{hh}" rx="6" fill="{CARD}" stroke="#ff9a2e"/>')
    out.append(t(hx + cw / 2, ytop + 24, f"{HUNT} hunt-* skills", 15, "#ff9a2e", weight=800, anchor="middle"))
    out.append(t(hx + cw / 2, ytop + 40, "one per class · auto-trigger", 10.5, DIM, anchor="middle"))
    gy = ytop + 62
    for gname, members in HUNT_GROUPS:
        n_new = sum(1 for m in members if "hunt-" + m in NEW)
        out.append(t(hx + 12, gy, LABELS[gname], 11.5, WHITE, weight=600))
        out.append(t(hx + cw - 12, gy, f"{len(members)}" + (f" ★{n_new}" if n_new else ""), 11.5,
                     GOLD if n_new else MUTED, MONO, 700, "end"))
        gy += 30
    out.append(t(hx + cw / 2, ytop + hh - 14, "say the bug class — only that skill loads", 10, DIM,
                 anchor="middle"))
    out.append(t(hx + cw / 2, ytop + hh + 22, "SUPPORT", 11, DIM, MONO, 700, "middle", 2))
    out.append(small(hx, ytop + hh + 32, "security-arsenal", "payloads · bypass tables", "#ff9a2e"))
    out.append(small(hx, ytop + hh + 90, "web3 + meme-coin", "smart-contract audits", "#ff9a2e"))
    # validate column extras: gate questions
    vx = x0 + 3 * (cw + gap)
    qs = ["Real HTTP request?", "Accepted impact?", "In scope?", "No admin-only?", "Not already known?",
          "Beyond 'possible'?", "Not on never-submit?"]
    qy = ytop + 2 * 58 + 6
    out.append(f'<rect x="{vx}" y="{qy}" width="{cw}" height="{len(qs) * 19 + 18}" rx="5" fill="{CARD}" '
               f'stroke="{GOLD}" stroke-opacity="0.4"/>')
    for k, q in enumerate(qs):
        out.append(t(vx + 12, qy + 22 + k * 19, f"Q{k + 1}", 11, GOLD, MONO, 800))
        out.append(t(vx + 40, qy + 22 + k * 19, escape(q), 11, WHITE))
    out.append(t(vx + cw / 2, qy + len(qs) * 19 + 40, "/triage · /validate", 11, GOLD, MONO, 700, "middle"))
    out.append(t(vx + cw / 2, qy + len(qs) * 19 + 58, "PASS · KILL · DOWNGRADE · CHAIN", 9.5, MUTED, MONO,
                 anchor="middle"))
    # capture extras
    cx = x0 + 4 * (cw + gap)
    for k, s in enumerate(["cookie redaction", "PII black-bar", "HAR sanitization", "Burp panel hide",
                           "screenshot order", "filename conventions"]):
        out.append(t(cx + 12, ytop + 76 + k * 20, "→ " + s, 11, MUTED))
    # report extras
    rx = x0 + 5 * (cw + gap)
    out.append(t(rx + cw / 2, ytop + 3 * 58 + 22, "never use 'could potentially'", 10.5, GREEN, anchor="middle",
                 extra=' font-style="italic"'))

    y = ytop + hh + 160
    # after the finding band
    out.append(f'<rect x="24" y="{y}" width="{W - 48}" height="96" rx="8" fill="{GOLD}" fill-opacity="0.05" '
               f'stroke="{GOLD}" stroke-opacity="0.6"/>')
    out.append(t(40, y + 24, "★ AFTER THE FINDING — new in 3.0", 13, GOLD, MONO, 800, ls=2))
    after = [("remediation-advisor", "fix the class: root cause, framework idioms"),
             ("fix-retest", "Fixed / Partially / Not fixed + bypasses"),
             ("detection-mapping", "Sigma · ATT&amp;CK · Atomic per finding")]
    for k, (n, s) in enumerate(after):
        bx = 40 + k * 380
        out.append(f'<rect x="{bx}" y="{y + 36}" width="350" height="48" rx="5" fill="{CARD}" stroke="{GOLD}"/>')
        out.append(t(bx + 14, y + 57, n, 13.5, GOLD, weight=700))
        out.append(t(bx + 14, y + 75, s, 11, MUTED))
        if k < 2:
            out.append(t(bx + 362, y + 66, "→", 16, GOLD, weight=800, anchor="middle"))
    y += 116
    # knowledge base band
    out.append(f'<rect x="24" y="{y}" width="{W - 48}" height="150" rx="8" fill="{CYAN}" fill-opacity="0.05" '
               f'stroke="{CYAN}" stroke-opacity="0.6"/>')
    out.append(t(40, y + 24, "★ KNOWLEDGE BASE — new in 3.0", 13, CYAN, MONO, 800, ls=2))
    out.append(t(W - 40, y + 24, "cbh kb index · search · read · cve   |   PentAGI: kb_search · kb_read · cve_lookup",
                 11.5, MUTED, MONO, anchor="end"))
    stats = [("15,541", "H1 reports"), ("6.5K", "Pentester Land"), ("426K", "CVEs"), ("1,825", "KEV"),
             ("59.6K", "exploits"), ("14.7K", "nuclei"), ("3.8K", "Sigma"), ("ATT&amp;CK", "+ Atomic")]
    for k, (v, l) in enumerate(stats):
        sx = 40 + k * 141
        out.append(t(sx + 60, y + 62, v, 20, CYAN if k else GOLD, weight=800, anchor="middle"))
        out.append(t(sx + 60, y + 80, l, 10.5, MUTED, MONO, anchor="middle", ls=1))
    kb_sk = [("kb-precedent-search", "precedent"), ("cve-exposure-triage", "CVE → KEV → exploit"),
             ("patch-diff-analysis", "bug from its fix"), ("whitebox-code-audit", "source to sink"),
             ("audit-oss-library", "libraries · runtimes")]
    for k, (n, s) in enumerate(kb_sk):
        bx = 40 + k * 226
        out.append(f'<rect x="{bx}" y="{y + 96}" width="212" height="42" rx="5" fill="{CARD}" stroke="{GOLD}"/>')
        out.append(t(bx + 106, y + 114, "★ " + n, 11.5, GOLD, weight=700, anchor="middle"))
        out.append(t(bx + 106, y + 130, s, 10, MUTED, anchor="middle"))
    y += 186
    # integration layer
    out.append(t(24, y + 4, "Integration layer", 17, WHITE, weight=800))
    out.append(t(24, y + 22, "Tools the skills call into", 12, DIM, extra=' font-style="italic"'))
    integ = [("Burp MCP", "read / replay proxy history"), ("hunt &lt;target&gt; + cbh CLI", "recon · classify · triage · report"),
             ("HackerOne MCP / API", "programs, own reports, disclosures"), ("cbh kb ★", "offline FTS5 knowledge base"),
             ("Agent harnesses", "5 harnesses + PentAGI kb tools")]
    iw = (W - 48 - 4 * 12) / 5
    for k, (n, s) in enumerate(integ):
        bx = 24 + k * (iw + 12)
        star = "★" in n
        out.append(f'<rect x="{bx:.0f}" y="{y + 34}" width="{iw:.0f}" height="52" rx="6" fill="{CARD}" '
                   f'stroke="{GOLD if star else LINE}"/>')
        out.append(t(f"{bx + iw / 2:.0f}", y + 56, n, 13, GOLD if star else WHITE, weight=700, anchor="middle"))
        out.append(t(f"{bx + iw / 2:.0f}", y + 74, s, 10.5, MUTED, anchor="middle"))
    y += 110
    # decision tree
    out.append(t(24, y + 4, "Decision tree — which skill for which task", 17, WHITE, weight=800))
    tree = [("\"I want to start a new engagement\"", "run hunt &lt;target&gt;, then read the generated CLAUDE.md"),
            ("\"How should I plan this hunt?\"", "bb-methodology + osint-methodology"),
            ("\"I'm hunting [bug class]\"", "hunt-&lt;class&gt; (auto-triggers on topic mention)"),
            ("\"Free plan, paid plan, seats, trials\" ★", "hunt-entitlement-paywall"),
            ("\"Can I skip a step / does removal revoke access?\" ★", "hunt-workflow-bypass"),
            ("\"My payload is blocked by a WAF\" ★", "hunt-waf-bypass, then the class skill"),
            ("\"Has this been reported before?\" ★", "kb-precedent-search · cbh kb search"),
            ("\"There is a CVE with a patch but no PoC\" ★", "patch-diff-analysis"),
            ("\"I think I found a bug — should I report it?\"", "/triage (PASS / KILL / DOWNGRADE / CHAIN)"),
            ("\"How should they fix it, and did the fix work?\" ★", "remediation-advisor → fix-retest"),
            ("\"Drafting a report on Bugcrowd\"", "report-writing + bugcrowd-reporting")]
    for k, (q, a) in enumerate(tree):
        ty = y + 32 + k * 22
        star = "★" in q
        out.append(t(24, ty, "▸ " + q, 12.5, GOLD if star else WHITE, weight=600))
        out.append(t(470, ty, "→ " + a, 12.5, MUTED, extra=' font-style="italic"'))
    y += 32 + len(tree) * 22 + 10
    out.append(t(24, y, "Skills auto-trigger on description match. Slash commands (/triage, /validate, /report) "
                 "are explicit. Based on Claude-BugHunter 2.1 by Sachin Sharma.", 11.5, DIM,
                 extra=' font-style="italic"'))
    H = y + 24
    head = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
            f'aria-labelledby="ao-title ao-desc">',
            f'  <title id="ao-title">BugHunter-Pro architecture overview</title>',
            f'  <desc id="ao-desc">BugHunter-Pro 3.0 six-phase workflow with {TOTAL} skills mapped to phases, '
            f'an after-the-finding lifecycle and an offline knowledge base.</desc>',
            defs(W, H, "ao")]
    return "\n".join(head + ["  " + o for o in out] + ["</svg>\n"])


def main():
    try:
        check_coverage()
    except AssertionError as e:
        dup, missing, extra = e.args[0]
        for label, names in (("placed twice", dup), ("not placed", missing), ("placed but not on disk", extra)):
            if names:
                print(f"gen_diagrams: {label}: {', '.join(sorted(names))}", file=sys.stderr)
        return 1
    outputs = {"capability-map.svg": capability_map(), "architecture-overview.svg": architecture()}
    check = "--check" in sys.argv[1:]
    stale = []
    for d in ("assets", "docs/assets"):
        for name, content in outputs.items():
            path = os.path.join(REPO, d, name)
            if check:
                try:
                    with open(path, encoding="utf-8") as f:
                        current = f.read()
                except FileNotFoundError:
                    current = None
                if current != content:
                    stale.append(os.path.relpath(path, REPO))
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(content)
    if check:
        if stale:
            print("gen_diagrams: stale, run python3 scripts/gen_diagrams.py: " + ", ".join(stale), file=sys.stderr)
            return 1
        print(f"gen_diagrams: up to date ({TOTAL} skills, {HUNT} hunt-*)")
        return 0
    print(f"gen_diagrams: wrote 4 SVGs ({TOTAL} skills, {HUNT} hunt-*, {len(NEW)} new in 3.0)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
