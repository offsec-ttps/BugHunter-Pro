"""
kb_common.py — shared loader and skill profiles for the knowledge-base pipeline.

The knowledge base is a JSON Lines export (optionally gzip-compressed), one
document per line: uid, source, kind, title, url, published, platforms,
tactics, techniques, cves, tags, text. It is built by the cyber_kb collectors
from public sources — HackerOne disclosed reports (three overlapping feeds),
Pentester Land write-ups, security blogs, the CVE list and CISA KEV,
Exploit-DB and PoC-in-GitHub, nuclei templates, Sigma rules, MITRE ATT&CK and
Atomic Red Team.

HackerOne arrives from three feeds that describe the same report differently:
an index (title, weakness, program, bounty), a dataset (summary or full body)
and a crawl (full body). `merge_hackerone` folds them into one record per
report id, keeping the longest body.

Stdlib only. Network-free.
"""
import gzip
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
DEFAULT_KB = os.environ.get("CBH_KB", os.path.join(HERE, "data", "cyber_kb.jsonl.gz"))

H1_ID = re.compile(r"hackerone\.com/reports/(\d+)")
H1_SOURCES = ("hackerone_hf", "hackerone_reddelexc", "hackerone_fulltext")


def open_kb(path):
    if not os.path.exists(path):
        raise SystemExit(
            f"knowledge base not found: {path}\n"
            "Pass --kb <cyber_kb.jsonl.gz> or set CBH_KB (see research/kb/README.md).")
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8")


def iter_kb(path, kinds=None):
    with open_kb(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            doc = json.loads(line)
            if kinds and doc.get("kind") not in kinds:
                continue
            yield doc


def split_tags(tags):
    if isinstance(tags, list):
        return [t for t in tags if t]
    return [t.strip() for t in (tags or "").split(";") if t.strip()]


def _tag_value(tags, key):
    for t in tags:
        if t.startswith(key + "="):
            return t.split("=", 1)[1]
    return ""


def _bounty(value):
    try:
        return float(str(value).replace(",", "").replace("$", ""))
    except ValueError:
        return 0.0


def merge_hackerone(docs):
    """Fold the three HackerOne feeds into {report_id: record}.

    The first tag of every feed is the HackerOne weakness label; the index feed
    adds program and bounty, the dataset adds severity. The record keeps the
    longest body any feed carried; `full` is True when that body is a write-up
    and not a one-line index entry."""
    out = {}
    for d in docs:
        m = H1_ID.search(d.get("url") or "")
        if not m:
            continue
        rid = m.group(1)
        tags = split_tags(d.get("tags"))
        rec = out.setdefault(rid, {
            "id": rid, "url": f"https://hackerone.com/reports/{rid}", "title": "",
            "weakness": "", "program": "", "bounty": 0.0, "severity": "", "body": "",
            "full": False, "feeds": [],
        })
        rec["feeds"].append(d["source"])
        title = (d.get("title") or "").strip()
        if title and not title.startswith("http") and len(title) > len(rec["title"]):
            rec["title"] = title
        if tags and "=" not in tags[0] and not rec["weakness"]:
            rec["weakness"] = tags[0]
        if len(tags) > 1 and "=" not in tags[1] and not rec["program"]:
            rec["program"] = tags[1]
        rec["bounty"] = max(rec["bounty"], _bounty(_tag_value(tags, "bounty") or 0))
        rec["severity"] = rec["severity"] or _tag_value(tags, "severity")
        body = d.get("text") or ""
        if len(body) > len(rec["body"]):
            rec["body"] = body
    for rec in out.values():
        rec["full"] = len(rec["body"]) >= 600
    return out


SECTION = re.compile(r"^#{1,4}\s*(.+?)\s*:?\s*$", re.M)
SECTION_KINDS = {
    "steps": re.compile(r"steps?|reproduc|proof of concept|\bpoc\b", re.I),
    "impact": re.compile(r"impact", re.I),
    "root_cause": re.compile(r"root cause|why|analysis|technical details", re.I),
    "fix": re.compile(r"fix|remediat|mitigat|recommend|patch|solution|suggest", re.I),
}


def sections(body, limit=700):
    """Return {kind: text} for the markdown sections of a report body."""
    found = {}
    heads = list(SECTION.finditer(body))
    for i, h in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(body)
        text = re.sub(r"\n\s*\n+", "\n", body[h.end():end]).strip()
        for kind, rx in SECTION_KINDS.items():
            if kind not in found and rx.search(h.group(1)) and text:
                found[kind] = text[:limit]
    return found


# Skill profiles: which evidence each new skill is grounded on.
#   weakness  — HackerOne weakness labels (exact)
#   title_rx  — report title / body-head pattern for the class
#   cwe       — CWE ids, to join the CVE list
#   ref_rx    — technique / writeup / template titles worth reading
#   detect_rx — Sigma rule titles and descriptions
#   attack    — ATT&CK technique ids
# A cross-cutting profile sets `mode` and is evaluated over every report.
PROFILES = {
    "hunt-info-disclosure": dict(
        weakness=["Information Disclosure", "Information Exposure Through an Error Message",
                  "Information Exposure Through Directory Listing",
                  "Information Exposure Through Debug Information",
                  "Information Exposure Through Sent Data", "Cleartext Storage of Sensitive Information",
                  "Insecure Storage of Sensitive Information", "Insufficiently Protected Credentials",
                  "Privacy Violation"],
        title_rx=r"(information|data|info) (disclosure|leak|exposure)|stack ?trace|debug (mode|page|endpoint)|"
                 r"directory listing|\.git\b|\.env\b|backup file|source map|phpinfo|exposed (api )?key|"
                 r"leak(s|ed|ing)? (of )?(api|secret|token|key|credential|email|pii)|heapdump|actuator|"
                 r"sensitive (data|information)|hardcoded (secret|key|credential)",
        cwe=["CWE-200", "CWE-209", "CWE-215", "CWE-532", "CWE-538", "CWE-548", "CWE-312", "CWE-497", "CWE-359"],
        ref_rx=r"information disclosure|sensitive data|secret|\.git|source ?map|debug|actuator|exposure",
        detect_rx=r"(sensitive|config|backup|\.git|\.env|dump|directory listing|path) .*(access|request|download)|"
                  r"webserver|suspicious (file|path)",
        attack=["T1213", "T1552", "T1552.001", "T1083", "T1592"],
    ),
    "hunt-access-control-matrix": dict(
        weakness=["Improper Access Control - Generic", "Privilege Escalation", "Improper Authorization",
                  "Incorrect Authorization", "Authentication Bypass Using an Alternate Path or Channel",
                  "Client-Side Enforcement of Server-Side Security", "Missing Authorization"],
        title_rx=r"privilege escalation|(low|lower|read.?only|guest|viewer|member|non.?admin|unprivileged) "
                 r"(user|role|privilege)|(bypass|missing|broken) (authorization|access control|permission)|"
                 r"(admin|owner|moderator)['’]?s? (only|function|endpoint|panel|action|privilege)|"
                 r"(role|permission)s? (check|bypass|escalat|misconfig|not (enforced|checked|validated))|"
                 r"(member|viewer|guest|collaborator|read.?only) (can|could|is able to) (delete|edit|modify|change|invite|remove|access)",
        cwe=["CWE-284", "CWE-285", "CWE-862", "CWE-863", "CWE-269", "CWE-266", "CWE-602", "CWE-639"],
        ref_rx=r"access control|authorization|privilege|bfla|bola|rbac|permission",
        detect_rx=r"privilege|role (assign|change)|admin (group|role)|permission change",
        attack=["T1078", "T1068", "T1098"],
    ),
    "hunt-app-dos": dict(
        weakness=["Uncontrolled Resource Consumption", "Allocation of Resources Without Limits or Throttling",
                  "Denial of Service", "Uncontrolled Recursion", "Inefficient Regular Expression Complexity",
                  "Excessive Iteration"],
        title_rx=r"denial of service|\bdos\b|redos|regular expression|catastrophic backtracking|resource "
                 r"(exhaustion|consumption)|zip bomb|decompression bomb|billion laughs|memory exhaustion|"
                 r"cpu exhaustion|infinite loop|recursion|hash ?dos|unbounded|amplification",
        cwe=["CWE-400", "CWE-770", "CWE-1333", "CWE-674", "CWE-835", "CWE-409", "CWE-776", "CWE-405"],
        ref_rx=r"denial of service|redos|resource exhaustion|zip bomb|billion laughs|graphql (batch|depth)",
        detect_rx=r"denial of service|flood|exhaust|high (cpu|memory)|excessive request",
        attack=["T1499", "T1499.003", "T1499.004"],
    ),
    "hunt-crlf-injection": dict(
        weakness=["CRLF Injection", "HTTP Response Splitting", "Improper Neutralization of HTTP Headers"],
        title_rx=r"crlf|carriage return|response splitting|header injection|%0d%0a|\\r\\n|log injection|"
                 r"newline injection|set-cookie injection",
        cwe=["CWE-93", "CWE-113", "CWE-117", "CWE-644"],
        ref_rx=r"crlf|response splitting|header injection",
        detect_rx=r"crlf|%0d|%0a|header injection",
        attack=["T1190"],
    ),
    "hunt-email-abuse": dict(
        weakness=["Phishing", "Content Spoofing"],
        title_rx=r"e-?mail (template|injection|spoof|verification|confirmation|header|html)|html injection in "
                 r"(the )?e-?mail|spoof(ed|ing)? (e-?mail|sender)|(spf|dkim|dmarc)|invite e-?mail|"
                 r"verification (link|bypass)|unverified e-?mail|email change|mail(er)? injection|smtp",
        cwe=["CWE-80", "CWE-93", "CWE-290", "CWE-346", "CWE-451", "CWE-640"],
        ref_rx=r"e-?mail|smtp|spf|dkim|dmarc|phish",
        detect_rx=r"(phish|spoof|suspicious) .*mail|mail (forward|rule)|smtp",
        attack=["T1566", "T1566.002", "T1534", "T1114.003"],
    ),
    "hunt-prototype-pollution": dict(
        weakness=[],
        title_rx=r"prototype pollution|__proto__|constructor\.prototype|object\.prototype|"
                 r"(lodash|jquery|merge|defaultsdeep|set ?value).{0,40}(pollut|prototype)",
        cwe=["CWE-1321"],
        ref_rx=r"prototype pollution|__proto__",
        detect_rx=r"__proto__|prototype",
        attack=["T1190", "T1059.007"],
    ),
    "hunt-file-processing": dict(
        weakness=[],
        title_rx=r"imagemagick|imagetragick|ghostscript|ffmpeg|libav|exiftool|wkhtmltopdf|"
                 r"(html|markdown|svg).{0,20}(to|2) ?pdf|pdf (generat|render|export)|headless chrome|puppeteer|"
                 r"image (processing|conversion|resiz)|svg (upload|render)|libreoffice|thumbnail|"
                 r"document (convert|conversion|preview)|xlsx|docx|archive (extract|extraction)|zip slip|tar|"
                 r"video (to|upload|convert)|image preview|profile picture upload|gm convert|kroki|plantuml|"
                 r"symlink|bulk import|restore from backup|(csv|formula) injection|(upload|svg|image|avatar).{0,30}\bxxe\b|"
                 r"\bxxe\b.{0,30}(upload|svg|image|avatar|file)",
        cwe=["CWE-918", "CWE-611", "CWE-22", "CWE-78", "CWE-434", "CWE-829"],
        ref_rx=r"imagemagick|ghostscript|ffmpeg|pdf|exiftool|zip slip|svg|libreoffice",
        detect_rx=r"(imagemagick|ghostscript|ffmpeg|convert|gs|libreoffice|soffice).*(spawn|child|exec|suspicious)",
        attack=["T1190", "T1203", "T1059"],
    ),
    "hunt-crypto-misuse": dict(
        weakness=["Cryptographic Issues - Generic", "Use of a Broken or Risky Cryptographic Algorithm",
                  "Improper Certificate Validation", "Cleartext Transmission of Sensitive Information",
                  "Insufficient Entropy", "Use of Insufficiently Random Values", "Reusing a Nonce, Key Pair in Encryption",
                  "Inadequate Encryption Strength", "Weak Cryptography for Passwords", "Man-in-the-Middle",
                  "Missing Encryption of Sensitive Data", "Use of Hard-coded Cryptographic Key",
                  "Key Exchange without Entity Authentication", "Plaintext Storage of a Password",
                  "Storing Passwords in a Recoverable Format", "Cleartext Storage of Sensitive Information"],
        title_rx=r"crypto|encrypt|decrypt|cipher|\becb\b|\bcbc\b|padding oracle|nonce|\biv\b|random|entropy|"
                 r"predictable|weak (hash|key|algorithm)|\bmd5\b|\bsha1\b|hmac|signature|certificate "
                 r"(validation|verification|pinning)|tls|ssl|mitm|man.in.the.middle|timing (attack|side)|"
                 r"plain ?text (password|storage|secret)|cleartext|session (signing|secret)|secret key|"
                 r"uuid enumeration|invite codes?",
        cwe=["CWE-295", "CWE-297", "CWE-310", "CWE-319", "CWE-321", "CWE-326", "CWE-327", "CWE-328",
             "CWE-330", "CWE-331", "CWE-338", "CWE-347", "CWE-208", "CWE-916", "CWE-323"],
        ref_rx=r"crypto|padding oracle|tls|certificate|random|hash",
        detect_rx=r"(weak|insecure) (cipher|tls|ssl)|certificate|downgrade",
        attack=["T1557", "T1040", "T1600"],
    ),
    "hunt-mobile-webview-deeplink": dict(
        weakness=[],
        title_rx=r"webview|deep ?link|app ?link|universal link|intent|exported (activity|service|provider|"
                 r"receiver)|content provider|android|\bios\b|url scheme|custom scheme|addjavascriptinterface|"
                 r"pendingintent|fileprovider",
        cwe=["CWE-749", "CWE-926", "CWE-927", "CWE-939", "CWE-940", "CWE-925"],
        ref_rx=r"android|ios|webview|deep ?link|intent|mobile",
        detect_rx=r"android|ios|mobile",
        attack=["T1404", "T1416", "T1635"],
        sources_extra=["android_reports"],
    ),
    "hunt-electron-desktop": dict(
        weakness=[],
        title_rx=r"electron|nodeintegration|contextisolation|desktop (app|client)|\bnw\.js\b|"
                 r"tauri|(windows|macos|linux) (app|client)|protocol handler|shell\.openexternal|preload",
        cwe=["CWE-79", "CWE-94", "CWE-829", "CWE-749", "CWE-939"],
        ref_rx=r"electron|desktop|protocol handler",
        detect_rx=r"electron|protocol handler|url handler",
        attack=["T1204", "T1059", "T1203"],
    ),
    "hunt-browser-extension": dict(
        weakness=[],
        title_rx=r"(browser|chrome|firefox|edge|safari) (extension|add-?on|plugin)|web_accessible_resources|"
                 r"content script|postmessage.{0,40}extension|manifest\.json",
        cwe=["CWE-346", "CWE-79", "CWE-200", "CWE-940"],
        ref_rx=r"extension|add-?on|content script",
        detect_rx=r"extension|add-?on|browser",
        attack=["T1176", "T1185"],
    ),
    "audit-oss-library": dict(
        weakness=["Memory Corruption - Generic", "Use After Free", "Buffer Over-read", "Classic Buffer Overflow",
                  "Heap Overflow", "Stack Overflow", "Out-of-bounds Read", "Out-of-bounds Write",
                  "NULL Pointer Dereference", "Integer Overflow", "Integer Underflow", "Double Free",
                  "Time-of-check Time-of-use (TOCTOU) Race Condition", "Off-by-one Error",
                  "Improper Input Validation", "Uncontrolled Recursion", "Type Confusion",
                  "Release of Invalid Pointer or Reference", "Wrap-around Error"],
        title_rx=r"use.after.free|buffer (overflow|over-?read)|heap|stack overflow|out.of.bounds|oob|"
                 r"null (pointer|deref)|integer (overflow|underflow)|double free|asan|fuzz|libcurl|curl|"
                 r"node(js)?|ruby|python|openssl|nginx|libxml|parser",
        cwe=["CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-125", "CWE-787", "CWE-416", "CWE-415",
             "CWE-476", "CWE-190", "CWE-191", "CWE-367", "CWE-193", "CWE-843", "CWE-20"],
        ref_rx=r"fuzz|sanitizer|memory corruption|use.after.free|heap|exploit dev|project zero|variant",
        detect_rx=r"crash|exploit|memory",
        attack=["T1203", "T1068", "T1195.001"],
        programs=["curl", "nodejs", "ibb", "ruby", "rails", "python", "openssl", "nextcloud", "brave",
                  "github-security-lab", "security", "x", "torproject", "envoy", "nginx", "kubernetes"],
    ),
    "internal-ad-methodology": dict(
        weakness=[],
        title_rx=r"active directory|kerberos|kerberoast|as-rep|ntlm|relay|dcsync|bloodhound|adcs|ad cs|"
                 r"certificate (template|services)|esc[0-9]|gpo|ldap|domain (admin|controller)|lsass|"
                 r"pass.the.(hash|ticket)|delegation|shadow credentials|laps",
        cwe=["CWE-287", "CWE-294", "CWE-522", "CWE-269"],
        ref_rx=r"active directory|kerberos|ntlm|relay|adcs|dcsync|bloodhound|delegation|gpo|laps|lsass|ldap",
        detect_rx=r"kerberos|kerberoast|dcsync|ntlm|lsass|bloodhound|sharphound|certipy|rubeus|mimikatz|"
                  r"ad cs|certificate|delegation|replication|ldap",
        attack=["T1558", "T1558.003", "T1558.004", "T1003", "T1003.006", "T1003.001", "T1557.001",
                "T1550.002", "T1550.003", "T1087.002", "T1482", "T1649", "T1484.001", "T1207"],
        report_kinds=("technique", "writeup"),
    ),
    "adversary-emulation-planner": dict(
        weakness=[],
        title_rx=r"apt|threat actor|campaign|ransomware|intrusion|initial access|emulation|tradecraft",
        cwe=[],
        ref_rx=r"apt|threat (actor|group)|campaign|ransomware|emulation|tradecraft|intrusion",
        detect_rx=r"",
        attack=[],
        mode="emulation",
        report_kinds=("threat_intel", "emulation"),
    ),
    "hunt-business-logic": dict(
        weakness=["Business Logic Errors", "Improper Enforcement of Behavioral Workflow",
                  "Insufficient Verification of Data Authenticity", "Improper Input Validation"],
        title_rx=r"business logic|logic (flaw|bug|issue|error)|price|pricing|coupon|promo ?code|voucher|discount|"
                 r"refund|gift ?card|store credit|wallet|balance|checkout|cart\b|negative (quantity|amount|value|price)|"
                 r"free (order|purchase|item|ticket|shipping)|without pay|payment (bypass|manipulat|tamper)|"
                 r"currency|rounding|reward point|loyalty|cashback|withdraw",
        cwe=["CWE-840", "CWE-841", "CWE-20", "CWE-345", "CWE-472", "CWE-682", "CWE-190", "CWE-191", "CWE-1284"],
        ref_rx=r"business logic|price|payment|coupon|refund|workflow|tamper",
        detect_rx=r"fraud|anomal|refund|payment",
        attack=["T1657", "T1565"],
    ),
    "hunt-entitlement-paywall": dict(
        weakness=[],
        title_rx=r"subscription|free (plan|tier|trial|account|user)s?|premium|paywall|pro (feature|plan|account)|"
                 r"paid (feature|plan|content|subscription)|(enterprise|business|team) (feature|plan)|"
                 r"upgrade|billing|plan (limit|restriction)|seat|license (check|limit|bypass)|"
                 r"(bypass|exceed|circumvent)\w* (the )?(\w+ )?(limit|quota|restriction)|"
                 r"(limit|quota|restriction) (bypass|evasion)|unlimited|trial (bypass|extension|abuse)|"
                 r"(member|user|invite|project|repo|storage|api) limit",
        cwe=["CWE-840", "CWE-284", "CWE-602", "CWE-770", "CWE-799", "CWE-837"],
        ref_rx=r"paywall|premium|subscription|plan limit|quota|entitlement|license",
        detect_rx=r"",
        attack=["T1657"],
    ),
    "hunt-workflow-bypass": dict(
        weakness=["Improper Enforcement of Behavioral Workflow"],
        title_rx=r"workflow|(skip|bypass)\w* (the )?(\w+ )?(step|verification|confirmation|approval|review|onboarding|kyc|"
                 r"email verification|phone verification|identity verification|moderation)|"
                 r"without (verif|confirm|approv|email verification|phone verification)|"
                 r"unverified (email|account|user|phone)|(email|phone|account) verification (bypass|not required|skip)|"
                 r"state (machine|transition)|(cancel|archiv|clos|delet|disabl|suspend|ban)\w*ed (\w+ )?(can|could|still)|"
                 r"after (being )?(removed|deleted|banned|suspended|revoked|disabled|deactivated)",
        cwe=["CWE-841", "CWE-288", "CWE-372", "CWE-696", "CWE-367"],
        ref_rx=r"workflow|state machine|verification bypass|step skip",
        detect_rx=r"",
        attack=["T1078"],
    ),
    "hunt-parser-differential": dict(
        weakness=[],
        title_rx=r"parameter pollution|\bhpp\b|type juggl|loose comparison|magic hash|unicode|normali[sz]ation|"
                 r"homograph|punycode|case.?(in)?sensitiv|parser (differential|confusion|discrepanc|mismatch)|"
                 r"(json|xml|url|multipart) (parsing|parser) (issue|differen|inconsisten|confusion)|"
                 r"duplicate (key|parameter|header)|content.?type (confusion|bypass)|null byte|"
                 r"(trailing|leading) (dot|slash|space|whitespace)|integer (overflow|truncation)|truncat",
        cwe=["CWE-235", "CWE-436", "CWE-1289", "CWE-176", "CWE-180", "CWE-597", "CWE-1024", "CWE-158", "CWE-190", "CWE-197"],
        ref_rx=r"parameter pollution|type juggling|unicode|normali[sz]ation|parser differential|duplicate key",
        detect_rx=r"",
        attack=["T1190"],
    ),
    "hunt-expression-injection": dict(
        weakness=["Code Injection"],
        title_rx=r"expression language|\bel injection|\bognl\b|\bspel\b|\bmvel\b|jexl|\bjndi\b|log4j|log4shell|"
                 r"xslt|xsl injection|struts|velocity|freemarker|jinja|twig|template injection|\bssti\b|"
                 r"groovy|nashorn|script engine",
        cwe=["CWE-917", "CWE-94", "CWE-95", "CWE-1336", "CWE-502"],
        ref_rx=r"expression language|ognl|spel|jndi|log4|xslt|struts",
        detect_rx=r"jndi|log4|ognl|spel|struts|expression",
        attack=["T1190", "T1059"],
    ),
    "hunt-waf-bypass": dict(
        weakness=[],
        title_rx=r"\bwaf\b|web application firewall|firewall bypass|(cloudflare|akamai|imperva|incapsula|"
                 r"modsecurity|aws waf|f5|sucuri)\b.*bypass|bypass\w* .*(cloudflare|akamai|imperva|modsecurity)|"
                 r"origin (ip|server) (exposed|disclos|leak)|(filter|blacklist|denylist|sanitiz\w*) bypass|"
                 r"bypass\w* (the )?(xss |sqli? |input )?(filter|blacklist|denylist|sanitiz)",
        cwe=["CWE-693", "CWE-184", "CWE-178", "CWE-182"],
        ref_rx=r"\bwaf\b|filter bypass|origin ip|modsecurity",
        detect_rx=r"waf|modsecurity|web attack",
        attack=["T1190"],
    ),
    "hunt-django": dict(
        weakness=[],
        title_rx=r"django|\bdrf\b|django rest framework|wagtail|\bdebug ?= ?true|celery|python (web|app)",
        cwe=["CWE-215", "CWE-89", "CWE-639", "CWE-915", "CWE-352", "CWE-1336"],
        ref_rx=r"django|drf|wagtail",
        detect_rx=r"django|python",
        attack=["T1190"],
    ),
    "patch-diff-analysis": dict(mode="cve"),
    "whitebox-code-audit": dict(mode="kb"),
    "remediation-advisor": dict(mode="remediation"),
    "detection-mapping": dict(mode="detection"),
    "fix-retest": dict(
        mode="retest",
        title_rx=r"(bypass|bypassing|incomplete|insufficient|partial) (of )?(the )?(previous |prior |earlier )?"
                 r"(fix|patch|mitigation|remediation)|fix bypass|patch bypass|regression|re-?introduced|"
                 r"still (vulnerable|possible|works)|(previous|prior|earlier) report|#\d{5,}|reopen",
    ),
    "cve-exposure-triage": dict(mode="cve"),
    "kb-precedent-search": dict(mode="kb"),
}


def compile_profile(name):
    p = dict(PROFILES[name])
    for key in ("title_rx", "ref_rx", "detect_rx"):
        if p.get(key):
            p[key] = re.compile(p[key], re.I)
    p["weakness"] = set(p.get("weakness", []))
    p["cwe"] = set(p.get("cwe", []))
    p["attack"] = set(p.get("attack", []))
    return p


def matches_report(profile, rec):
    """Does a merged HackerOne record belong to the profile's class?"""
    if rec["weakness"] in profile["weakness"]:
        return True
    rx = profile.get("title_rx")
    if rx and rx.search(rec["title"]):
        if profile.get("programs") and rec["program"] not in profile["programs"]:
            return False
        return True
    return False


def score(rec):
    """Ranking for curation: full write-ups first, then paid, then severity."""
    sev = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get((rec.get("severity") or "").lower(), 0)
    return (rec["full"], rec["bounty"], sev, len(rec["body"]))
