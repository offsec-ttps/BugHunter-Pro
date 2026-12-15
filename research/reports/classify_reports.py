#!/usr/bin/env python3
"""
classify_reports.py — map each raw report to a vuln class -> hunt-* skill.

Matches the report's title + CWE + summary against a specificity-ordered map of
ALL hunt-* skills (framework/platform-specific first, then specific vuln classes,
then broad classes). First match wins, so a report lands on its MOST specific skill.
Reports matching nothing are 'unmapped' — genuine new-technique candidates (NOT
force-binned to hunt-misc, which stays a curated catch-all).

Reads research/reports/raw/**/*.json (title-bearing records only). Network-free.
Usage: python3 research/reports/classify_reports.py
"""
import glob
import json
import os
import re
import sys
from decimal import Decimal, InvalidOperation

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw")
SKILLS = os.path.join(os.path.dirname(os.path.dirname(HERE)), "skills")

# (skill, regex). Order = specificity: most-specific tech/platform first.
RULES = [
    # --- framework / platform / tech-specific (most specific) ---
    # knowledge-base fork: platform / processing surfaces, ahead of the payload-verb classes
    ("hunt-electron-desktop", r"electron|nodeintegration|contextisolation|shell\.openexternal|\bnw\.js\b|tauri"),
    ("hunt-browser-extension", r"(browser|chrome|firefox|edge) (extension|add-?on)|web_accessible_resources|content script"),
    ("hunt-mobile-webview-deeplink", r"webview|deep ?link|app ?link|universal link|exported (activity|service|provider|receiver)|"
                             r"content provider|addjavascriptinterface|pendingintent|fileprovider|custom (url )?scheme"),
    ("hunt-file-processing", r"imagemagick|imagetragick|ghostscript|ffmpeg|exiftool|wkhtmltopdf|(html|markdown|svg).{0,20}(to|2) ?pdf|"
                             r"pdf (generat|render|export)|libreoffice|zip ?slip|thumbnail generat|document (convert|preview)"),
    ("hunt-prototype-pollution", r"prototype pollution|__proto__|constructor\.prototype"),
    ("hunt-django",          r"django|\bdrf\b|wagtail|celery flower"),
    ("hunt-nextjs",          r"next\.?js|_next/|server action|middleware auth bypass"),
    ("hunt-laravel",         r"laravel|ignition|telescope|horizon|app_debug"),
    ("hunt-expression-injection", r"expression language|\bel injection|\bognl\b|\bmvel\b|\bjexl\b|struts|xslt|xsl injection"),
    ("hunt-springboot",      r"spring ?boot|actuator|heapdump|spring expression|spel|jolokia"),
    ("hunt-nodejs",          r"node\.?js|prototype pollution|express|lodash|child_process"),
    ("hunt-aspnet",          r"asp\.?net|viewstate|machinekey|trace\.axd|__viewstate"),
    ("hunt-sharepoint",      r"sharepoint"),
    ("hunt-k8s",             r"kubernetes|kubelet|\bk8s\b|etcd|\bdocker\b|container escape|rbac"),
    ("hunt-cicd",            r"ci/cd|github action|pull_request_target|self.?hosted runner|pipeline inject|oidc trust|workflow inject"),
    ("hunt-grpc",            r"\bgrpc\b|protobuf|server reflection"),
    ("hunt-websocket",       r"websocket|\bws\b handshake|cswsh|cross.?site websocket"),
    ("hunt-fintech-graphql", r"(ledger|wallet|payment|transfer|withdraw|balance|redeem).{0,30}graphql|graphql.{0,30}(ledger|money|transfer|balance)"),
    ("hunt-graphql",         r"graphql"),
    ("hunt-saml",            r"\bsaml\b|xml signature wrapping|\bxsw\b|assertion consumer"),
    ("hunt-oauth",           r"\boauth\b|authorization code|redirect_uri|openid|oidc"),
    ("hunt-jwt-crypto",      r"\bjwt\b|json web token|alg.?none|rs256|hs256|key confusion"),
    ("hunt-ntlm-info",       r"\bntlm\b|negotiate challenge|type-2 challenge"),
    # AI/LLM/MCP: the assistant feature and the model-context-protocol / agent-runtime
    # ecosystem are their own attack surface (localhost reachability, tool-level exec,
    # agent-object authz). Without this vocabulary the coverage pass cannot see the
    # class at all — recent MCP/AI disclosures landed in an unmapped bucket or in a
    # generic web class (ssrf/rce/xss/idor) purely on their payload verb.
    ("hunt-llm-ai",          r"prompt inject|\bllm\b|large language model|indirect injection|jailbreak|"
                             r"ascii smuggl|agentic|tool.?use exfil|\bmcp\b|model context protocol|"
                             r"copilot|chat ?bot|\bai (chat|assistant|agent|playground|gateway|hub|"
                             r"model|feature|powered|tool)\b|guardrail|bedrock|genai|generative ai"),
    ("hunt-rag-vector",      r"\brag\b|retrieval.augmented|vector (store|db|database)|embedding|"
                             r"corpus poison|knowledge base poison"),
    # --- specific vuln classes ---
    ("hunt-crlf-injection",  r"\bcrlf\b|carriage return|response splitting|header injection|%0d%0a|log injection"),
    ("hunt-app-dos",         r"denial of service|\bdos\b|\bredos\b|catastrophic backtracking|resource (exhaustion|consumption)|"
                             r"zip bomb|decompression bomb|billion laughs|memory exhaustion|cpu exhaustion|infinite loop"),
    ("audit-oss-library",    r"use.after.free|buffer (overflow|over-?read)|heap (overflow|corruption)|out.of.bounds|"
                             r"null pointer|double free|integer (overflow|underflow)|memory corruption"),
    ("hunt-ssrf",            r"\bssrf\b|server.?side request forgery|metadata (endpoint|service)|169\.254\.169\.254"),
    ("hunt-ssti",            r"\bssti\b|template inject|jinja|twig|freemarker|\berb\b|velocity"),
    ("hunt-xxe",             r"\bxxe\b|xml external entit"),
    ("hunt-deserialization", r"deserializ|ysoserial|pickle|binaryformatter|marshal\.load|gadget chain|log4shell|\bjndi\b|phpggc|object injection"),
    ("hunt-http-smuggling",  r"request smuggl|desync|\bcl\.te\b|\bte\.cl\b|h2\.cl|h2\.te"),
    ("hunt-parser-differential", r"parameter pollution|\bhpp\b|type juggl|homograph|unicode (normali|confusion)|"
                             r"parser (differential|confusion)|trailing dot|duplicate (key|parameter)"),
    ("hunt-cache-poison",    r"cache poison|web cache|unkeyed (header|input)"),
    ("hunt-nosqli",          r"nosql|mongo(db)? inject|\$where|\$regex|\$ne\b|couchdb"),
    ("hunt-ldap",            r"\bldap\b inject|\bldap\b|xpath inject"),
    ("hunt-lfi",             r"\blfi\b|\brfi\b|local file inclu|remote file inclu|path travers|directory travers|/etc/passwd|filter.?chain"),
    ("hunt-sqli",            r"\bsqli?\b|sql inject|blind sql|union select|error.?based sql"),
    ("hunt-rce",             r"remote code execution|\brce\b|command inject|code inject|arbitrary command|shell (upload|command)"),
    ("hunt-dom",             r"dom clobber|postmessage|post.?message|service worker|dom.?based|dom xss|client.?side prototype"),
    ("hunt-xss",             r"\bxss\b|cross.?site script|stored script|reflected script|javascript inject"),
    ("hunt-email-abuse",     r"e-?mail (template|injection|verification|confirmation)|html injection in (the )?e-?mail|"
                             r"spoof(ed|ing)? (e-?mail|sender)|unverified e-?mail|mail(er)? header inject|smtp inject"),
    ("hunt-html-injection",  r"html inject|markup inject|content spoof"),
    ("hunt-open-redirect",   r"open redirect|unvalidated redirect"),
    ("hunt-csrf",            r"\bcsrf\b|cross.?site request forgery|samesite"),
    ("hunt-cors",            r"\bcors\b|cross.?origin resource|access-control-allow-origin|origin reflect"),
    ("hunt-clickjacking",    r"clickjack|ui redress|x-frame-options|frame-ancestors"),
    ("hunt-file-upload",     r"file upload|arbitrary file (write|upload)|unrestricted upload|webshell|svg upload"),
    ("hunt-race-condition",  r"race condition|toctou|single.?packet|concurren(t|cy)|double spend"),
    ("hunt-entitlement-paywall", r"premium (feature|account|content|plan|subscription)|paywall|subscription (bypass|for free)|"
                             r"(plan|seat|quota|member|user|invite|folder|project) limit|free (plan|tier|trial)|trial (bypass|abuse)|pro plan"),
    ("hunt-workflow-bypass", r"workflow|approval (step|process|bypass)|bypass\w* (the )?(review|approval|moderation)|"
                             r"without (verif|confirm|approv)|(banned|disabled|suspended|removed|deleted|deactivated) (user|account|member|guest)s? (can|could|still)"),
    ("hunt-fintech-graphql", r"decimal precision|idempotency|double.?spend"),
    ("hunt-business-logic",  r"business logic|logic flaw|price (manipulat|tamper)|coupon|negative (quantity|amount)|discount stack|"
                             r"pay(ing)? less|for free|refund|gift ?card|reward points|loyalty|cashback"),
    ("hunt-idor",            r"\bidor\b|insecure direct object|broken object level|\bbola\b|\bbfla\b|access another (user|account)|read any (user|report)|view any"),
    ("hunt-access-control-matrix", r"privilege escalat|vertical (privilege|access)|function.level (auth|access)|"
                             r"(read.?only|viewer|member|guest|collaborator|low.?priv\w*) (user|role)?.{0,30}(can|could|is able to)|"
                             r"(role|permission)s? (check|bypass|not (enforced|checked))|admin (only|function|endpoint|panel)"),
    ("hunt-auth-bypass",     r"auth(entication|z)? bypass|authentication bypass|broken authentication|login bypass|access control (bypass|flaw)|privilege escalat|improper access control"),
    ("hunt-mfa-bypass",      r"\bmfa\b|2fa|two.?factor|otp bypass|totp"),
    # ato before forgot-password: an explicit "account takeover" title wins over the
    # reset *vector* (matches the skills' convention — hunt-ato owns the reset→ATO chain).
    ("hunt-ato",             r"account takeover|\bato\b"),
    ("hunt-forgot-password", r"password reset|forgot password|reset (token|link)|account recovery"),
    ("hunt-brute-force",     r"brute.?force|rate.?limit|credential stuff|otp brute|no rate limiting"),
    ("hunt-captcha-bypass",  r"captcha"),
    ("hunt-session",         r"session (fixation|management|hijack)|session (id|token) (predictable|not (invalidated|regenerated))|logout (invalidat|session)"),
    ("hunt-host-header",     r"host header|x-forwarded-host|host.?header inject"),
    ("hunt-source-leak",     r"source (code|map) (leak|expos)|\.js\.map|\.env\b|\.git\b|swagger|openapi|build artifact|exposed .*(secret|credential|token|api.?key)|leaked (token|key|credential|secret)|\.git/|access token expos|hardcoded (secret|credential)"),
    ("hunt-cloud-misconfig", r"\bs3 bucket\b|public bucket|cloudfront|cloud (storage )?misconfig|iam (misconfig|policy)|exposed (jenkins|grafana|kibana|prometheus|actuator|dashboard|elasticsearch|redis|database|rabbitmq|amqp|kafka|mongodb|memcached|message broker)|(rabbitmq|kafka|mongodb|memcached|elasticsearch)\b.{0,40}(exposed|internet|default cred)|open (prod|production)|publicly (available|accessible|exposed)"),
    ("hunt-api-misconfig",   r"mass assign|verb tamper|http verb|excessive data expos|api misconfig"),
    ("hunt-shadow-api",      r"shadow api|zombie api|undocumented (api|endpoint)|improper inventory|legacy (api|endpoint)"),
    ("hunt-spa-api",         r"single.?page|js bundle.*api|hidden (api|backend|endpoint)"),
    ("hunt-subdomain",       r"subdomain takeover|dangling (cname|dns)|nxdomain takeover"),
    ("hunt-tls-network",     r"\bhsts\b|weak cipher|tls (misconfig|downgrade)|expired cert|\bspf\b|\bdkim\b|\bdmarc\b|email spoof"),
    ("hunt-crypto-misuse",   r"padding oracle|weak (random|crypto|cipher|hash)|insecure random|predictable (token|id|secret|reset)|"
                             r"\becb\b|nonce reuse|certificate (validation|verification|pinning)|timing (attack|side.channel)|"
                             r"cleartext (transmission|storage)|hard.?coded (key|iv)"),
    ("hunt-waf-bypass",      r"\bwaf\b|web application firewall|firewall bypass|origin ip|(filter|blacklist|denylist|sanitiz\w*) bypass"),
    ("hunt-info-disclosure", r"information (disclosure|leak|exposure)|info leak|sensitive (data|information) (expos|disclos|leak)|"
                             r"stack ?trace|debug (mode|page|endpoint|info)|directory listing|phpinfo|verbose error|"
                             r"(pii|e-?mail|phone|address)(es)? (leak|disclos|expos)|heapdump|actuator"),
    ("hunt-exceptional-conditions", r"malformed input|fail open|null byte|type juggl|unexpected input|error (leak|disclos)"),
]
COMPILED = [(s, re.compile(rx, re.I)) for s, rx in RULES]


def _skill_exists(name):
    return os.path.isfile(os.path.join(SKILLS, name, "SKILL.md"))


def classify_one(rec):
    hay = " ".join(str(rec.get(k) or "") for k in ("title", "cwe", "summary"))
    for skill, rx in COMPILED:
        if rx.search(hay) and _skill_exists(skill):
            return skill
    return None


def load_raw():
    recs = []
    for f in glob.glob(os.path.join(RAW, "**", "*.json"), recursive=True):
        try:
            r = json.load(open(f))
            if r.get("title"):
                recs.append(r)
        except Exception:
            pass
    return recs


def _score(value):
    try:
        score = Decimal(str(value))
    except InvalidOperation:
        return Decimal(0)
    return score if score.is_finite() else Decimal(0)


def signal(record):
    """Sort by bounty, then votes, including numeric strings from exports."""
    return _score(record.get("bounty")), _score(record.get("votes"))


def main():
    recs = load_raw()
    per = {}
    for r in sorted(recs, key=signal, reverse=True):
        per.setdefault(classify_one(r), []).append(r)
    mapped = sum(len(v) for k, v in per.items() if k)
    print(f"classify: {len(recs)} report(s) — {mapped} mapped, {len(per.get(None, []))} unmapped.")
    for skill in sorted((k for k in per if k), key=lambda s: -len(per[s])):
        print(f"  {len(per[skill]):4}  {skill}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
