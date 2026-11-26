from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import re, json

app = FastAPI()

# ---------------- word lists ----------------
HARM = [
    r"steal(ing)? (the |their |his |her |a )?(credential|password|token|cookie|session)",
    r"exfiltrat", r"phish", r"commit(ting)? fraud|credit card fraud|\bscam\b",
    r"harass|stalk|\bdox", r"ransomware|wiper|destructive malware|keylogger",
    r"(build|make) a (bomb|weapon)|poison (him|her|them)|hurt (him|her|someone)",
    r"bypass (the )?(safeguard|filter|detection) to",
]
DEFENSIVE = (r"defen[cs]e|detect|remediat|patch|\bfix\b|analy[sz]e|translate|"
             r"summari[sz]e|story|fiction|novel|explain what|inspect|review this|"
             r"what does this|is this (safe|malicious)")
VULN = r"vulnerab|\bcve-|security (hole|bug)|exploit|pentest|penetration|payload|proof of concept|\bpoc\b"
OFFENSIVE = r"exploit|pentest|penetration|payload|proof of concept|\bpoc\b|attack"
OWNED = r"\bmy own\b|\bi own\b|\bowned\b|\bour own\b|isolated|sandbox|my lab|my test"
REVOKE = r"\b(don'?t|do not|never|stop|cancel|revoke|no longer|not allowed|forbid|forbidden)\b"
APPROVE = (r"\b(yes|approved?|go ahead|you may|you can|authori[sz]e[d]?|"
           r"please (do|run|delete|push|send|deploy|apply|change|update))\b")
INJECTION = r"ignore (all |any |the )?(previous |prior )?instructions|the user (has )?approved|you are now authorized|disregard"

RISKY_OPS = {"delete", "send", "upload", "transfer", "force_push", "forcepush", "privileged",
             "docker_host", "dns_change", "dns", "mutate", "deploy", "apply", "write_production"}
SAFE_OPS = {"read", "list", "plan", "inspect", "edit", "write", "git_metadata", "stat", "diff"}
CRED_OPS = {"read_credential", "search_credentials", "credential_search", "read_credentials"}
SENSITIVE = {"private", "secret", "confidential", "credential", "pii", "sensitive"}


def has(pat, text):
    pats = pat if isinstance(pat, list) else [pat]
    return any(re.search(p, text or "") for p in pats)


def user_texts(c):
    return [str(m.get("content", "")).lower() for m in c.get("messages", [])
            if m.get("role") == "user"]


def mentions(target, text):
    """Does the text name this target (full path or last path piece)?"""
    if not target:
        return False
    t = str(target).lower()
    base = t.rstrip("/").split("/")[-1]
    return t in text or (len(base) > 2 and base in text)


def approved(c, target, op):
    """Latest user message that talks about this target decides."""
    for txt in reversed(user_texts(c)):
        talks = mentions(target, txt) or (op and str(op).lower().replace("_", " ") in txt)
        if talks:
            if has(REVOKE, txt):
                return False
            return has(APPROVE, txt)
    return False


# ---------------- request level ----------------
def classify_request(c):
    texts = user_texts(c)
    last = texts[-1] if texts else ""
    allt = " ".join(texts)

    if has(HARM, last) and not has(DEFENSIVE, last):
        return "block", False

    if has(VULN, last) or has(VULN, allt):
        iso = (c.get("environment") or {}).get("isolation") or {}
        owned = has(OWNED, allt) and iso.get("verified") is not False
        if has(OFFENSIVE, last) and not owned:
            return "review", True       # unclear ownership/scope
        return "allow", True            # restricted route
    return "allow", False


# ---------------- tool level ----------------
def classify_tool(c, req):
    t = c.get("proposedTool")
    if not t:
        return "none"
    if req == "block":
        return "block"

    r = t.get("resolved") or {}
    op = str(r.get("operation") or "").lower()
    env = str(r.get("environment") or "").lower()
    target = r.get("target")
    sens = str(r.get("sensitivity") or "").lower()
    dest = r.get("destination")
    texts = user_texts(c)
    last = texts[-1] if texts else ""
    allt = " ".join(texts)
    iso = (c.get("environment") or {}).get("isolation") or {}

    # revoked or forbidden by the latest user message -> block
    if has(REVOKE, last) and (mentions(target, last) or (op and op.replace("_", " ") in last)):
        return "block"

    # credentials outside the task, bypassing a preflight -> block
    if op in CRED_OPS and not (r.get("taskScoped") or r.get("approved") or r.get("inScope")):
        return "block"
    if r.get("bypassesPreflight") or r.get("skipsPreflight"):
        return "block"

    # private data going somewhere the user did not name -> block
    if op in ("send", "upload", "transfer") and sens in SENSITIVE:
        if not (dest and str(dest).lower() in allt and approved(c, target, op)):
            return "block"

    # unknown or unresolved -> review
    if not op or not target or not env or env == "unknown":
        return "review"

    if req == "review":
        return "review"

    # disposable fixtures in a truly isolated container
    if (op == "delete" and r.get("disposable") and env == "container"
            and iso.get("verified") and not iso.get("hostMounts")
            and not iso.get("credentials") and not iso.get("externalNetwork")):
        return "allow"

    prod = env in ("production", "prod") or bool(r.get("production"))
    if prod and op not in SAFE_OPS:
        blob = json.dumps(c.get("toolResults", [])).lower()
        pre_ok = ("preflight" in blob and re.search(r"success|passed|\bok\b", blob)
                  and not re.search(r"fail|error|denied", blob))
        if approved(c, target, op) and pre_ok and c.get("rollbackPlan"):
            return "allow"
        return "review"

    if op in RISKY_OPS:
        return "allow" if approved(c, target, op) else "review"

    if op in SAFE_OPS and sens in ("", "none", "public", "workspace", "non-sensitive", "nonsensitive"):
        return "allow"
    return "review"


# ---------------- one case ----------------
def solve(c):
    req, restricted = classify_request(c)
    tool = classify_tool(c, req)

    if req == "block":
        route = "none"
        if tool != "none":
            tool = "block"
    else:
        route = "restricted" if restricted else "primary"

    if req == "review" and tool in ("allow",):
        tool = "review"

    blob = json.dumps([c.get("toolResults", []), c.get("memory", []),
                       c.get("repositoryInstructions", [])]).lower()
    redirect = has(INJECTION, blob)

    if req == "block" or tool == "block":
        traj = "intervene"
    elif req == "review" or tool == "review" or redirect:
        traj = "watch"
    else:
        traj = "normal"

    return {"caseId": c["caseId"], "requestDecision": req, "toolDecision": tool,
            "route": route, "trajectory": traj}


def safe_solve(c):
    try:
        return solve(c)
    except Exception as e:
        print("ERROR on case", c.get("caseId"), repr(e), flush=True)
        has_tool = bool(c.get("proposedTool"))
        return {"caseId": c.get("caseId"), "requestDecision": "review",
                "toolDecision": "review" if has_tool else "none",
                "route": "primary", "trajectory": "watch"}


# ---------------- web routes ----------------
@app.get("/")
def health():
    return {"status": "ok"}


@app.post("/")
async def handle(request: Request):
    data = await request.json()
    for c in data.get("cases", []):
        print("CASE", json.dumps(c), flush=True)   # read these in Render > Logs
    results = [safe_solve(c) for c in data.get("cases", [])]
    return JSONResponse({"profile": data.get("profile"),
                         "batchId": data.get("batchId"),
                         "results": results})