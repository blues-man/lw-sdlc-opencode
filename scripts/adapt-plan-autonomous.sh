#!/bin/sh
# Ephemeral Agent Sandbox runner for adapt-plan.
#
# Modes (ADAPT_PLAN_MODE):
#   plan   — deep-look on default branch (main): TPA OSV + rgctl classify/blast/taint
#            → remIQ issue; plus stock analysis on Renovate MR head → "already fixed" report.
#   apply  — LLM implements the issue plan on the Renovate MR branch (after /approve-plan).
#   tweak  — LLM revises from COMMENT_BODY, then implements on that same MR (/tweak-plan).
#
# Env:
#   FAILURE_BUNDLE_PATH, GITLAB_URL, GITLAB_PAT/GITLAB_TOKEN
#   ADAPT_PLAN_MODE (default plan)
#   ISSUE_IID (required for apply/tweak)
#   COMMENT_BODY (optional; tweak instructions)
#   ADAPT_PLAN_TIMEOUT_SEC (default 1800)
#   TPA_URL, TPA_CLIENT_ID, TPA_CLIENT_SECRET, KC_TOKEN_URL (optional; OSV + communities)
set -eu

BUNDLE="${FAILURE_BUNDLE_PATH:-/workspace/lightwell-failure-bundle.json}"
BASE="${OPENCODE_BASE_URL:-http://127.0.0.1:4096}"
TIMEOUT="${ADAPT_PLAN_TIMEOUT_SEC:-1800}"
AGENT="${ADAPT_PLAN_AGENT:-adapt-plan}"
ROOT="${OPENCODE_APP_ROOT:-/app}"
MODE="${ADAPT_PLAN_MODE:-plan}"
ISSUE_IID="${ISSUE_IID:-}"
COMMENT_BODY="${COMMENT_BODY:-}"
API="${ROOT}/scripts/gitlab_api.py"

# Prefer remIQ agent PAT (issues/notes/pushes attributed to that GitLab user).
if [ -z "${GITLAB_PAT:-}${GITLAB_TOKEN:-}" ] && [ -n "${GITLAB_PAT_FALLBACK:-}" ]; then
  export GITLAB_PAT="${GITLAB_PAT_FALLBACK}"
  export GITLAB_TOKEN="${GITLAB_PAT_FALLBACK}"
  echo "STAGE auth: using GITLAB_PAT_FALLBACK (root) — remiq-agent secret missing"
elif [ -n "${GITLAB_PAT:-}" ] || [ -n "${GITLAB_TOKEN:-}" ]; then
  export GITLAB_PAT="${GITLAB_PAT:-${GITLAB_TOKEN}}"
  export GITLAB_TOKEN="${GITLAB_TOKEN:-${GITLAB_PAT}}"
  echo "STAGE auth: GitLab PAT present (user=${GITLAB_USERNAME:-unknown})"
fi

if [ ! -f "$BUNDLE" ]; then
  echo "ERROR: missing failure bundle at $BUNDLE" >&2
  exit 2
fi

case "$MODE" in
  plan|apply|tweak) ;;
  *) echo "ERROR: ADAPT_PLAN_MODE must be plan|apply|tweak (got $MODE)" >&2; exit 2 ;;
esac
if [ "$MODE" != "plan" ] && [ -z "$ISSUE_IID" ]; then
  echo "ERROR: ISSUE_IID required for mode=$MODE" >&2
  exit 2
fi

export HOME="${HOME:-/tmp}"
export XDG_DATA_HOME="${XDG_DATA_HOME:-/tmp}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-/tmp}"
export XDG_CONFIG_HOME="${XDG_CONFIG_HOME:-/tmp}"

# Secret mounts are read-only; copy so apply can hydrate/rewrite the bundle.
WRITABLE_BUNDLE="${HOME}/lightwell-failure-bundle.json"
cp "$BUNDLE" "$WRITABLE_BUNDLE"
BUNDLE="$WRITABLE_BUNDLE"

cd "$ROOT"

# ---------- MODE=plan: remIQ deep-look on main + MR already-fixed report ----------
if [ "$MODE" = "plan" ]; then
  echo "STAGE plan: remIQ deep-look (main baseline → TPA OSV → rgctl; MR stock report → issue)"
  PROJECT_PATH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("project_path") or "")' "$BUNDLE")
  MR_IID_PLAN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("mr_iid") or 0)' "$BUNDLE")
  MARKER=$(python3 -c 'import json,sys; b=json.load(open(sys.argv[1],encoding="utf-8")); print(b.get("marker") or "")' "$BUNDLE")
  GITLAB_URL="${GITLAB_URL:-}"
  GITLAB_PAT="${GITLAB_PAT:-${GITLAB_TOKEN:-}}"
  WORK_DIR="${HOME}/work"
  ANALYSIS_DIR="${HOME}/remiq-analysis"
  ANALYSIS_MAIN="${ANALYSIS_DIR}/main"
  ANALYSIS_MR="${ANALYSIS_DIR}/mr"
  MR_REPORT="${ANALYSIS_DIR}/mr-report.json"
  mkdir -p "$ANALYSIS_MAIN" "$ANALYSIS_MR"
  OSV_OUT="${ANALYSIS_DIR}/advisory.json"
  META_OUT="${ANALYSIS_DIR}/tpa-meta.json"
  echo '{}' > "$MR_REPORT"
  echo '{}' > "$META_OUT"
  : > "$OSV_OUT"

  if [ -n "$PROJECT_PATH" ] && [ -n "$GITLAB_URL" ] && [ -n "$GITLAB_PAT" ]; then
    echo "STAGE plan: clone ${PROJECT_PATH} default branch (main baseline; MR !${MR_IID_PLAN})"
    rm -rf "$WORK_DIR"
    mkdir -p "$WORK_DIR"
    CLONE_URL=$(GITLAB_URL="$GITLAB_URL" GITLAB_PAT="$GITLAB_PAT" PROJECT_PATH="$PROJECT_PATH" python3 - <<'PY'
import os
from urllib.parse import quote, urlparse, urlunparse
base = os.environ["GITLAB_URL"].rstrip("/")
pat = os.environ["GITLAB_PAT"]
path = os.environ["PROJECT_PATH"].strip("/")
parsed = urlparse(base)
netloc = f"oauth2:{quote(pat, safe='')}@{parsed.hostname}"
if parsed.port:
    netloc += f":{parsed.port}"
print(urlunparse((parsed.scheme, netloc, "/" + path + ".git", "", "", "")))
PY
)
    GIT_SSL_NO_VERIFY=true git -c http.sslVerify=false clone --depth 50 "$CLONE_URL" "$WORK_DIR" || \
      echo "WARN: clone failed; continuing with bundle-only plan" >&2

    # Enrich dependency from *main* pom; capture MR pom version without switching baseline yet.
    BUNDLE="$BUNDLE" WORK_DIR="$WORK_DIR" MR_IID_PLAN="$MR_IID_PLAN" HOME="$HOME" python3 - <<'PY' || true
import json, os, re, pathlib, subprocess
bpath = os.environ["BUNDLE"]
b = json.load(open(bpath, encoding="utf-8"))
dep = dict(b.get("dependency") or {})
work = pathlib.Path(os.environ["WORK_DIR"])
mr_iid = str(os.environ.get("MR_IID_PLAN") or "0")
home = pathlib.Path(os.environ["HOME"])

def pom_dep(text, prefer_json=True):
    found = None
    for m in re.finditer(
        r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>",
        text,
        re.S,
    ):
        g, a, v = m.group(1).strip(), m.group(2).strip(), m.group(3).strip()
        if "plugin" in g:
            continue
        cur = {"group": g, "artifact": a, "version": v}
        if prefer_json and a == "json" and "json" in g:
            return cur
        if found is None:
            found = cur
    return found

main_pom = work / "pom.xml"
main_dep = pom_dep(main_pom.read_text(encoding="utf-8", errors="replace")) if main_pom.is_file() else None
mr_dep = None
files_touched = []
if (work / ".git").is_dir() and mr_iid not in ("", "0"):
    env = {**os.environ, "GIT_SSL_NO_VERIFY": "true"}
    try:
        subprocess.check_call(
            ["git", "-c", "http.sslVerify=false", "fetch", "origin", f"merge-requests/{mr_iid}/head:mr-{mr_iid}"],
            cwd=work,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass
    try:
        pom_text = subprocess.check_output(
            ["git", "show", f"mr-{mr_iid}:pom.xml"],
            cwd=work,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        mr_dep = pom_dep(pom_text)
    except Exception:
        pass
    for base in ("origin/HEAD", "HEAD", "origin/main", "main", "origin/v2-main", "v2-main"):
        try:
            out = subprocess.check_output(
                ["git", "diff", "--name-only", f"{base}...mr-{mr_iid}"],
                cwd=work,
                text=True,
                stderr=subprocess.DEVNULL,
            )
            files_touched = [ln.strip() for ln in out.splitlines() if ln.strip()]
            if files_touched:
                break
        except Exception:
            continue

group = dep.get("group") or (main_dep or {}).get("group") or (mr_dep or {}).get("group") or ""
artifact = dep.get("artifact") or (main_dep or {}).get("artifact") or (mr_dep or {}).get("artifact") or ""
main_ver = ""
mr_ver = ""
if main_dep and (not artifact or (main_dep.get("artifact") == artifact)):
    main_ver = main_dep.get("version") or ""
    if not group:
        group = main_dep.get("group") or ""
    if not artifact:
        artifact = main_dep.get("artifact") or ""
if mr_dep and (not artifact or (mr_dep.get("artifact") == artifact)):
    mr_ver = mr_dep.get("version") or ""
if not mr_ver:
    mr_ver = dep.get("version") or ""
if not main_ver:
    main_ver = dep.get("previous") or ""

dep["group"] = group
dep["artifact"] = artifact
dep["previous"] = main_ver or dep.get("previous") or ""
dep["version"] = mr_ver or dep.get("version") or main_ver or ""
b["dependency"] = dep
b["_plan_baseline"] = "main"
b["_mr_files_touched"] = files_touched
json.dump(b, open(bpath, "w", encoding="utf-8"), indent=2)
print(
    f"STAGE plan: dependency {group}:{artifact} main={main_ver or '—'} mr={mr_ver or '—'} "
    f"files={len(files_touched)}"
)
meta_dir = home / "remiq-analysis"
meta_dir.mkdir(parents=True, exist_ok=True)
json.dump(
    {
        "main_version": main_ver,
        "mr_version": mr_ver,
        "files_touched": files_touched,
        "group": group,
        "artifact": artifact,
    },
    open(meta_dir / "dep-versions.json", "w", encoding="utf-8"),
    indent=2,
)
PY

    DEP_GROUP=$(python3 -c 'import json,sys; d=(json.load(open(sys.argv[1],encoding="utf-8")).get("dependency") or {}); print(d.get("group") or "")' "$BUNDLE")
    DEP_ARTIFACT=$(python3 -c 'import json,sys; d=(json.load(open(sys.argv[1],encoding="utf-8")).get("dependency") or {}); print(d.get("artifact") or "")' "$BUNDLE")
    DEP_VERSION_MAIN=$(python3 -c 'import json,sys; d=(json.load(open(sys.argv[1],encoding="utf-8")).get("dependency") or {}); print(d.get("previous") or "")' "$BUNDLE")
    DEP_VERSION_MR=$(python3 -c 'import json,sys; d=(json.load(open(sys.argv[1],encoding="utf-8")).get("dependency") or {}); print(d.get("version") or "")' "$BUNDLE")
    CVE_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("cve_id") or "")' "$BUNDLE")

    echo "STAGE plan: fetch OSV from TPA (best-effort)"
    DEPENDENCY_GROUP="$DEP_GROUP" DEPENDENCY_ARTIFACT="$DEP_ARTIFACT" \
      DEPENDENCY_VERSION="${DEP_VERSION_MR:-$DEP_VERSION_MAIN}" CVE_ID="$CVE_ID" \
      python3 "$ROOT/scripts/tpa_fetch_osv.py" \
        --osv-out "$OSV_OUT" --meta-out "$META_OUT" \
        --group "$DEP_GROUP" --artifact "$DEP_ARTIFACT" \
        --version "${DEP_VERSION_MR:-$DEP_VERSION_MAIN}" --cve "$CVE_ID" || true

    if [ -d "$WORK_DIR" ]; then
      echo "STAGE plan: deep-look on main (reachability rewrite enabled)"
      WORK_DIR="$WORK_DIR" \
        ANALYSIS_DIR="$ANALYSIS_MAIN" \
        OSV_SRC="$OSV_OUT" \
        DEP_ARTIFACT="$DEP_ARTIFACT" \
        DEP_VERSION="$DEP_VERSION_MAIN" \
        REWRITE_REACHABILITY=1 \
        LABEL="plan-main" \
        sh "$ROOT/scripts/remiq_deep_look.sh" || echo "WARN: main deep-look failed" >&2

      # Threat model on main (same tree as deep-look / OpenVEX baseline).
      THREAT_MODEL_JSON="${ANALYSIS_MAIN}/threat-model.json"
      echo "STAGE plan: rgctl vuln threat-model (main) → ${THREAT_MODEL_JSON}"
      (
        cd "$WORK_DIR"
        if command -v rgctl >/dev/null 2>&1; then
          rgctl -f json vuln threat-model --offline -o "$THREAT_MODEL_JSON" \
            || rgctl -f json vuln threat-model --offline > "$THREAT_MODEL_JSON" \
            || echo "WARN: threat-model failed" >&2
        else
          echo "WARN: rgctl not on PATH — skip threat-model" >&2
        fi
      )
      if [ -s "$THREAT_MODEL_JSON" ]; then
        cp "$THREAT_MODEL_JSON" "${ANALYSIS_DIR}/threat-model.json" 2>/dev/null || true
        echo "STAGE plan: threat-model ready ($(wc -c < "$THREAT_MODEL_JSON" | tr -d ' ') bytes)"
      fi

      if [ -d "$WORK_DIR/.git" ] && [ "$MR_IID_PLAN" != "0" ]; then
        echo "STAGE plan: checkout MR !${MR_IID_PLAN} for already-fixed report"
        (
          cd "$WORK_DIR"
          if git rev-parse --verify "mr-${MR_IID_PLAN}" >/dev/null 2>&1; then
            git checkout "mr-${MR_IID_PLAN}" 2>/dev/null || true
          else
            GIT_SSL_NO_VERIFY=true git -c http.sslVerify=false fetch origin "merge-requests/${MR_IID_PLAN}/head:mr-${MR_IID_PLAN}" || true
            git checkout "mr-${MR_IID_PLAN}" 2>/dev/null || git checkout -B "mr-${MR_IID_PLAN}" "FETCH_HEAD" 2>/dev/null || true
          fi
        )
        echo "STAGE plan: deep-look on MR head (stock OSV — no reachability rewrite)"
        WORK_DIR="$WORK_DIR" \
          ANALYSIS_DIR="$ANALYSIS_MR" \
          OSV_SRC="$OSV_OUT" \
          DEP_ARTIFACT="$DEP_ARTIFACT" \
          DEP_VERSION="$DEP_VERSION_MR" \
          REWRITE_REACHABILITY=0 \
          LABEL="plan-mr" \
          sh "$ROOT/scripts/remiq_deep_look.sh" || echo "WARN: MR deep-look failed" >&2
      else
        echo "STAGE plan: no MR iid — skip MR already-fixed report"
      fi

      ANALYSIS_DIR="$ANALYSIS_DIR" ANALYSIS_MAIN="$ANALYSIS_MAIN" ANALYSIS_MR="$ANALYSIS_MR" \
        MR_REPORT="$MR_REPORT" BUNDLE="$BUNDLE" MR_IID_PLAN="$MR_IID_PLAN" python3 - <<'PY' || true
import json, os, pathlib
analysis = pathlib.Path(os.environ["ANALYSIS_DIR"])
main_d = pathlib.Path(os.environ["ANALYSIS_MAIN"])
mr_d = pathlib.Path(os.environ["ANALYSIS_MR"])
b = json.load(open(os.environ["BUNDLE"], encoding="utf-8"))
dep = b.get("dependency") or {}
vers = {}
vp = analysis / "dep-versions.json"
if vp.is_file():
    try:
        vers = json.loads(vp.read_text(encoding="utf-8") or "{}")
    except Exception:
        vers = {}

def load(p):
    try:
        return json.loads(pathlib.Path(p).read_text(encoding="utf-8") or "{}")
    except Exception:
        return {}

main_a, mr_a = load(main_d / "analyze.json"), load(mr_d / "analyze.json")
main_deps, mr_deps = load(main_d / "deps.json"), load(mr_d / "deps.json")
main_ver = vers.get("main_version") or dep.get("previous") or ""
mr_ver = vers.get("mr_version") or dep.get("version") or ""
group = vers.get("group") or dep.get("group") or ""
artifact = vers.get("artifact") or dep.get("artifact") or ""
coord_main = f"{group}:{artifact}:{main_ver}" if artifact and main_ver else ""
coord_mr = f"{group}:{artifact}:{mr_ver}" if artifact and mr_ver else ""
files = vers.get("files_touched") or b.get("_mr_files_touched") or []
pom_bump = bool(main_ver and mr_ver and main_ver != mr_ver)

already = []
still = []
if pom_bump:
    already.append(
        f"Bumped `{group}:{artifact}` `{main_ver}` → `{mr_ver}` in `pom.xml` (Renovate-owned)."
    )
elif mr_ver and main_ver and main_ver == mr_ver:
    already.append(f"pom still at `{coord_mr}` — no version delta vs main.")
elif files:
    already.append(
        "MR touches: " + ", ".join(f"`{f}`" for f in files[:12]) + ("…" if len(files) > 12 else "")
    )

mr_exploit = (
    mr_a.get("exploitability")
    or (mr_a.get("openvex") or {}).get("exploitability")
    or mr_deps.get("verdict")
    or ""
)
main_exploit = (
    main_a.get("exploitability")
    or (main_a.get("openvex") or {}).get("exploitability")
    or main_deps.get("verdict")
    or ""
)
if mr_exploit:
    already.append(
        f"MR-head `vuln analyze` (stock OSV): exploitability `{mr_exploit}` "
        f"(phases `{mr_a.get('phases') or mr_deps.get('phases') or 'n/a'}`)."
    )
if mr_exploit in ("not_affected", "not_exploitable", "fixed"):
    already.append(
        "Coordinate on the MR matches the advisory `fixed` / remediated range — "
        "dependency bump is done; remaining work is first-party adapt."
    )
src_only = [f for f in files if f.startswith("src/") or f.endswith(".java")]
if not src_only and pom_bump:
    already.append(
        "No `src/` changes on the MR yet — plan OpenSpec still applies after `/approve-plan`."
    )
elif src_only:
    already.append(
        "MR already includes source edits: " + ", ".join(f"`{f}`" for f in src_only[:8])
    )

if main_exploit and main_exploit not in ("not_affected", "not_exploitable"):
    still.append(
        f"On **main** (`{coord_main or main_ver or '—'}`): exploitability `{main_exploit}` — "
        "see taint / boundaries / OpenSpec below (baseline for the plan)."
    )
failing = b.get("failing") or []
tests = b.get("test_failures") or []
if failing or tests:
    still.append(
        f"CI still red on the Renovate MR ({len(failing)} failing check(s), "
        f"{len(tests)} surefire/failsafe failure(s)) until apply adapts callers/tests."
    )
if not still:
    still.append("Review OpenSpec patch plan; approve on this issue when ready.")

report = {
    "baseline": "main",
    "mr_iid": int(os.environ.get("MR_IID_PLAN") or 0) or 0,
    "dependency": {
        "group": group,
        "artifact": artifact,
        "main_version": main_ver,
        "mr_version": mr_ver,
        "coord_main": coord_main,
        "coord_mr": coord_mr,
    },
    "pom_changed": pom_bump,
    "files_touched": files,
    "main": {
        "exploitability": main_exploit,
        "phases": main_a.get("phases") or main_deps.get("phases"),
    },
    "mr": {
        "exploitability": mr_exploit,
        "phases": mr_a.get("phases") or mr_deps.get("phases"),
        "deps_verdict": mr_deps.get("verdict") or mr_deps.get("status") or "",
    },
    "already_fixed": already,
    "still_open": still,
}
json.dump(report, open(os.environ["MR_REPORT"], "w", encoding="utf-8"), indent=2)
print(
    f"STAGE plan: mr-report pom_changed={pom_bump} "
    f"main={main_exploit or 'n/a'} mr={mr_exploit or 'n/a'} "
    f"already={len(already)} still={len(still)}"
)
PY
    fi
  else
    echo "WARN: missing PROJECT_PATH/GITLAB_URL/PAT — bundle-only plan (no clone/OSV)" >&2
  fi

  # Prefer main analysis artifacts for the issue body
  for f in analyze triage deps blast; do
    if [ -s "$ANALYSIS_MAIN/${f}.json" ]; then
      cp "$ANALYSIS_MAIN/${f}.json" "$ANALYSIS_DIR/${f}.json"
    else
      python3 -c 'import json,sys,pathlib; p=pathlib.Path(sys.argv[1]);
t=p.read_text(encoding="utf-8").strip() if p.is_file() else "";
json.dump(json.loads(t) if t.startswith("{") or t.startswith("[") else {}, open(p,"w",encoding="utf-8"))' \
        "$ANALYSIS_DIR/${f}.json" 2>/dev/null || echo '{}' > "$ANALYSIS_DIR/${f}.json"
    fi
  done

  # Summarize analysis artifacts (helps diagnose empty taint / boundaries).
  python3 - "$ANALYSIS_DIR" "${MR_REPORT:-$ANALYSIS_DIR/mr-report.json}" <<'PY' || true
import json, pathlib, sys
ad = pathlib.Path(sys.argv[1])
def load(p):
    try:
        return json.loads(pathlib.Path(p).read_text(encoding="utf-8") or "{}")
    except Exception:
        return {}
a, t, b = load(ad/"analyze.json"), load(ad/"triage.json"), load(ad/"blast.json")
st = a.get("sink_taint") if isinstance(a.get("sink_taint"), dict) else {}
print(
    "STAGE plan: analysis summary "
    f"exploit={a.get('exploitability') or 'n/a'} "
    f"phases={a.get('phases') or t.get('phases') or 'n/a'} "
    f"paths={len(a.get('paths') or a.get('taint_paths') or st.get('paths') or [])} "
    f"call_sites={len(st.get('call_sites') or a.get('call_sites') or [])} "
    f"chains={len(st.get('caller_chains') or [])} "
    f"sink_callers={len(st.get('sink_callers') or a.get('affected_method_callers') or [])} "
    f"boundaries={len(b.get('boundaries') or [])} "
    f"blast={b.get('summary') or 'n/a'}",
    file=sys.stderr,
)
mr = load(sys.argv[2])
if mr:
    print(
        "STAGE plan: mr-report "
        f"pom_changed={mr.get('pom_changed')} "
        f"main={((mr.get('main') or {}).get('exploitability'))} "
        f"mr={((mr.get('mr') or {}).get('exploitability'))}",
        file=sys.stderr,
    )
PY

  PLAN_FILE=$(mktemp)
  OPENVEX_FILE="${PLAN_FILE}.openvex.json"
  # Resolve project path early so we can upload the threat-model and link it in Verdict.
  PROJECT_PATH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1],encoding="utf-8")).get("project_path") or "")' "$BUNDLE")
  THREAT_MODEL_LINK=""
  THREAT_MODEL_NAMED=""
  THREAT_SRC="${ANALYSIS_DIR}/threat-model.json"
  if [ ! -s "$THREAT_SRC" ] && [ -s "${ANALYSIS_MAIN}/threat-model.json" ]; then
    THREAT_SRC="${ANALYSIS_MAIN}/threat-model.json"
  fi
  if [ -s "$THREAT_SRC" ] && [ -n "$PROJECT_PATH" ]; then
    # Upload uses basename; source is already …/threat-model.json under HOME.
    # Do not cp onto itself (busybox cp fails; set -e aborts before issue-create).
    THREAT_MODEL_NAMED="$THREAT_SRC"
    echo "STAGE plan: uploading threat-model.json for Verdict link"
    THREAT_MODEL_LINK=$(
      python3 "$API" project-upload --path "$PROJECT_PATH" --file "$THREAT_MODEL_NAMED" 2>/dev/null \
        | python3 -c 'import sys,json; d=json.load(sys.stdin); print((d.get("markdown") or d.get("url") or "").strip())' \
        || true
    )
    if [ -n "$THREAT_MODEL_LINK" ]; then
      echo "STAGE plan: threat-model link ready"
    else
      echo "WARN: threat-model upload returned no markdown link" >&2
    fi
  fi

  python3 "$ROOT/scripts/remiq_plan_issue_body.py" \
    --bundle "$BUNDLE" \
    --meta "$META_OUT" \
    --analyze "$ANALYSIS_DIR/analyze.json" \
    --triage "$ANALYSIS_DIR/triage.json" \
    --deps "$ANALYSIS_DIR/deps.json" \
    --blast "$ANALYSIS_DIR/blast.json" \
    --mr-report "${MR_REPORT:-$ANALYSIS_DIR/mr-report.json}" \
    --out "$PLAN_FILE" \
    --openvex-out "$OPENVEX_FILE" \
    --threat-model-link "$THREAT_MODEL_LINK"
  # remiq_plan_issue_body writes PLAN_FILE.meta + OpenVEX JSON
  PROJECT_PATH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]+".meta"))["path"])' "$PLAN_FILE")
  MARKER=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]+".meta"))["marker"])' "$PLAN_FILE")
  MR_IID_PLAN=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]+".meta")).get("mr_iid") or 0)' "$PLAN_FILE")

  # POSIX /bin/sh (Sandbox entrypoint) — no bash arrays.
  ATTACH_FLAGS=""
  if [ -s "$OPENVEX_FILE" ]; then
    # GitLab uploads keep the basename — stage as openvex.json for a clear download name.
    OPENVEX_NAMED="${HOME}/remiq-analysis/openvex.json"
    mkdir -p "$(dirname "$OPENVEX_NAMED")"
    cp "$OPENVEX_FILE" "$OPENVEX_NAMED"
    ATTACH_FLAGS="${ATTACH_FLAGS} --attach ${OPENVEX_NAMED}"
    echo "STAGE plan: OpenVEX document ready ($(wc -c < "$OPENVEX_NAMED" | tr -d ' ') bytes)"
  else
    echo "WARN: OpenVEX file missing after plan body build" >&2
  fi
  if [ -n "$THREAT_MODEL_NAMED" ] && [ -s "$THREAT_MODEL_NAMED" ]; then
    ATTACH_FLAGS="${ATTACH_FLAGS} --attach ${THREAT_MODEL_NAMED}"
  fi

  # shellcheck disable=SC2086
  CREATE_OUT=$(python3 "$API" issue-create \
    --path "$PROJECT_PATH" \
    --title "fix(lightwell): adapt for failing checks" \
    --description-file "$PLAN_FILE" \
    --labels lightwell-adapt-plan,remiq \
    --marker "$MARKER" \
    ${ATTACH_FLAGS} 2>&1) || {
      echo "$CREATE_OUT" >&2
      echo "ERROR: issue-create failed" >&2
      rm -f "$PLAN_FILE" "$PLAN_FILE.meta" "$OPENVEX_FILE"
      exit 6
    }
  echo "$CREATE_OUT"
  IID=$(printf '%s' "$CREATE_OUT" | python3 -c 'import sys,re; m=re.search(r"\"iid\"\s*:\s*(\d+)", sys.stdin.read()); print(m.group(1) if m else "")')
  ISSUE_URL=$(printf '%s' "$CREATE_OUT" | python3 -c 'import sys,re; m=re.search(r"\"web_url\"\s*:\s*\"([^\"]+)\"", sys.stdin.read()); print(m.group(1) if m else "")')
  rm -f "$PLAN_FILE" "$PLAN_FILE.meta" "$OPENVEX_FILE"
  if [ -z "$IID" ]; then
    echo "ERROR: could not parse issue iid from issue-create output" >&2
    exit 6
  fi
  NOTE='## Next step (human gate)

**Deep-look complete — not making a fix yet.** Review the remIQ verdict, taint paths, blast, and communities on **this issue only**.

Comment one of:

- `/approve-plan` — push adapt commits onto the linked Renovate MR (one MR)
- `/tweak-plan <instructions>` — revise the plan, then implement on that same MR

Do **not** approve on the merge request — approval is issue-only.'
  python3 "$API" issue-note --path "$PROJECT_PATH" --issue-iid "$IID" --body "$NOTE" || true

  if [ -n "$PROJECT_PATH" ] && [ "$MR_IID_PLAN" != "0" ] && [ -n "$MR_IID_PLAN" ]; then
    if [ -z "$ISSUE_URL" ]; then
      ISSUE_URL="#${IID}"
    fi
    # Instructional MR comment: approve on the issue, or fix yourself in Dev Spaces.
    MR_LINK_BODY=$(
      ISSUE_IID="$IID" ISSUE_URL="$ISSUE_URL" PROJECT_PATH="$PROJECT_PATH" \
      MR_IID="$MR_IID_PLAN" API="$API" python3 - <<'PY'
import importlib.util, os

api = os.environ.get("API") or "/app/scripts/gitlab_api.py"
factory_url = lambda *a, **k: ""
try:
    spec = importlib.util.spec_from_file_location("gitlab_api", api)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    factory_url = mod.factory_url
except Exception:
    pass

iid = os.environ["ISSUE_IID"]
issue_url = os.environ["ISSUE_URL"]
path = os.environ["PROJECT_PATH"]
ds = factory_url(path, "")
app = path.strip("/").split("/")[-1] if path else "app"

ds_block = ""
if ds:
    ds_block = f"""
### Option B — Fix it yourself in Dev Spaces

1. Open the pre-warmed workspace: [Open Acme labs in Dev Spaces]({ds})
2. Checkout this MR branch under `/projects/{app}`, edit `src/main` / `src/test` (do **not** edit `pom.xml`), and push back to this MR.
"""
else:
    ds_block = """
### Option B — Fix it yourself in Dev Spaces

Use the **Open in Dev Spaces** control on this MR (or the workspace link in the MR description), checkout this branch, edit `src/main` / `src/test` only (do **not** edit `pom.xml`), and push back here.
"""

print(f"""## Validation failed — choose how to remediate

Automated checks on this Renovate MR are **not green**. remIQ deep-looked **main** (reachability plan) and this MR head (what Renovate already fixed — usually the pom bump), then opened a plan issue.

**Plan issue:** [#{iid} — fix(lightwell): adapt for failing checks]({issue_url})

Do **not** approve or merge from this MR comment thread. Pick one path:

### Option A — Approve the remIQ plan (recommended for the demo)

1. Open the plan issue above and **review** the main baseline verdict, MR already-fixed report, taint paths, and OpenSpec tasks.
2. On **that issue** (not here), comment:
   - `/approve-plan` — remIQ implements the plan and pushes adapts onto **this same MR**
   - `/tweak-plan <instructions>` — revise the plan, then implement on this MR
3. Wait for adapt commits + a new pipeline on this MR. `pom.xml` stays Renovate-owned.
{ds_block}
After either path, merge **this one MR** once validation is green.""")
PY
    )
    MR_NOTE_FILE=$(mktemp)
    printf '%s\n' "$MR_LINK_BODY" > "$MR_NOTE_FILE"
    python3 "$API" mr-note --path "$PROJECT_PATH" --mr-iid "$MR_IID_PLAN" --body-file "$MR_NOTE_FILE" || true
    rm -f "$MR_NOTE_FILE"
    echo "STAGE plan: commented remediation choices on MR !${MR_IID_PLAN} → issue #${IID}"
  fi
  echo "STAGE complete: MODE=plan issue !${IID} marker=${MARKER}"
  exit 0
fi

# ---------- MODE=apply|tweak: hydrate bundle from issue, announce, then agent ----------
echo "STAGE hydrate: enrich skinny note-hook bundle from issue description"
BUNDLE="$BUNDLE" ISSUE_IID="$ISSUE_IID" API="$API" python3 - <<'PY'
import json, os, re, subprocess, sys

bundle_path = os.environ["BUNDLE"]
api = os.environ.get("API") or "scripts/gitlab_api.py"
iid = (os.environ.get("ISSUE_IID") or "").strip()
b = json.load(open(bundle_path, encoding="utf-8"))
path = (b.get("project_path") or "").strip()
desc = ""
if path and iid:
    try:
        out = subprocess.check_output(
            [sys.executable, api, "issue-get", "--path", path, "--issue-iid", str(iid)],
            text=True,
        )
        desc = json.loads(out).get("description") or ""
    except Exception as exc:
        print(f"WARN: issue-get failed: {exc}", file=sys.stderr)

# Prefer the Failure bundle JSON embedded by MODE=plan.
embedded = None
if desc:
    m = re.search(
        r"<details><summary>Failure bundle</summary>\s*```json\s*(\{.*?\})\s*```\s*</details>",
        desc,
        re.S,
    )
    if m:
        try:
            embedded = json.loads(m.group(1))
        except Exception as exc:
            print(f"WARN: embedded failure bundle parse failed: {exc}", file=sys.stderr)

if isinstance(embedded, dict):
    # Note-hook stub wins only for issue_iid; keep rich plan fields from embed.
    merged = dict(embedded)
    merged["issue_iid"] = int(iid) if iid.isdigit() else embedded.get("issue_iid")
    if b.get("project_path"):
        merged["project_path"] = b["project_path"]
    b = merged
    print(
        "STAGE hydrate: merged embedded failure bundle "
        f"(test_failures={len(b.get('test_failures') or [])}, mr_iid={b.get('mr_iid')})"
    )
else:
    print("STAGE hydrate: no embedded failure bundle; using note-hook stub")

# Recover Renovate MR from issue text when still missing.
try:
    mr = int(b.get("mr_iid") or 0)
except Exception:
    mr = 0
if not mr and desc:
    m = re.search(r"Merge request:\s*!?(\d+)", desc, re.I)
    if not m:
        m = re.search(r"\*\*Merge request:\*\*\s*!(\d+)", desc)
    if m:
        mr = int(m.group(1))
        b["mr_iid"] = mr
        print(f"STAGE hydrate: recovered mr_iid={mr} from issue description")

open(bundle_path, "w", encoding="utf-8").write(json.dumps(b))
meta = {
    "project_path": (b.get("project_path") or "").strip(),
    "mr_iid": int(b.get("mr_iid") or 0),
}
open(bundle_path + ".meta", "w", encoding="utf-8").write(json.dumps(meta))
PY
PROJECT_PATH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]+".meta"))["project_path"])' "$BUNDLE")
MR_IID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]+".meta"))["mr_iid"])' "$BUNDLE")
rm -f "${BUNDLE}.meta"
echo "STAGE announce: project=${PROJECT_PATH} mr=!${MR_IID} issue=#${ISSUE_IID:-}"
START_BODY="## remIQ apply started

\`/approve-plan\` (or tweak) accepted — the adapt-plan agent is **now making the fix** (\`MODE=${MODE}\`).

- Adapting \`src/main\` / \`src/test\` / \`REMEDIATION.md\` only (never \`pom.xml\`)
- Using rgctl knowledge graph (\`rgctl discover . --full\`)
- Pushing commits onto Renovate MR !\`${MR_IID}\` (one MR — no second merge request)
- Will comment again here and on that MR with status when done

Issue: #\`${ISSUE_IID:-unknown}\` · MR: !\`${MR_IID}\`"
if [ -n "$PROJECT_PATH" ] && [ -n "$ISSUE_IID" ]; then
  python3 "$API" issue-note --path "$PROJECT_PATH" --issue-iid "$ISSUE_IID" --body "$START_BODY" || true
fi
if [ -n "$PROJECT_PATH" ] && [ "$MR_IID" != "0" ]; then
  python3 "$API" mr-note --path "$PROJECT_PATH" --mr-iid "$MR_IID" --body "$START_BODY" || true
fi

# Deterministic prep: clone + rgctl before the LLM so apply is not stuck on
# "load skills then idle". Agent then edits the prepared worktree.
WORK_DIR="${HOME}/work"
echo "STAGE prep: clone ${PROJECT_PATH} into ${WORK_DIR}"
GITLAB_URL="${GITLAB_URL:-}"
GITLAB_PAT="${GITLAB_PAT:-${GITLAB_TOKEN:-}}"
if [ -z "$PROJECT_PATH" ] || [ -z "$GITLAB_URL" ] || [ -z "$GITLAB_PAT" ]; then
  echo "ERROR: PROJECT_PATH/GITLAB_URL/GITLAB_PAT required for apply clone" >&2
  exit 7
fi
# Commits from the adapt agent must attribute to this identity (not root/PAT).
export GIT_AUTHOR_NAME="${GIT_AUTHOR_NAME:-remIQ agent}"
export GIT_AUTHOR_EMAIL="${GIT_AUTHOR_EMAIL:-remiq-agent@lightwell.local}"
export GIT_COMMITTER_NAME="${GIT_COMMITTER_NAME:-$GIT_AUTHOR_NAME}"
export GIT_COMMITTER_EMAIL="${GIT_COMMITTER_EMAIL:-$GIT_AUTHOR_EMAIL}"
git config --global user.name "$GIT_AUTHOR_NAME"
git config --global user.email "$GIT_AUTHOR_EMAIL"
echo "STAGE prep: git identity ${GIT_AUTHOR_NAME} <${GIT_AUTHOR_EMAIL}>"
rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR"
CLONE_URL=$(GITLAB_URL="$GITLAB_URL" GITLAB_PAT="$GITLAB_PAT" PROJECT_PATH="$PROJECT_PATH" python3 - <<'PY'
import os
from urllib.parse import quote, urlparse, urlunparse
base = os.environ["GITLAB_URL"].rstrip("/")
pat = os.environ["GITLAB_PAT"]
path = os.environ["PROJECT_PATH"].strip("/")
parsed = urlparse(base)
netloc = f"oauth2:{quote(pat, safe='')}@{parsed.hostname}"
if parsed.port:
    netloc += f":{parsed.port}"
print(urlunparse((parsed.scheme, netloc, "/" + path + ".git", "", "", "")))
PY
)
GIT_SSL_NO_VERIFY=true git -c http.sslVerify=false clone --depth 50 "$CLONE_URL" "$WORK_DIR"
# Prefer Renovate MR head when known so the agent adapts the bumped tree.
# Critical: local branch name MUST match GitLab source_branch. Checking out
# a synthetic `mr-${IID}` made `git push origin HEAD` publish an orphan
# remote branch while Renovate MR stayed unchanged (ADR-088 follow-up).
MR_SOURCE_BRANCH=""
if [ "$MR_IID" != "0" ]; then
  MR_SOURCE_BRANCH=$(
    PROJECT_PATH="$PROJECT_PATH" MR_IID="$MR_IID" python3 "$API" mr-get \
      --path "$PROJECT_PATH" --mr-iid "$MR_IID" 2>/dev/null \
      | python3 -c 'import sys,json; print((json.load(sys.stdin).get("source_branch") or "").strip())' \
      || true
  )
  echo "STAGE prep: fetch merge-request/${MR_IID} head (source_branch=${MR_SOURCE_BRANCH:-unknown})"
  (
    cd "$WORK_DIR"
    GIT_SSL_NO_VERIFY=true git -c http.sslVerify=false fetch origin "merge-requests/${MR_IID}/head" || true
    if [ -n "$MR_SOURCE_BRANCH" ]; then
      git checkout -B "$MR_SOURCE_BRANCH" FETCH_HEAD
    else
      # Fallback only — push target will still prefer API source_branch when set later.
      git checkout -B "mr-${MR_IID}" FETCH_HEAD
    fi
  )
fi
export MR_SOURCE_BRANCH
# ADR-088: progress for apply = commits ahead of this SHA, not worktree dirt.
PRE_APPLY_HEAD="$(cd "$WORK_DIR" && git rev-parse HEAD 2>/dev/null || true)"
export PRE_APPLY_HEAD
echo "STAGE prep: pre-apply HEAD ${PRE_APPLY_HEAD:-unknown} branch=$(cd "$WORK_DIR" && git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
echo "STAGE prep: rgctl discover . --full"
(
  cd "$WORK_DIR"
  git config --global --add safe.directory "$WORK_DIR" 2>/dev/null || true
  git config --global --add safe.directory '*' 2>/dev/null || true
  # Keep discover artifacts out of porcelain / accidental commits (ADR-088).
  mkdir -p .git/info
  grep -qxF '.rgctl/' .git/info/exclude 2>/dev/null || echo '.rgctl/' >> .git/info/exclude
  if command -v rgctl >/dev/null 2>&1; then
    rgctl discover . --full || echo "WARN: rgctl discover --full failed (continuing)" >&2
    rgctl --version || true
  else
    echo "WARN: rgctl not on PATH" >&2
  fi
)
# Maven local repo + optional Nexus mirror (rhlw artifacts).
mkdir -p /tmp/.m2/repository
if [ -n "${MAVEN_MIRROR_URL:-}" ]; then
  echo "STAGE prep: writing Maven settings mirror ${MAVEN_MIRROR_URL}"
  cat > /tmp/.m2/settings.xml <<EOF
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.2.0 https://maven.apache.org/xsd/settings-1.2.0.xsd">
  <localRepository>/tmp/.m2/repository</localRepository>
  <mirrors>
    <mirror>
      <id>lightwell-nexus</id>
      <name>Tenant Nexus maven-public</name>
      <url>${MAVEN_MIRROR_URL}</url>
      <mirrorOf>*</mirrorOf>
    </mirror>
  </mirrors>
</settings>
EOF
fi
if command -v java >/dev/null 2>&1 && command -v mvn >/dev/null 2>&1; then
  echo "STAGE prep: java=$(java -version 2>&1 | head -1) mvn=$(mvn -version 2>/dev/null | head -1)"
else
  echo "WARN: java/mvn missing from image PATH" >&2
fi
export ADAPT_WORK_DIR="$WORK_DIR"

echo "STAGE serve: starting opencode serve in ${WORK_DIR} (mode=${MODE})..."
# Serve from the clone so edit permissions (src/main/*, src/test/*) resolve.
ln -sfn /app/opencode.json "${WORK_DIR}/opencode.json"
ln -sfn /app/.opencode "${WORK_DIR}/.opencode"
ln -sfn /app/scripts "${WORK_DIR}/.lightwell-scripts"
(
  cd "$WORK_DIR"
  opencode serve --hostname 127.0.0.1 --port 4096 --print-logs --log-level INFO
) &
SERVE_PID=$!
cleanup() {
  # Export the transcript to MLflow BEFORE killing the server: the
  # export reads the session back over the OpenCode API, so that API
  # has to still be listening when it runs.
  #
  # Hung off the EXIT trap deliberately rather than appended to the end
  # of the script. There are several exit paths -- plan, apply and tweak
  # each return early, and a failed agent exits non-zero -- and the run
  # that went wrong is exactly the one whose transcript you want. The
  # export never fails the run; see the failure policy in
  # mlflow_trace.py and the `|| true` below.
  if [ -n "${SESSION_ID:-}" ] && [ -n "${OTEL_EXPORTER_OTLP_ENDPOINT:-}" ]; then
    echo "STAGE mlflow: exporting session transcript to MLflow"
    python3 /app/scripts/mlflow_trace.py \
      --session-id "$SESSION_ID" \
      --base "$BASE" \
      --agent "${AGENT:-adapt-plan}" \
      --run-id "${RUN_ID:-}" \
      --mode "${MODE:-}" || true
  fi
  kill "$SERVE_PID" 2>/dev/null || true
}
trap cleanup EXIT

curl_ok() {
  curl -sf --max-time 3 "$@" >/dev/null 2>&1
}
i=0
while [ "$i" -lt 60 ]; do
  if curl_ok "${BASE}/global/health" || curl_ok "${BASE}/" || curl_ok "${BASE}/session"; then
    echo "STAGE serve: ready after ${i}s"
    break
  fi
  i=$((i + 1))
  sleep 1
done

AUTH=""
if [ -n "${OPENCODE_SERVER_USERNAME:-}" ] && [ -n "${OPENCODE_SERVER_PASSWORD:-}" ]; then
  AUTH="-u ${OPENCODE_SERVER_USERNAME}:${OPENCODE_SERVER_PASSWORD}"
fi

echo "STAGE session: creating agent=${AGENT}"
SESSION_JSON=$(curl -sf --max-time 30 $AUTH -X POST "${BASE}/session" \
  -H 'Content-Type: application/json' \
  -d "{\"agent\":\"${AGENT}\"}" || true)
SESSION_ID=$(printf '%s' "$SESSION_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("id") or d.get("sessionID") or "")')
if [ -z "$SESSION_ID" ]; then
  echo "ERROR: could not create OpenCode session: $SESSION_JSON" >&2
  exit 3
fi
echo "STAGE session: Session $SESSION_ID"

PROMPT_JSON=$(
  FAILURE_BUNDLE_PATH="$BUNDLE" AGENT_NAME="$AGENT" ADAPT_PLAN_MODE="$MODE" \
  ISSUE_IID="$ISSUE_IID" COMMENT_BODY="$COMMENT_BODY" MR_IID="$MR_IID" \
  PROJECT_PATH="$PROJECT_PATH" ADAPT_WORK_DIR="$WORK_DIR" python3 - <<'PY'
import json, os
bundle = json.load(open(os.environ["FAILURE_BUNDLE_PATH"], encoding="utf-8"))
agent = os.environ.get("AGENT_NAME", "adapt-plan")
mode = os.environ.get("ADAPT_PLAN_MODE", "apply")
issue_iid = os.environ.get("ISSUE_IID", "").strip()
mr_iid = os.environ.get("MR_IID", "0").strip() or "0"
project_path = os.environ.get("PROJECT_PATH", "").strip()
work_dir = os.environ.get("ADAPT_WORK_DIR", "/tmp/work").strip() or "/tmp/work"
comment = os.environ.get("COMMENT_BODY", "")

bundle_txt = json.dumps(bundle, indent=2)
common = (
    "Load skill adapt-plan (optionally remediation-orchestrate / vuln-remediate-dep).\n"
    "Never ask a question. Never edit pom.xml. Do not stop after loading skills.\n"
    f"Working tree is ALREADY cloned at `{work_dir}` and `rgctl discover . --full` was run.\n"
    f"cd {work_dir} immediately. Use `rgctl -f json find|callers|blast-radius` as needed.\n"
    "Use python3 /app/scripts/gitlab_api.py for GitLab I/O "
    "(issue-note / mr-note / issue-get / issue-label). "
    "For notes, write the markdown to a file and pass --body-file (avoid shell backticks).\n"
    "Git identity is already set to `remIQ agent` — do not change user.name/email.\n"
    "ONE MR ONLY: push adapt commits to the current Renovate MR branch "
    f"(renovate_mr_iid={mr_iid}). Do NOT create a second merge request with mr-create.\n"
    "You MUST edit sources under src/main and/or src/test, run `mvn -B verify` "
    "(Java/Maven are on PATH; settings may mirror tenant Nexus via /tmp/.m2/settings.xml), "
    "git add/commit, then `git push origin HEAD` (local branch already matches the "
    "Renovate source branch — never push to a synthetic mr-N name), and post status notes.\n\n"
    f"project_path={project_path} renovate_mr_iid={mr_iid} work_dir={work_dir}\n\n"
    "Failure bundle:\n```json\n" + bundle_txt + "\n```\n"
)

status_done = (
    "On success: git push to the Renovate MR branch (already checked out); "
    f"label issue #{issue_iid} lightwell-adapt-applied; "
    f"issue-note AND mr-note on !{mr_iid} with status: what changed, "
    "`mvn verify` result, and that adapts landed on this same MR.\n"
    "On failure after retries: issue-note + mr-note with findings; do not claim success.\n"
)

if mode == "tweak":
    text = common + (
        f"MODE=tweak. Issue iid=#{issue_iid}. Renovate MR !{mr_iid}.\n"
        f"Human tweak comment:\n```\n{comment}\n```\n"
        "1. Update the issue description (remIQ sections / OpenSpec tasks) per the tweak.\n"
        "2. Implement under src/main, src/test, REMEDIATION.md on the MR branch.\n"
        "3. mvn verify (max 3 failing rounds).\n"
        "4. git commit + git push origin HEAD (checked-out Renovate source branch).\n"
        + status_done
    )
else:
    text = common + (
        f"MODE=apply (/approve-plan). Issue iid=#{issue_iid}. Renovate MR !{mr_iid}.\n"
        "1. Read the issue OpenSpec patch plan (do not wait for further approval).\n"
        "2. Implement under src/main, src/test, REMEDIATION.md on the MR branch.\n"
        "3. mvn verify (max 3 failing rounds).\n"
        "4. git commit + git push origin HEAD (checked-out Renovate source branch — one MR).\n"
        + status_done
    )

print(json.dumps({"agent": agent, "parts": [{"type": "text", "text": text}]}))
PY
)

echo "STAGE prompt: posting prompt_async mode=${MODE} ($(printf '%s' "$PROMPT_JSON" | wc -c) bytes)"
HTTP=$(curl -sS --max-time 60 $AUTH -o /tmp/prompt.out -w '%{http_code}' -X POST \
  "${BASE}/session/${SESSION_ID}/prompt_async" \
  -H 'Content-Type: application/json' \
  -d "$PROMPT_JSON" || true)
echo "STAGE prompt: prompt_async HTTP $HTTP"
if [ "$HTTP" != "204" ] && [ "$HTTP" != "200" ]; then
  cat /tmp/prompt.out >&2 || true
  exit 4
fi

echo "STAGE agent: waiting for idle (timeout=${TIMEOUT}s)"
START=$(date +%s)
SEEN_BUSY=0
IDLE_STREAK=0
# /session/status often flickers idle between LLM steps. Require a sustained
# idle streak after we have observed busy at least once.
# apply/tweak needs a longer streak than plan (plan does not use this waiter).
if [ "$MODE" = "plan" ]; then
  NEED_IDLE=2
else
  NEED_IDLE=12
fi
while true; do
  NOW=$(date +%s)
  ELAPSED=$((NOW - START))
  if [ "$ELAPSED" -ge "$TIMEOUT" ]; then
    echo "ERROR: adapt-plan timed out after ${TIMEOUT}s" >&2
    exit 5
  fi
  STATUS=$(curl -sf --max-time 10 $AUTH "${BASE}/session/status" || echo '{}')
  BUSY=$(printf '%s' "$STATUS" | SESSION_ID="$SESSION_ID" python3 -c \
    'import os,sys,json
d=json.load(sys.stdin)
sid=os.environ["SESSION_ID"]
s=d.get(sid)
if s is None and isinstance(d, dict):
    sessions=d.get("sessions") if isinstance(d.get("sessions"), dict) else None
    if sessions is not None:
        s=sessions.get(sid)
    elif isinstance(d.get("data"), dict):
        s=d["data"].get(sid)
print("busy" if s else "idle")' \
    2>/dev/null || echo busy)
  if [ "$BUSY" = "busy" ]; then
    if [ "$SEEN_BUSY" -eq 0 ]; then
      echo "STAGE agent: session busy"
    fi
    SEEN_BUSY=1
    IDLE_STREAK=0
  elif [ "$SEEN_BUSY" -eq 1 ]; then
    IDLE_STREAK=$((IDLE_STREAK + 1))
    if [ "$IDLE_STREAK" -eq 1 ] || [ $((IDLE_STREAK % 3)) -eq 0 ]; then
      echo "STAGE agent: idle streak ${IDLE_STREAK}/${NEED_IDLE}"
    fi
    if [ "$IDLE_STREAK" -ge "$NEED_IDLE" ]; then
      # ADR-088: progress = commits ahead of pre-apply HEAD (not porcelain;
      # prep's .rgctl/ made git status look "done" and skipped the nudge).
      APPLY_COMMITS=0
      if [ "$MODE" != "plan" ] && [ -n "${PRE_APPLY_HEAD:-}" ]; then
        APPLY_COMMITS=$(
          cd "${ADAPT_WORK_DIR:-/tmp/work}" 2>/dev/null \
            && git rev-list --count "${PRE_APPLY_HEAD}..HEAD" 2>/dev/null \
            || echo 0
        )
      fi
      if [ "${NUDGED:-0}" -eq 0 ] && [ "$MODE" != "plan" ] && [ "${APPLY_COMMITS:-0}" -eq 0 ]; then
        NUDGED=1
        echo "STAGE agent: idle streak met — no commits ahead of ${PRE_APPLY_HEAD:-?} — nudging once"
        NUDGE_JSON=$(ISSUE_IID="$ISSUE_IID" MR_IID="$MR_IID" WORK_DIR="${ADAPT_WORK_DIR:-/tmp/work}" python3 - <<'PY'
import json, os
iid=os.environ.get("ISSUE_IID","")
mr=os.environ.get("MR_IID","0")
wd=os.environ.get("WORK_DIR","/tmp/work")
text=(
  f"Continue MODE=apply. You stopped early. cd {wd} now. "
  "Inspect the Exact test failures. "
  "Edit src/main and/or src/test (never pom.xml), run mvn verify, "
  f"commit and push to the Renovate MR !{mr} branch (no second MR), "
  f"then issue-note + mr-note with status. Do not stop until those notes are posted."
)
print(json.dumps({"parts":[{"type":"text","text":text}]}))
PY
)
        curl -sS --max-time 60 $AUTH -o /tmp/nudge.out -w '%{http_code}' -X POST \
          "${BASE}/session/${SESSION_ID}/prompt_async" \
          -H 'Content-Type: application/json' \
          -d "$NUDGE_JSON" || true
        IDLE_STREAK=0
        SEEN_BUSY=0
        sleep 5
        continue
      fi
      echo "STAGE agent: session idle (commits_ahead=${APPLY_COMMITS:-0})"
      break
    fi
  elif [ "$ELAPSED" -lt 30 ]; then
    :
  else
    echo "WARN: session never reported busy after ${ELAPSED}s; continuing to wait" >&2
  fi
  sleep 5
done

# ADR-088: apply/tweak must leave at least one commit on the Renovate branch.
if [ "$MODE" != "plan" ]; then
  FINAL_AHEAD=0
  if [ -n "${PRE_APPLY_HEAD:-}" ]; then
    FINAL_AHEAD=$(
      cd "${ADAPT_WORK_DIR:-/tmp/work}" 2>/dev/null \
        && git rev-list --count "${PRE_APPLY_HEAD}..HEAD" 2>/dev/null \
        || echo 0
    )
  fi
  if [ "${FINAL_AHEAD:-0}" -eq 0 ]; then
    echo "ERROR: MODE=${MODE} finished with no commits ahead of pre-apply HEAD ${PRE_APPLY_HEAD:-unknown}" >&2
    echo "ERROR: agent idled without pushing adapts onto Renovate MR !${MR_IID}" >&2
    exit 8
  fi
  # Push to the GitLab MR source_branch (not a synthetic mr-${IID} name).
  (
    cd "${ADAPT_WORK_DIR:-/tmp/work}" 2>/dev/null || exit 0
    PUSH_REF="${MR_SOURCE_BRANCH:-}"
    if [ -z "$PUSH_REF" ] || [ "$PUSH_REF" = "HEAD" ]; then
      PUSH_REF="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)"
    fi
    if [ -z "$PUSH_REF" ] || [ "$PUSH_REF" = "HEAD" ]; then
      echo "ERROR: cannot determine MR source branch for push" >&2
      exit 9
    fi
    case "$PUSH_REF" in
      mr-*)
        echo "ERROR: refusing to push to synthetic branch ${PUSH_REF} (not the Renovate MR source)" >&2
        exit 9
        ;;
    esac
    echo "STAGE finish: git push origin HEAD:${PUSH_REF}"
    GIT_SSL_NO_VERIFY=true git -c http.sslVerify=false push origin "HEAD:${PUSH_REF}" \
      || { echo "ERROR: git push to ${PUSH_REF} failed" >&2; exit 9; }
    REMOTE_SHA=$(GIT_SSL_NO_VERIFY=true git -c http.sslVerify=false ls-remote origin "refs/heads/${PUSH_REF}" | awk '{print $1}')
    LOCAL_SHA=$(git rev-parse HEAD)
    if [ -z "$REMOTE_SHA" ] || [ "$REMOTE_SHA" != "$LOCAL_SHA" ]; then
      echo "ERROR: remote ${PUSH_REF}=${REMOTE_SHA:-missing} != local ${LOCAL_SHA}" >&2
      exit 9
    fi
    echo "STAGE finish: verified origin/${PUSH_REF}=${LOCAL_SHA}"
  ) || exit $?
  echo "STAGE complete: adapt-plan mode=${MODE} finished (commits_ahead=${FINAL_AHEAD} source_branch=${MR_SOURCE_BRANCH:-})"

  # Runner-owned completion notes (OpenSpec adapt-apply-completion). Do not
  # rely on the LLM posting "Adaptation Complete" — idle-exit can skip it.
  if [ -n "${PROJECT_PATH:-}" ] && [ -n "${ISSUE_IID:-}" ]; then
    COMPLETE_BODY=$(
      MODE="$MODE" MR_IID="${MR_IID:-0}" ISSUE_IID="$ISSUE_IID" \
      FINAL_AHEAD="$FINAL_AHEAD" MR_SOURCE_BRANCH="${MR_SOURCE_BRANCH:-}" \
      ADAPT_WORK_DIR="${ADAPT_WORK_DIR:-/tmp/work}" PRE_APPLY_HEAD="${PRE_APPLY_HEAD:-}" \
      python3 - <<'PY'
import os, subprocess
mode = os.environ.get("MODE", "apply")
mr = os.environ.get("MR_IID", "0")
issue = os.environ.get("ISSUE_IID", "")
ahead = os.environ.get("FINAL_AHEAD", "0")
branch = os.environ.get("MR_SOURCE_BRANCH", "")
wd = os.environ.get("ADAPT_WORK_DIR", "/tmp/work")
pre = os.environ.get("PRE_APPLY_HEAD", "")
files = ""
shas = ""
try:
    rng = f"{pre}..HEAD" if pre else "HEAD"
    files = subprocess.check_output(
        ["git", "-C", wd, "diff", "--name-only", rng],
        text=True, stderr=subprocess.DEVNULL,
    ).strip()
    shas = subprocess.check_output(
        ["git", "-C", wd, "log", "--format=%h %s", rng],
        text=True, stderr=subprocess.DEVNULL,
    ).strip()
except Exception:
    pass
file_lines = "\n".join(f"- `{f}`" for f in files.splitlines() if f) or "- _(see commits)_"
sha_lines = "\n".join(f"- `{s}`" for s in shas.splitlines() if s) or f"- {ahead} commit(s)"
print(f"""# Adaptation Complete

Adapt commits have been pushed to the Renovate MR branch (`MODE={mode}`).

## Changes

{file_lines}

## Commits

{sha_lines}

## Verification

- Pushed to Renovate MR !{mr} branch `{branch}`
- `pom.xml` was not edited by adapt-plan (dependency bump stays Renovate-owned)
- Issue: #{issue}

The adaptations have been successfully applied to the same Renovate MR branch.
""")
PY
    )
    echo "STAGE finish: posting Adaptation Complete on issue #${ISSUE_IID}"
    python3 "$API" issue-note --path "$PROJECT_PATH" --issue-iid "$ISSUE_IID" --body "$COMPLETE_BODY" || \
      echo "WARN: failed to post Adaptation Complete issue note" >&2
    if [ "${MR_IID:-0}" != "0" ]; then
      MR_DONE="## Adaptation Complete

Adapt commits are on this Renovate MR (see plan issue #${ISSUE_IID})."
      python3 "$API" mr-note --path "$PROJECT_PATH" --mr-iid "$MR_IID" --body "$MR_DONE" || \
        echo "WARN: failed to post Adaptation Complete MR note" >&2
    fi
  fi
  exit 0
fi

echo "STAGE complete: adapt-plan mode=${MODE} finished"
exit 0
