from __future__ import annotations
from services import payloads as payload_lib
"""
4D Coverage Critic (PHASE 4 Brain)
Analyzes Contract-1 Coverage Ledger, enumerates combinations (method x auth x param),
computes coverage scores, risk-ranks untested gaps, and generates a Contract-2 TaskBatch.
"""


import re
from typing import Any, Dict, List, Optional, Tuple
from models import Task, TaskBatch


INJECTION_PARAM_NAMES = {
    "search", "q", "id", "filter", "query", "redirect", "url", "file", "path",
    "email", "user", "username", "name", "company", "message", "comment", "data"
}

AUTH_PATH_PATTERNS = [
    re.compile(r"^/(login|signup|auth|register|admin|session|logout|token|oauth)", re.IGNORECASE)
]

BUSINESS_LOGIC_PATHS = [
    re.compile(r"^/(contact|checkout|order|pay|submit|feedback|profile|settings)", re.IGNORECASE)
]


def expand_route_methods(path: str, existing_methods: List[str], params: List[str]) -> List[str]:
    """
    Ensure state-changing form endpoints (/contact, /login, /signup, etc.)
    or endpoints with form parameters have POST considered in discoverable combinations.
    """
    methods = set(m.upper() for m in existing_methods) if existing_methods else {"GET"}
    p_lower = path.lower()
    if any(pat.search(p_lower) for pat in AUTH_PATH_PATTERNS + BUSINESS_LOGIC_PATHS):
        methods.add("POST")
    order = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    return sorted(list(methods), key=lambda m: order.index(m) if m in order else 99)


def matches_param(test_param: Optional[str], combo_param: Optional[str]) -> bool:
    """
    Checks if a tested entry's param matches the combo's param name.
    e.g. test_param='name=4D_Probe_Value' matches combo_param='name'.
    test_param=None matches combo_param=None.
    """
    if combo_param is None or combo_param == "":
        return test_param is None or test_param == ""
    if test_param is None:
        return False
    clean_test = test_param.split("=")[0].strip()
    return clean_test == combo_param or test_param == combo_param


def find_matching_test(tested_list: List[Dict[str, Any]], method: str, auth: str, param: Optional[str]) -> Optional[Dict[str, Any]]:
    for t in tested_list:
        m = t.get("method", "GET").upper()
        a = t.get("auth", "anon")
        tp = t.get("param")
        if m == method and a == auth and matches_param(tp, param):
            return t
    return None


def enumerate_combinations(route: Dict[str, Any], auth_states: List[str]) -> List[Dict[str, Any]]:
    """
    Enumerate all (method x auth_state x param) combinations for a route.
    """
    path = route.get("path", "/")
    params = route.get("params", []) or []
    methods = expand_route_methods(path, route.get("methods", ["GET"]), params)
    tested_list = route.get("tested", []) or []

    auth_list = auth_states if auth_states else ["anon"]
    param_list = params if params else [None]

    combos = []
    for m in methods:
        for a in auth_list:
            for p in param_list:
                matching_test = find_matching_test(tested_list, m, a, p)
                if matching_test:
                    depth = matching_test.get("depth", "partial")
                    st_code = matching_test.get("status")
                    if depth == "full":
                        status = "tested_full"
                    elif depth == "untestable" or st_code == 405:
                        status = "untestable"
                    elif depth == "none":
                        status = "untested"
                    else:
                        status = "tested_partial"
                else:
                    status = "untested"

                combos.append({
                    "route": path,
                    "method": m,
                    "auth": a,
                    "param": p,
                    "status": status,
                    "test": matching_test
                })

    return combos


def calculate_route_coverage(combos: List[Dict[str, Any]]) -> float:
    """
    coverage_score = tested_full / (tested_full + tested_partial + untested)
    Untestable combinations are excluded from denominator.
    """
    tested_full = sum(1 for c in combos if c["status"] == "tested_full")
    valid_denominator = sum(1 for c in combos if c["status"] != "untestable")
    if valid_denominator == 0:
        return 0.0
    return round(tested_full / valid_denominator, 4)


def score_untested_risk(combo: Dict[str, Any], route_params: List[str]) -> Tuple[int, str, str, str]:
    """
    Assign a risk score and hypothesis details for an untested combination.
    Returns: (risk_score, vuln_class, payload, why_rationale)
    Priority:
      1. Auth boundaries (score 100)
      2. Injection surfaces (score 80)
      3. Business logic (score 60)
      4. Info leak (score 40)
      5. Baseline (score 20)
    """
    route = combo["route"]
    method = combo["method"]
    auth = combo["auth"]
    param = combo["param"]
    p_lower = route.lower()

    # 1. Auth boundaries
    is_auth_route = any(pat.search(p_lower) for pat in AUTH_PATH_PATTERNS)
    if is_auth_route:
        if method == "POST":
            payload = "username=admin&password=admin" if "login" in p_lower else "email=audit%40example.com&password=Password123!"
            why = f"{route} POST untested under {auth}. Highest risk auth boundary."
            return (100, "auth_boundary", payload, why)
        else:
            payload = ""
            why = f"{route} {method} auth boundary unverified for role {auth}."
            return (95, "auth_boundary", payload, why)

    # 2. Injection surfaces & Form params (STEP 5)
    if param:
        param_clean = param.split("=")[0].strip()
        is_inj_param = param_clean.lower() in INJECTION_PARAM_NAMES

        # Select real canary probe based on vulnerability class
        p_name = param_clean.lower()
        if any(k in p_name for k in ("url", "redirect", "next", "return", "dest", "target")):
            vuln_class = "open_redirect"
            probe = payload_lib.get_payloads_for_class("open_redirect")[0]
        elif any(k in p_name for k in ("query", "search", "q", "comment", "message", "text", "name")):
            vuln_class = "reflected_xss"
            probe = payload_lib.get_payloads_for_class("reflected_xss")[0]
        elif any(k in p_name for k in ("id", "uid", "user", "order", "item", "acc")):
            vuln_class = "sqli_error"
            probe = payload_lib.get_payloads_for_class("sqli_error")[0]
        else:
            vuln_class = "reflected_xss"
            probe = payload_lib.get_payloads_for_class("reflected_xss")[0]

        payload = f"{param_clean}={probe}"
        if method == "POST":
            if len(route_params) > 1:
                pairs = []
                for p in route_params:
                    if p == param_clean:
                        pairs.append(f"{p}={probe}")
                    else:
                        pairs.append(f"{p}=probe_{p}")
                payload = "&".join(pairs)
            why = f"{route} POST with form param '{param_clean}' probe ({vuln_class}) untested under {auth}."
            return (85 if is_inj_param else 75, vuln_class, payload, why)
        else:
            why = f"{route} GET with param '{param_clean}' probe ({vuln_class}) untested under {auth}."
            return (80 if is_inj_param else 70, vuln_class, payload, why)

    # 3. Business logic (state-changing endpoints)
    is_biz = any(pat.search(p_lower) for pat in BUSINESS_LOGIC_PATHS)
    if is_biz:
        if method == "POST":
            payload = "data=test_submission"
            why = f"{route} POST state-changing submission untested under {auth}."
            return (65, "business_logic", payload, why)
        else:
            payload = ""
            why = f"{route} {method} business logic unverified under {auth}."
            return (60, "business_logic", payload, why)

    # 4. Info leak / Security headers
    if method == "GET":
        why = f"Security headers and verbose response leaks untested on {route}."
        return (40, "info_leak", "", why)

    # 5. Baseline unhandled method
    why = f"{route} {method} unhandled method test under {auth}."
    return (20, "config_issue", "", why)


def generate_plan(ledger: Dict[str, Any], round_num: int = 1) -> TaskBatch:
    """
    Process ledger, evaluate all routes, recompute coverage scores,
    and generate the top 10-20 priority tasks as Contract-2 TaskBatch.
    """
    target = ledger.get("target", "")
    auth_states = ledger.get("auth_states", ["anon"]) or ["anon"]
    routes = ledger.get("routes", []) or []

    all_untested: List[Dict[str, Any]] = []
    total_combinations = 0
    total_tested = 0

    seen_task_keys = set()

    for r in routes:
        params = r.get("params", []) or []
        combos = enumerate_combinations(r, auth_states)
        total_combinations += len(combos)
        tested_in_route = sum(1 for c in combos if c["status"] == "tested_full")
        total_tested += tested_in_route
        r["coverage_score"] = calculate_route_coverage(combos)

        for c in combos:
            if c["status"] == "untested":
                score, vuln_class, payload, why = score_untested_risk(c, params)
                task_key = (c["route"], c["method"], c["auth"], payload)
                if task_key not in seen_task_keys:
                    seen_task_keys.add(task_key)
                    all_untested.append({
                        "score": score,
                        "combo": c,
                        "vuln_class": vuln_class,
                        "payload": payload,
                        "why": why
                    })

    all_untested.sort(key=lambda x: (-x["score"], x["combo"]["route"], x["combo"]["method"]))
    selected = all_untested[:20]

    tasks: List[Task] = []
    for idx, item in enumerate(selected, 1):
        c = item["combo"]
        task_id = f"T-{idx:03d}"
        tasks.append(
            Task(
                id=task_id,
                route=c["route"],
                method=c["method"],
                auth=c["auth"],
                payload=item["payload"],
                vuln_class=item["vuln_class"],
                why=item["why"],
                tool="httpx",
                safe_mode=True
            )
        )

    tested_pct = f"{round((total_tested / total_combinations) * 100, 1)}%" if total_combinations > 0 else "0.0%"
    reasoning = (
        f"Walked {total_tested}/{total_combinations} combinations ({tested_pct} coverage). "
        f"Generated {len(tasks)} prioritized tasks focusing on auth boundaries, form injection surfaces, "
        f"and unverified security headers."
    )

    return TaskBatch(
        round=max(1, int(round_num)),
        reasoning=reasoning,
        tasks=tasks
    )
