"""Compare committed and deployed refreshes, then maintain one bot-owned incident."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone

from deploy_site import deployment_succeeded


REPO = "0xMarcio/pocindex"
BOT_ID = 41898282
MARKER = "<!-- pocindex-freshness-monitor:v1 -->"
LIMIT = timedelta(hours=3)
RUN_WINDOW_DAYS = 33
RUN_STATUSES = {"completed", "pending", "queued", "in_progress", "waiting", "requested"}
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)$")


def gh_api(path: str, method: str = "GET", fields: dict[str, str] | None = None,
           timeout: float = 30):
    args = ["gh", "api", "-X", method, path]
    for key, value in (fields or {}).items():
        args.extend(["-f", f"{key}={value}"])
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        raise RuntimeError(f"GitHub API {path}: {result.stderr.strip() or result.returncode}")
    return json.loads(result.stdout)


def gh_raw(path: str) -> str:
    result = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github.raw+json", path],
                            capture_output=True, text=True, timeout=30, check=False)
    if result.returncode:
        raise RuntimeError(f"GitHub raw API {path}: {result.stderr.strip() or result.returncode}")
    return result.stdout


def pages(path: str, key: str | None, api=gh_api) -> list[dict]:
    try:
        return _pages_once(path, key, api)
    except ValueError as exc:
        if not str(exc).startswith("Incomplete GitHub listing:"):
            raise
        # A run can change status between the count and rows being read.
        return _pages_once(path, key, api)


def _pages_once(path: str, key: str | None, api) -> list[dict]:
    found = []
    expected = None
    for page in range(1, 101):
        join = "&" if "?" in path else "?"
        result = api(f"{path}{join}per_page=100&page={page}")
        if isinstance(result, dict) and isinstance(result.get("total_count"), int):
            expected = max(expected or 0, result["total_count"])
        rows = result[key] if key else result
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError(f"Incomplete GitHub page: {path} page {page}")
        found.extend(rows)
        if len(rows) < 100:
            if expected is not None and len(found) < expected:
                raise ValueError(f"Incomplete GitHub listing: {path} ({len(found)} of {expected})")
            return found
    raise RuntimeError(f"GitHub pagination limit reached: {path}")


def stamp(value: object, now: datetime | None = None) -> datetime | None:
    if not isinstance(value, str) or not STAMP.fullmatch(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    if now is not None and parsed > now:
        return None
    return parsed


def public_feed() -> dict:
    request = urllib.request.Request("https://pocindex.io/trending_poc.json",
                                     headers={"Cache-Control": "no-cache", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def deployed_refresh(feed: object, now: datetime) -> datetime | None:
    if not isinstance(feed, dict) or not isinstance(feed.get("items"), list) or \
            not isinstance(feed.get("landed"), list):
        return None
    total, with_pocs = feed.get("total_cves"), feed.get("with_pocs")
    if type(total) is not int or type(with_pocs) is not int or not 0 <= with_pocs <= total:
        return None
    generated = stamp(feed.get("generated"), now)
    refreshed = stamp(feed.get("refreshed"), now)
    return refreshed if generated and refreshed and refreshed <= generated else None


def committed_refresh(api=gh_api, raw=gh_raw,
                      now: datetime | None = None) -> tuple[str, datetime | None]:
    sha = api(f"repos/{REPO}/git/ref/heads/main")["object"]["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Invalid main revision")
    state = json.loads(raw(f"repos/{REPO}/contents/index/github_discovery_state.json?ref={sha}"))
    return sha, stamp(state.get("refreshed"), now)


def jobs(run: dict, api=gh_api) -> list[dict]:
    return pages(f"repos/{REPO}/actions/runs/{run['id']}/jobs?filter=all", "jobs", api)


def annotation(job: dict, title: str, api=gh_api) -> bool:
    return any(row.get("title") == title and row.get("annotation_level") == "failure" for row in
               pages(f"repos/{REPO}/check-runs/{job['id']}/annotations", None, api))


def workflow_runs(file: str, api=gh_api, now: datetime | None = None,
                  deadline: float | None = None) -> tuple[list[dict], int]:
    # GitHub caps a filtered workflow-run search at 1,000 even when total_count
    # is larger. Each creation day is a complete, independently paginated query.
    now = now or datetime.now(timezone.utc)
    # A run created on the last eligible rerun day can finish after midnight.
    # Leave two extra creation days for queueing and execution after the rerun.
    days = RUN_WINDOW_DAYS
    path = f"repos/{REPO}/actions/workflows/{file}/runs?branch=main"
    found = {}
    for delta in range(days):
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Freshness evidence budget exhausted")
        day = (now - timedelta(days=delta)).date().isoformat()
        for run in pages(f"{path}&created={day}", "workflow_runs", api):
            found[run["id"]] = run
    previously_active = {id for id, run in found.items() if run.get("status") != "completed"}
    active_in_status = set()
    for status in ("pending", "queued", "in_progress", "waiting", "requested"):
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Freshness evidence budget exhausted")
        for run in pages(f"{path}&status={status}", "workflow_runs", api):
            found[run["id"]] = run
            active_in_status.add(run["id"])
    for id in previously_active - active_in_status:
        run = api(f"repos/{REPO}/actions/runs/{id}")
        if not isinstance(run, dict) or run.get("id") != id:
            raise ValueError(f"Incomplete GitHub run refresh: {id}")
        found[id] = run
    return list(found.values()), days


def bounded_evidence_api(api, deadline: float | None):
    if deadline is None:
        return api
    def get(path):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Freshness evidence budget exhausted")
        if api is gh_api:
            return gh_api(path, timeout=min(30, remaining))
        return api(path)
    return get


def job_completed(job: dict) -> bool:
    status = job.get("status")
    return status == "completed" if status is not None else job.get("conclusion") is not None


def reconcile_active_run(run: dict, api) -> list[dict]:
    # Read jobs before the run so a completed or restarted worker cannot keep
    # older job state. A new attempt or terminal transition needs another read.
    highest_attempt = run.get("run_attempt") if isinstance(run.get("run_attempt"), int) else 0
    completed_attempt = highest_attempt if run.get("status") == "completed" else 0
    for _ in range(3):
        attempt = run.get("run_attempt")
        status = run.get("status")
        rows = jobs(run, api)
        refreshed = api(f"repos/{REPO}/actions/runs/{run['id']}")
        if not isinstance(refreshed, dict) or refreshed.get("id") != run["id"]:
            raise ValueError(f"Incomplete GitHub run refresh: {run['id']}")
        highest_attempt = max(highest_attempt, refreshed.get("run_attempt")
                              if isinstance(refreshed.get("run_attempt"), int) else 0,
                              *(job["run_attempt"] for job in rows
                                if isinstance(job.get("run_attempt"), int)))
        run.update(refreshed)
        current_attempt = run.get("run_attempt")
        if run.get("status") == "completed" and isinstance(current_attempt, int):
            completed_attempt = max(completed_attempt, current_attempt)
        stale_attempt = not isinstance(current_attempt, int) or current_attempt < highest_attempt
        stale_status = current_attempt == completed_attempt and run.get("status") != "completed"
        terminal_transition = status != "completed" and run.get("status") == "completed"
        incomplete_jobs = run.get("status") == "completed" and any(
            not job_completed(job) for job in rows)
        unexplained_failure = run.get("status") == "completed" and \
            run.get("conclusion") == "failure" and not any(
                job.get("conclusion") == "failure" for job in rows)
        conflicting_success = run.get("status") == "completed" and \
            run.get("conclusion") == "success" and any(
                job.get("run_attempt") == current_attempt and
                job.get("conclusion") in {"failure", "timed_out", "action_required"} for job in rows)
        if current_attempt == attempt and not stale_attempt and not stale_status and \
                not terminal_transition and not incomplete_jobs and not unexplained_failure and \
                not conflicting_success:
            return rows
    raise ValueError(f"GitHub run or jobs changed during inspection: {run['id']}")


def hourly_jobs(rows: list[dict], attempt: int | None) -> tuple[dict | None, dict | None, dict | None]:
    if not isinstance(attempt, int) or attempt < 1:
        return None, None, None
    deployment = max((job for job in rows if job.get("run_attempt") == attempt and
                      (job.get("name") == "deploy" or
                       (job.get("name") or "").startswith("deploy / "))),
                     key=lambda job: job.get("id") or 0, default=None)
    writer = max((job for job in rows if job.get("name") == "ScheduledRun" and
                  job.get("run_attempt") == attempt),
                 key=lambda job: job.get("id") or 0, default=None)
    if writer is None and deployment is not None:
        writer = max((job for job in rows if job.get("name") == "ScheduledRun" and
                      isinstance(job.get("run_attempt"), int) and job["run_attempt"] < attempt),
                     key=lambda job: (job["run_attempt"], job.get("id") or 0), default=None)
    selected = writer if writer is not None and not job_completed(writer) else deployment or writer
    return writer, deployment, selected


def run_evidence(file: str, job_name: str, superseded_title: str,
                 api=gh_api, deadline: float | None = None,
                 now: datetime | None = None) -> dict:
    if deadline is not None and time.monotonic() > deadline:
        raise TimeoutError("Freshness evidence budget exhausted")
    api = bounded_evidence_api(api, deadline)
    runs, days = workflow_runs(file, api, now=now, deadline=deadline)
    if not runs:
        return {"latest": None, "outstanding": [], "last_success": None, "window_days": days}
    inspected: dict[int, list[dict]] = {}
    initially_active = {run["id"] for run in runs if run.get("status") != "completed"}
    for run in runs:
        if run["id"] in initially_active:
            inspected[run["id"]] = reconcile_active_run(run, api)
    for _ in range(3):
        runs.sort(key=lambda run: (run.get("updated_at") or "", run.get("id") or 0), reverse=True)
        latest = runs[0]
        latest_completed = next((run for run in runs if run.get("status") == "completed"), None)
        missing = list({run["id"]: run for run in (latest, latest_completed)
                        if run is not None and run["id"] not in inspected}.values())
        if not missing:
            break
        for run in missing:
            inspected[run["id"]] = reconcile_active_run(run, api)
    runs.sort(key=lambda run: (run.get("updated_at") or "", run.get("id") or 0), reverse=True)
    latest = runs[0]
    if latest["id"] not in inspected:
        raise ValueError("Latest GitHub run changed during inspection")
    outstanding = [run for run in runs if run.get("status") != "completed"]
    last_success = None
    latest_job = None
    latest_build = None
    latest_writer = None
    latest_deployment = None
    latest_superseded = False
    for run in runs:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Freshness evidence budget exhausted")
        if last_success and stamp(run.get("updated_at")) and \
                stamp(run["updated_at"]) < stamp(last_success["completed_at"]) and \
                run["id"] not in initially_active:
            continue
        # A non-site workflow only needs the latest attempt and outstanding workers.
        if file == "hot_cves.yml" and run is not latest and run not in outstanding:
            continue
        rows = inspected.get(run["id"])
        if rows is None:
            rows = jobs(run, api)
            inspected[run["id"]] = rows
        current = [job for job in rows if job.get("name") == job_name and
                   job.get("run_attempt") == run.get("run_attempt")]
        if run is latest:
            if file == "hot_cves.yml":
                latest_writer, latest_deployment, latest_job = hourly_jobs(rows, run.get("run_attempt"))
            else:
                latest_job = max(current, key=lambda job: job.get("id") or 0, default=None)
            if file == "site.yml":
                latest_build = max((job for job in rows if job.get("name") == "build" and
                                    isinstance(job.get("run_attempt"), int) and
                                    job["run_attempt"] <= run.get("run_attempt", 0)),
                                   key=lambda job: (job["run_attempt"], job.get("id") or 0), default=None)
            if latest_job and latest_job.get("conclusion") == "failure":
                latest_superseded = annotation(latest_job, superseded_title, api)
        if file == "site.yml":
            for job in rows:
                if deployment_succeeded(job) and \
                        stamp(job.get("completed_at")) and \
                        (last_success is None or job["completed_at"] > last_success["completed_at"]):
                    last_success = {"run_id": run["id"], "attempt": job.get("run_attempt"),
                                    "completed_at": job["completed_at"], "sha": run.get("head_sha")}
        if file == "hot_cves.yml" and run is latest and latest_job:
            break
    pending = []
    for run in outstanding:
        if run.get("status") == "completed":
            continue
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Freshness evidence budget exhausted")
        rows = inspected.get(run["id"])
        if rows is None:
            rows = jobs(run, api)
        current = [job for job in rows if job.get("name") == job_name and
                   job.get("run_attempt") == run.get("run_attempt")]
        active = [job for job in current if not job_completed(job)]
        writer = deployment = None
        if file == "hot_cves.yml":
            writer, deployment, selected = hourly_jobs(rows, run.get("run_attempt"))
            active = [selected] if selected is not None and \
                selected.get("run_attempt") == run.get("run_attempt") and not job_completed(selected) else []
        if file == "site.yml" and not current:
            active = [job for job in rows if job.get("name") == "build" and
                      job.get("run_attempt") == run.get("run_attempt") and
                      job.get("status") != "completed"]
        pending.append({"latest": run, "job": max(active, key=lambda job: job.get("id") or 0,
                                                   default=None),
                        "writer": writer, "deployment": deployment})
    return {"latest": latest, "job": latest_job, "build": latest_build,
            "writer": latest_writer, "deployment": latest_deployment,
            "superseded": latest_superseded,
            "outstanding": pending, "last_success": last_success, "window_days": days}


def owned_issues(api=gh_api) -> list[dict]:
    # Closed issues stay in this ordered list, so other issue closures cannot
    # shift an open incident across an offset page while it is being read.
    issues = pages(f"repos/{REPO}/issues?state=all&creator=github-actions%5Bbot%5D&sort=created&direction=asc",
                   None, api)
    return [issue for issue in issues if issue.get("state") == "open" and
            "pull_request" not in issue and
            (issue.get("user") or {}).get("id") == BOT_ID and MARKER in (issue.get("body") or "")]


def incident_baseline(issue: dict) -> datetime | None:
    match = re.search(r"^Deployed full refresh at open: (.+)$", issue.get("body") or "", re.M)
    return stamp(match.group(1)) if match else None


def sync_incident(deployed: datetime | None, fresh: bool, detail: str, api=gh_api) -> str:
    issues = owned_issues(api)
    if len(issues) > 1:
        raise RuntimeError("Multiple bot-owned freshness incidents are open")
    issue = issues[0] if issues else None
    if not fresh:
        if issue:
            return f"Existing incident #{issue['number']} remains open"
        body = (f"{MARKER}\nDeployed full refresh at open: "
                f"{deployed.isoformat() if deployed else 'unknown'}\n\n{detail}\n")
        try:
            created = api(f"repos/{REPO}/issues", "POST",
                          {"title": "PoC Index full refresh is stale or unknown", "body": body})
            return f"Opened incident #{created['number']}"
        except Exception as exc:
            # A timed-out POST may have succeeded. A complete new read prevents duplicates.
            after = owned_issues(api)
            if len(after) == 1:
                return f"Incident #{after[0]['number']} exists after uncertain creation"
            raise RuntimeError(f"Issue creation failed or is unknown; no retry attempted: {exc}") from exc
    if not issue:
        return "No incident open"
    baseline = incident_baseline(issue)
    if baseline is not None and (deployed is None or deployed <= baseline):
        return f"Incident #{issue['number']} awaits a newer deployed full refresh"
    api(f"repos/{REPO}/issues/{issue['number']}", "PATCH", {"state": "closed"})
    return f"Closed incident #{issue['number']} after deployed recovery"


def format_run(evidence: dict, now: datetime) -> str:
    run, job = evidence.get("latest"), evidence.get("job")
    if not run:
        return "none"
    deployment = evidence.get("deployment")
    writer = evidence.get("writer")
    outcome = (job.get("conclusion") or job.get("status") or "unknown") if job else \
        (f"{run.get('status') or 'unknown'}, missing job" if run.get("status") == "completed" else
         run.get("status") or "unknown")
    if deployment:
        writer_state = (writer.get("conclusion") or writer.get("status") or "unknown") if writer else "missing"
        deploy_state = deployment.get("conclusion") or deployment.get("status") or "unknown"
        outcome = f"writer {writer_state}, deployment {deploy_state}"
    started = stamp(job.get("started_at"), now) if job else None
    if job and job.get("status") != "completed" and started:
        minutes = int((now - started).total_seconds() // 60)
        outcome += f", running {minutes}m" + (" (over 90m)" if minutes > 90 else "")
    elif run.get("status") != "completed" and not started:
        outcome += ", no active job" if run.get("status") == "in_progress" else ", no job start"
    elif run.get("status") != "completed" and job and job_completed(job):
        outcome += f", workflow {run['status']}"
    if evidence.get("superseded"):
        outcome += ", superseded"
    return f"run {run['id']} attempt {job.get('run_attempt') if job else run.get('run_attempt', '?')}: {outcome}"


def hourly_deployment_ok(hourly: dict) -> bool:
    deployment = hourly.get("deployment")
    if deployment is None:
        return True
    if hourly.get("writer") is None:
        return False
    conclusion = deployment.get("conclusion")
    if conclusion == "failure" and hourly.get("superseded"):
        return True
    if conclusion in ("failure", "cancelled", "timed_out", "action_required"):
        return False
    return hourly["latest"].get("status") != "completed" or conclusion in ("success", "skipped")


def is_fresh(deployed: datetime | None, committed: datetime | None,
             hourly: dict, site: dict, errors: list[str], now: datetime) -> bool:
    latest = hourly["latest"]
    site_latest = site.get("latest")
    generated = site.get("generated")
    last_deploy = stamp(site.get("last_success", {}).get("completed_at"), now) if site.get("last_success") else None
    return deployed is not None and now - deployed <= LIMIT and committed is not None and \
        committed >= deployed and site["last_success"] is not None and \
        generated is not None and last_deploy is not None and last_deploy >= generated and \
        latest is not None and latest.get("status") in RUN_STATUSES and \
        latest.get("conclusion") not in ("cancelled", "timed_out") and \
        (latest.get("status") != "completed" or hourly.get("job") is not None) and \
        hourly_deployment_ok(hourly) and \
        (not site_latest or (site_latest.get("status") in RUN_STATUSES and
                             (site_latest.get("conclusion") != "success" or site.get("job") is not None))) and \
        not errors


def main() -> int:
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != REPO or \
            os.environ.get("GITHUB_WORKFLOW_REF") != \
            f"{REPO}/.github/workflows/monitor_freshness.yml@refs/heads/main":
        print("Freshness incident writes require the main monitor workflow")
        return 2
    deadline = time.monotonic() + 360
    errors = []
    feed_read_at = datetime.now(timezone.utc)
    try:
        feed = public_feed()
    except Exception as exc:
        feed = None
        errors.append(f"public feed: {exc}")
    try:
        sha, committed = committed_refresh()
    except Exception as exc:
        sha, committed = "unknown", None
        errors.append(f"main marker: {exc}")
    hourly_unknown = False
    try:
        hourly = run_evidence("hot_cves.yml", "ScheduledRun", "Pages deployment superseded",
                              deadline=deadline)
    except Exception as exc:
        hourly_unknown = True
        hourly = {"latest": None, "outstanding": [], "last_success": None}
        errors.append(f"hourly runs: {exc}")
    site_unknown = False
    try:
        site = run_evidence("site.yml", "deploy", "Stale Pages build", deadline=deadline)
    except Exception as exc:
        site_unknown = True
        site = {"latest": None, "outstanding": [], "last_success": None}
        errors.append(f"site runs: {exc}")

    completed = stamp(site.get("last_success", {}).get("completed_at")) if site.get("last_success") else None
    if completed is not None and completed >= feed_read_at.replace(microsecond=0):
        # A deployment seen by the run query may have published after the first
        # feed read. Align the public and committed markers with that deployment.
        try:
            feed = public_feed()
            errors = [error for error in errors if not error.startswith("public feed:")]
        except Exception as exc:
            feed = None
            errors.append(f"public feed after deployment: {exc}")
        try:
            sha, committed = committed_refresh()
            errors = [error for error in errors if not error.startswith("main marker:")]
        except Exception as exc:
            sha, committed = "unknown", None
            errors.append(f"main marker after deployment: {exc}")

    now = datetime.now(timezone.utc)
    deployed = deployed_refresh(feed, now)
    build = stamp(feed.get("generated"), now) if isinstance(feed, dict) else None
    if committed is not None and committed > now:
        committed = None
    site["generated"] = build
    fresh = is_fresh(deployed, committed, hourly, site, errors, now)
    if any(error.startswith("public feed") for error in errors):
        freshness = "unknown: public feed is unavailable"
    elif any(error.startswith("main marker") for error in errors):
        freshness = "unknown: main marker is unavailable"
    elif deployed is None:
        freshness = "unknown: deployed full-refresh marker is missing or invalid"
    elif now - deployed > LIMIT:
        freshness = f"stale: deployed full refresh is {int((now - deployed).total_seconds() // 60)} minutes old"
    elif committed is None:
        freshness = "unknown: main marker is missing or invalid"
    elif committed < deployed:
        freshness = "unknown: committed full-refresh marker is older than deployed data"
    elif not fresh:
        freshness = "unknown: recent marker lacks complete run or deployment evidence"
    else:
        freshness = "fresh: deployed refresh and required evidence agree"
    detail = "\n".join([
        f"Full refresh state: {freshness}",
        f"Deployed full refresh: {deployed.isoformat() if deployed else 'unknown'}",
        f"Committed full refresh at {sha}: {committed.isoformat() if committed else 'unknown'}",
        f"Site build: {build.isoformat() if build else 'unknown'}",
        f"Latest hourly: {format_run(hourly, now)}",
        "Outstanding hourly attempts: " + ("unknown" if hourly_unknown else
            "; ".join(format_run(run, now) for run in hourly["outstanding"]) or "none"),
        f"Latest site build: {format_run({**site, 'job': site.get('build')}, now)}",
        f"Latest site deploy: {format_run(site, now)}",
        "Outstanding site attempts: " + ("unknown" if site_unknown else
            "; ".join(format_run(run, now) for run in site["outstanding"]) or "none"),
        ("Last successful deployment: unknown (site history unavailable)" if site_unknown else
         f"Last successful deployment (last {RUN_WINDOW_DAYS} days): {site['last_success'] or 'unknown'}"),
        *(f"Unknown: {error}" for error in errors),
    ])
    print(detail)
    if path := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(path, "a", encoding="utf-8") as handle:
            print("## PoC Index freshness\n", file=handle)
            for line in detail.splitlines():
                print(f"- {line}", file=handle)
    try:
        result = sync_incident(deployed, fresh, detail)
    except Exception as exc:
        print(f"::error title=Freshness incident update failed::{exc}")
        return 1
    print(result)
    if not fresh:
        print("::error title=Full refresh stale or unknown::Deployed freshness or required run evidence is stale or unknown")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
