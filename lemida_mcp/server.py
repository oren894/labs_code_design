"""MCP server for Bar-Ilan's Lemida (Moodle), read-only.

Configuration via environment variables (never commit the token):
  MOODLE_URL    default: https://lemida.biu.ac.il
  MOODLE_TOKEN  the Moodle mobile web-service token. Either the raw token, or the
                value after "token=" in the moodlemobile:// redirect (base64),
                or the whole moodlemobile://token=... URL. All are accepted.
"""
import base64
import os
import re
import sys

import httpx
from mcp.server.fastmcp import FastMCP

MOODLE_URL = os.environ.get("MOODLE_URL", "https://lemida.biu.ac.il").rstrip("/")

mcp = FastMCP("lemida")


def parse_token(value: str) -> str:
    """Accept a raw token, a base64 launch.php payload, or the full redirect URL."""
    value = value.strip()
    if value.startswith("moodlemobile://"):
        value = value.split("token=", 1)[1]
    if re.fullmatch(r"[0-9a-f]{32}", value):
        return value
    try:
        padded = value + "=" * (-len(value) % 4)
        decoded = base64.b64decode(padded).decode()
        parts = decoded.split(":::")
        if len(parts) >= 2:
            return parts[1]
    except Exception:
        pass
    return value


def _token() -> str:
    raw = os.environ.get("MOODLE_TOKEN")
    if not raw:
        raise RuntimeError("MOODLE_TOKEN is not set")
    return parse_token(raw)


def call(function: str, **params) -> object:
    data = {
        "wstoken": _token(),
        "wsfunction": function,
        "moodlewsrestformat": "json",
        **params,
    }
    r = httpx.post(f"{MOODLE_URL}/webservice/rest/server.php", data=data, timeout=30)
    r.raise_for_status()
    result = r.json()
    if isinstance(result, dict) and "exception" in result:
        raise RuntimeError(f"{result.get('errorcode')}: {result.get('message')}")
    return result


@mcp.tool()
def site_info() -> dict:
    """Return the logged-in user's name/id and the Moodle site details."""
    info = call("core_webservice_get_site_info")
    return {k: info.get(k) for k in ("sitename", "fullname", "userid", "release")}


@mcp.tool()
def list_courses() -> list[dict]:
    """List the courses the user is enrolled in."""
    userid = call("core_webservice_get_site_info")["userid"]
    courses = call("core_enrol_get_users_courses", userid=userid)
    return [
        {"id": c["id"], "name": c["fullname"], "shortname": c["shortname"]}
        for c in courses
    ]


@mcp.tool()
def get_assignments(course_id: int | None = None) -> list[dict]:
    """List assignments (name, due date, description). Omit course_id for all courses."""
    params = {}
    if course_id is not None:
        params["courseids[0]"] = course_id
    result = call("mod_assign_get_assignments", **params)
    out = []
    for course in result.get("courses", []):
        for a in course.get("assignments", []):
            out.append(
                {
                    "course": course["fullname"],
                    "course_id": course["id"],
                    "assignment_id": a["id"],
                    "name": a["name"],
                    "duedate": a["duedate"],  # unix time, 0 = no due date
                    "description": a.get("intro", ""),
                    "files": [
                        {"name": f["filename"], "url": f["fileurl"]}
                        for f in a.get("introattachments", [])
                    ],
                }
            )
    return out


@mcp.tool()
def get_submission_status(assignment_id: int) -> dict:
    """Show whether the user already submitted a given assignment, and its grade state."""
    return call("mod_assign_get_submission_status", assignid=assignment_id)


@mcp.tool()
def submit_assignment(
    assignment_id: int,
    text: str | None = None,
    files: list[dict] | None = None,
    final: bool = False,
    confirm: bool = False,
) -> dict:
    """Submit work for an assignment (files and/or online text). files: [{filename, content | content_base64}].
    ALWAYS show the user exactly what will be sent and get agreement first. Without confirm=true nothing is
    sent (preview only). final=true also submits for grading, which usually cannot be undone."""
    files = files or []
    if not files and not text:
        raise RuntimeError("Provide text and/or files to submit.")

    def data(f):
        return base64.b64decode(f["content_base64"]) if f.get("content_base64") else f.get("content", "").encode()

    if not confirm:
        return {
            "submitted": False,
            "preview": {"assignment_id": assignment_id, "text_chars": len(text or ""),
                        "files": [{"filename": f["filename"], "bytes": len(data(f))} for f in files], "final": final},
            "note": "Nothing was sent. Show this to the user; call again with confirm=true only after they agree.",
        }
    itemid = 0
    for f in files:
        r = httpx.post(
            f"{MOODLE_URL}/webservice/upload.php",
            data={"token": _token(), "filearea": "draft", "itemid": str(itemid)},
            files={"file_1": (f["filename"], data(f))},
            timeout=60,
        )
        r.raise_for_status()
        out = r.json()
        if not isinstance(out, list) or not out or "itemid" not in out[0]:
            raise RuntimeError(f"Upload failed: {str(out)[:200]}")
        itemid = out[0]["itemid"]
    params: dict = {"assignmentid": assignment_id}
    if files:
        params["plugindata[files_filemanager]"] = itemid
    if text:
        params["plugindata[onlinetext_editor][text]"] = text
        params["plugindata[onlinetext_editor][format]"] = 1
        params["plugindata[onlinetext_editor][itemid]"] = 0
    result = {"submitted": True, "saved": True, "final": False, "warnings": call("mod_assign_save_submission", **params)}
    if final:
        result["final_warnings"] = call("mod_assign_submit_for_grading", assignmentid=assignment_id, acceptsubmissionstatement=1)
        result["final"] = True
    return result


@mcp.tool()
def get_course_contents(course_id: int) -> list[dict]:
    """List the sections and modules (files, links, activities) of a course."""
    sections = call("core_course_get_contents", courseid=course_id)
    return [
        {
            "section": s["name"],
            "modules": [
                {"name": m["name"], "type": m["modname"], "url": m.get("url")}
                for m in s.get("modules", [])
            ],
        }
        for s in sections
    ]


if __name__ == "__main__":
    if "--check" in sys.argv:
        print(site_info())
    else:
        mcp.run()
