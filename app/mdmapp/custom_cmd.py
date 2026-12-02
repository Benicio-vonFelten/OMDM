"""Send a hand-written MDM command (property list) to one device. Admin only, and every send needs a fresh 2FA code
because a command can do anything the MDM protocol allows (including wiping the device)."""
from fastapi import HTTPException, Request
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as UploadFileType

from . import commands, db, nanomdm, security
from .web import MESSAGES, _device, _device_error, admin_post, app, back, enqueue

MAX_PLIST = 64 * 1024
MESSAGES.update({"customrefused": "Not sent: the 2FA code was wrong."})


@app.post("/admin/custom/{udid}")
async def custom_command(request: Request, udid: str):
    ip, sess, form = await admin_post(request)
    up = form.get("file")
    data = (await up.read(MAX_PLIST + 1)) if isinstance(up, UploadFileType) and up.filename else b""
    data = data or str(form.get("plist", "")).encode()
    return await run_in_threadpool(_send, request, sess, ip, form, udid, data)


def _send(request, sess, ip, form, udid, data):
    admin = sess["username"]
    with db.conn() as c:
        d = _device(c, udid)
    here = f"/admin/devices/{udid}"
    if (d["platform"] or "") == "windows" or d["status"] != "approved":
        raise HTTPException(403)
    if not security.reauth(sess["admin_id"], form.get("code")):
        db.audit(admin, ip, "custom command REFUSED", udid, "2FA code wrong")
        return back(here, "customrefused")
    if len(data) > MAX_PLIST:
        return _device_error(request, sess, udid, "Custom command too large (max 64 KB).")
    try:
        rt, cmd, summary = commands.custom(data)
    except ValueError as e:
        return _device_error(request, sess, udid, str(e))
    secret = str(cmd["PIN"]) if cmd.get("PIN") else None      # lock/erase PINs show up in the command list like the buttons do
    try:
        _, push_err = enqueue(udid, rt, cmd, summary, admin, secret=secret, keep=True)
    except nanomdm.NanoError as e:
        db.audit(admin, ip, f"{rt} FAILED", udid, str(e))
        raise HTTPException(502)
    db.audit(admin, ip, f"custom: {rt}", udid, f"{summary} (keys: {', '.join(sorted(cmd))[:300]})")
    return back(here, "pushfail" if push_err else "queued")
