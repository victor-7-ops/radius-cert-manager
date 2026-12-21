"""Read-only Slack slash commands (deploy/SLACK-INTEGRATION-DESIGN.md
Part 2). No admin session -- Slack can't hold one, same reasoning as
app/routes/liveness.py. Authenticity instead comes from verifying
Slack's own request signature (app/slack_verify.py); unset
slack_signing_secret disables the route outright (404), same opt-in
shape as liveness_token.

Deliberately read-only: /certmanager status|health|expiring|site only.
No revoke/suspend/force-push here -- see app/slack_commands.py's
docstring for why."""

from __future__ import annotations

import logging
import time

from fastapi import APIRouter, HTTPException, Request, status

from app import slack_commands, slack_verify

logger = logging.getLogger("certmanager")


def get_router(deps) -> APIRouter:
    router = APIRouter(tags=["slack"])

    @router.post("/api/slack/commands")
    async def slack_command(request: Request):
        if not deps.slack_signing_secret:
            raise HTTPException(status.HTTP_404_NOT_FOUND)

        body = await request.body()
        timestamp = request.headers.get("x-slack-request-timestamp", "")
        signature = request.headers.get("x-slack-signature", "")
        if not slack_verify.verify_slack_signature(
            deps.slack_signing_secret, timestamp, body, signature
        ):
            # ponytail: temporary diagnostic for Round 19 Slack setup --
            # remove once a live /certmanager command confirms signing works.
            try:
                age = time.time() - int(timestamp)
            except (TypeError, ValueError):
                age = None
            logger.warning(
                "slack signature mismatch: secret_len=%d timestamp=%r age=%s "
                "sig_prefix=%r body_len=%d",
                len(deps.slack_signing_secret or ""),
                timestamp,
                age,
                (signature or "")[:12],
                len(body),
            )
            raise HTTPException(status.HTTP_401_UNAUTHORIZED)

        form = await request.form()
        text = str(form.get("text", "")).strip()
        parts = text.split(maxsplit=1)
        subcommand = parts[0].lower() if parts else ""
        arg = parts[1] if len(parts) > 1 else ""

        session = deps.get_db_session()
        if subcommand == "status" or subcommand == "":
            reply = slack_commands.cmd_status(session)
        elif subcommand == "health":
            reply = slack_commands.cmd_health(session, deps.root_cert, deps.pki_path)
        elif subcommand == "expiring":
            days = int(arg) if arg.strip().isdigit() else slack_commands.DEFAULT_EXPIRING_DAYS
            reply = slack_commands.cmd_expiring(session, days)
        elif subcommand == "site":
            reply = slack_commands.cmd_site(session, arg)
        else:
            reply = (
                "Unknown command. Usage: /certmanager [status|health|expiring [days]|site <name>]"
            )

        return {"response_type": "ephemeral", "text": reply}

    return router
