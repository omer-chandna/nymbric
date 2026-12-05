"""Email transport for delivering phishing lures via SMTP.

This module provides email delivery capabilities using SMTP with OAuth2 support.
"""

from __future__ import annotations

import base64
import logging
import os
import smtplib
import time
from dataclasses import dataclass, field
from datetime import datetime
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.application import MIMEApplication
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger(__name__)


@dataclass
class DeliveryResult:
    """Result of an email delivery attempt."""

    success: bool
    recipient: str
    subject: str
    sent_at: datetime
    message_id: str | None = None
    error: str | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""


class EmailTransport:
    """Email transport using SMTP with OAuth2 support.

    This class handles:
    - SMTP connection management
    - OAuth2 authentication (Google, Microsoft, etc.)
    - Email message delivery
    - Delivery result tracking
    """

    def __init__(
        self,
        smtp_server: str = "smtp.gmail.com",
        smtp_port: int = 587,
        use_tls: bool = True,
        use_oauth2: bool = False,
        username: str | None = None,
        password: str | None = None,
        oauth2_user: str | None = None,
        oauth2_client_id: str | None = None,
        oauth2_client_secret: str | None = None,
        oauth2_refresh_token: str | None = None,
        oauth2_token_url: str | None = None,
        oauth2_scopes: list[str] | None = None,
    ):
        self.smtp_server = smtp_server
        self.smtp_port = smtp_port
        self.use_tls = use_tls
        self.use_oauth2 = use_oauth2
        # Credentials fall back to environment variables so they never need to
        # be hard-coded. Plain auth is skipped entirely when none are supplied
        # (e.g. a local no-auth SMTP sink such as aiosmtpd/MailHog).
        self.username = username or os.environ.get("NYMBRIC_SMTP_USERNAME")
        self.password = password or os.environ.get("NYMBRIC_SMTP_PASSWORD")
        self.oauth2_user = oauth2_user or os.environ.get("NYMBRIC_SMTP_OAUTH2_USER")
        self.oauth2_client_id = oauth2_client_id or os.environ.get("NYMBRIC_SMTP_OAUTH2_CLIENT_ID")
        self.oauth2_client_secret = oauth2_client_secret or os.environ.get("NYMBRIC_SMTP_OAUTH2_CLIENT_SECRET")
        self.oauth2_refresh_token = oauth2_refresh_token or os.environ.get("NYMBRIC_SMTP_OAUTH2_REFRESH_TOKEN")
        self.oauth2_token_url = oauth2_token_url or "https://oauth2.googleapis.com/token"
        self.oauth2_scopes = oauth2_scopes or ["https://mail.google.com/"]
        self._session = requests.Session()
        self._session.headers.update({
            "User-Agent": "Nymbric-Deliverer/1.0",
        })
        self._oauth2_token: dict[str, Any] | None = None

    def connect(self) -> smtplib.SMTP:
        """Establish connection to the SMTP server.

        Returns:
            An SMTP connection object.
        """
        server = smtplib.SMTP(self.smtp_server, self.smtp_port, timeout=10)
        server.ehlo()

        if self.use_tls:
            server.starttls()
            server.ehlo()

        if self.use_oauth2:
            self._authenticate_oauth2(server)
        else:
            self._authenticate_plain(server)

        return server

    def _authenticate_oauth2(self, server: smtplib.SMTP) -> None:
        """Authenticate using the SASL XOAUTH2 mechanism.

        Args:
            server: The SMTP connection.
        """
        if not self.oauth2_user:
            raise ValueError("OAuth2 requires oauth2_user (the mailbox address).")

        token_response = self._get_oauth2_token()
        access_token = (token_response or {}).get("access_token")
        if not access_token:
            raise RuntimeError("Failed to obtain OAuth2 access token")
        self._oauth2_token = token_response

        # SASL XOAUTH2 initial client response, per Google/Microsoft spec:
        #   base64("user=<email>^Aauth=Bearer <token>^A^A")  where ^A is \x01
        auth_string = f"user={self.oauth2_user}\x01auth=Bearer {access_token}\x01\x01"
        b64 = base64.b64encode(auth_string.encode("utf-8")).decode("ascii")

        code, response = server.docmd("AUTH", "XOAUTH2 " + b64)
        if code not in (235, 334):
            raise smtplib.SMTPAuthenticationError(code, response)
        logger.info("OAuth2 (XOAUTH2) authentication successful")

    def _authenticate_plain(self, server: smtplib.SMTP) -> None:
        """Authenticate with a username/password via SMTP AUTH.

        If no credentials are configured, authentication is skipped so that a
        local no-auth relay (e.g. aiosmtpd or MailHog) still works.

        Args:
            server: The SMTP connection.
        """
        if not self.username or not self.password:
            logger.info("No SMTP credentials configured; skipping AUTH (assuming an open/local relay).")
            return
        server.login(self.username, self.password)
        logger.info("Plain SMTP authentication successful")

    def _get_oauth2_token(self) -> dict[str, Any]:
        """Exchange an OAuth2 refresh token for an access token.

        Uses the ``refresh_token`` grant, which is the correct flow for sending
        mail on behalf of a user (``client_credentials`` does not grant mailbox
        access on Google/Microsoft).

        Returns:
            The OAuth2 token response.
        """
        if not (self.oauth2_client_id and self.oauth2_client_secret and self.oauth2_refresh_token):
            raise ValueError(
                "OAuth2 requires client_id, client_secret, and refresh_token "
                "(set NYMBRIC_SMTP_OAUTH2_* environment variables or pass them in)."
            )

        response = self._session.post(
            self.oauth2_token_url,
            data={
                "client_id": self.oauth2_client_id,
                "client_secret": self.oauth2_client_secret,
                "refresh_token": self.oauth2_refresh_token,
                "grant_type": "refresh_token",
            },
            timeout=30,
        )

        response.raise_for_status()
        return response.json()

    def send(
        self,
        recipient: str,
        subject: str,
        body: str,
        sender_name: str | None = None,
        sender_email: str | None = None,
        sender_address: str | None = None,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        dry_run: bool = True,
    ) -> DeliveryResult:
        """Send an email.

        Args:
            recipient: The recipient email address.
            subject: The email subject.
            body: The email body.
            sender_name: The sender name.
            sender_email: The sender email.
            sender_address: The sender physical address.
            cc: CC recipients.
            attachments: List of attachment file paths.
            metadata: Additional metadata to include.
            dry_run: When True (the default), build the message but do NOT open
                an SMTP connection or transmit anything. This is the safe
                default: a caller must pass ``dry_run=False`` to actually send.

        Returns:
            A DeliveryResult object.
        """
        envelope_from = sender_email or "noreply@nymbric.local"
        try:
            # Build the message first so a dry run can validate it without
            # touching the network.
            msg = MIMEMultipart()
            msg["From"] = f"{sender_name or 'Nymbric Lure'} <{envelope_from}>"
            msg["To"] = recipient
            msg["Subject"] = subject

            if sender_address:
                msg["X-Sender-Address"] = sender_address

            # Body
            msg.attach(MIMEText(body, "plain", "utf-8"))

            # CC
            if cc:
                msg["Cc"] = ", ".join(cc)

            # Attachments
            if attachments:
                for attachment in attachments:
                    attachment_path = Path(attachment)
                    if not attachment_path.exists():
                        logger.warning(f"Attachment not found: {attachment}")
                        continue
                    with open(attachment_path, "rb") as f:
                        part = MIMEApplication(f.read(), Name=attachment_path.name)
                        part["Content-Disposition"] = f'attachment; filename="{attachment_path.name}"'
                        msg.attach(part)

            if dry_run:
                logger.info(f"[dry-run] built but did NOT send email to {recipient}")
                return DeliveryResult(
                    success=True,
                    recipient=recipient,
                    subject=subject,
                    sent_at=datetime.now(),
                    message_id="DRY-RUN",
                    response_body="dry-run: message built, not transmitted",
                )

            # Real send (only reached when dry_run is False).
            server = self.connect()
            server.sendmail(
                envelope_from,
                [recipient] + (cc or []),
                msg.as_string().encode("utf-8"),
            )
            server.quit()

            result = DeliveryResult(
                success=True,
                recipient=recipient,
                subject=subject,
                sent_at=datetime.now(),
                message_id=msg["Message-ID"],
                response_headers=dict(msg),
            )

            logger.info(f"Email sent successfully to {recipient}")
            return result

        except smtplib.SMTPException as e:
            logger.error(f"SMTP error: {e}")
            return DeliveryResult(
                success=False,
                recipient=recipient,
                subject=subject,
                sent_at=datetime.now(),
                error=str(e),
            )

        except Exception as e:
            logger.error(f"Delivery failed: {e}")
            return DeliveryResult(
                success=False,
                recipient=recipient,
                subject=subject,
                sent_at=datetime.now(),
                error=str(e),
            )

    def send_batch(
        self,
        recipients: list[str],
        subject: str,
        body: str,
        sender_name: str | None = None,
        sender_email: str | None = None,
        sender_address: str | None = None,
        cc: list[str] | None = None,
        attachments: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        dry_run: bool = True,
    ) -> list[DeliveryResult]:
        """Send emails to multiple recipients.

        Args:
            recipients: List of recipient email addresses.
            subject: The email subject.
            body: The email body.
            sender_name: The sender name.
            sender_email: The sender email.
            sender_address: The sender physical address.
            cc: CC recipients.
            attachments: List of attachment file paths.
            metadata: Additional metadata.

        Returns:
            A list of DeliveryResult objects.
        """
        results: list[DeliveryResult] = []

        for recipient in recipients:
            result = self.send(
                recipient=recipient,
                subject=subject,
                body=body,
                sender_name=sender_name,
                sender_email=sender_email,
                sender_address=sender_address,
                cc=cc,
                attachments=attachments,
                metadata=metadata,
                dry_run=dry_run,
            )
            results.append(result)

            # Small delay between real sends to avoid overwhelming the server.
            if not dry_run:
                time.sleep(0.5)

        return results
