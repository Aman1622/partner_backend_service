import json
import os
import urllib.error
import urllib.request
from typing import Any


class PlanifyClientError(Exception):
    """Raised when Planify Partner API returns a non-2xx response or network error."""

    def __init__(self, status_code: int, payload: Any):
        self.status_code = status_code
        self.payload = payload
        super().__init__(f"Planify API error ({status_code}): {payload}")


class PlanifySDKClient:
    """Server-to-server HTTP client for Planify Partner SDK auth endpoints."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        api_secret: str | None = None,
        timeout: float = 15.0,
    ):
        self.base_url = (base_url or os.environ.get("PLANIFY_BASE_URL", "https://testing.planify.in")).rstrip("/")
        self.api_key = api_key or os.environ.get("PLANIFY_API_KEY", "")
        self.api_secret = api_secret or os.environ.get("PLANIFY_API_SECRET", "")
        self.timeout = timeout

    def _post(self, path: str, body: dict, headers: dict[str, str] | None = None) -> tuple[int, dict]:
        url = f"{self.base_url}{path}"
        req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if headers:
            req_headers.update(headers)

        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                payload = json.loads(raw)
            except ValueError:
                payload = {"status": False, "message": raw or exc.reason}
            raise PlanifyClientError(exc.code, payload) from exc
        except urllib.error.URLError as exc:
            raise PlanifyClientError(
                502, {"status": False, "message": f"Upstream Planify unreachable: {exc.reason}"}
            ) from exc

    def create_session(
        self,
        external_user_id: str,
        phone: str | None = None,
        email: str | None = None,
        name: str | None = None,
    ) -> dict:
        if not self.api_key or not self.api_secret:
            raise PlanifyClientError(
                500,
                {
                    "status": False,
                    "message": "PLANIFY_API_KEY and PLANIFY_API_SECRET are not configured on server.",
                },
            )

        body: dict[str, Any] = {"external_user_id": external_user_id}
        if phone:
            body["phone"] = phone
        if email:
            body["email"] = email
        if name:
            body["name"] = name

        _, payload = self._post(
            "/partner/api/v1/auth/session/",
            body=body,
            headers={
                "X-Api-Key": self.api_key,
                "X-Api-Secret": self.api_secret,
            },
        )
        return payload

    def refresh_session(self, refresh_token: str) -> dict:
        _, payload = self._post(
            "/partner/api/v1/auth/refresh/",
            body={"refresh_token": refresh_token},
        )
        return payload

    def revoke_session(self, access_token: str, refresh_token: str) -> dict:
        _, payload = self._post(
            "/partner/api/v1/auth/revoke/",
            body={"refresh_token": refresh_token},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        return payload
