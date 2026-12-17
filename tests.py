import os
import tempfile
import unittest
from unittest.mock import patch

_tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp_db.close()
os.environ["PARTNER_DB_PATH"] = _tmp_db.name
os.environ["PARTNER_SECRET_KEY"] = "test-secret-key"
os.environ["PLANIFY_API_KEY"] = "pk_test_123"
os.environ["PLANIFY_API_SECRET"] = "sk_test_456"

import app as partner_app
from planify_client import PlanifyClientError


class PartnerBackendServiceTests(unittest.TestCase):
    def setUp(self):
        partner_app.init_db()
        self.client = partner_app.app.test_client()
        with partner_app.app.app_context():
            db = partner_app.get_db()
            db.execute("DELETE FROM partner_sdk_sessions")
            db.execute("DELETE FROM users")
            db.commit()

    def test_health(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["credentials_configured"])

    @patch("app.PlanifySDKClient.create_session")
    @patch("app.PlanifySDKClient.refresh_session")
    @patch("app.PlanifySDKClient.revoke_session")
    def test_signup_login_sdk_refresh_and_logout_flow(
        self, mock_revoke, mock_refresh, mock_create
    ):
        mock_create.return_value = {
            "access_token": "planify_access_1",
            "refresh_token": "planify_refresh_1",
            "user": {"id": 101, "phone": "+919876543210", "email": "a@example.com", "name": "Aman"},
            "partner": {"id": 12, "name": "Partner A"},
        }
        mock_refresh.return_value = {
            "status": True,
            "access_token": "planify_access_2",
            "refresh_token": "planify_refresh_2",
        }

        # 1. Signup
        signup_resp = self.client.post(
            "/api/auth/signup",
            json={
                "name": "Aman",
                "phone": "+919876543210",
                "email": "a@example.com",
                "password": "password123",
            },
        )
        self.assertEqual(signup_resp.status_code, 201)
        signup_data = signup_resp.get_json()
        self.assertTrue(signup_data["status"])
        self.assertEqual(signup_data["sdk_session"]["access_token"], "planify_access_1")
        self.assertNotIn("refresh_token", signup_data["sdk_session"])

        # 2. Login
        login_resp = self.client.post(
            "/api/auth/login",
            json={"identifier": "+919876543210", "password": "password123"},
        )
        self.assertEqual(login_resp.status_code, 200)
        partner_token = login_resp.get_json()["partner_token"]

        # 3. Refresh SDK token
        refresh_resp = self.client.post(
            "/api/sdk/refresh",
            headers={"Authorization": f"Bearer {partner_token}"},
        )
        self.assertEqual(refresh_resp.status_code, 200)
        self.assertEqual(refresh_resp.get_json()["access_token"], "planify_access_2")
        mock_refresh.assert_called_once_with("planify_refresh_1")

        # 4. Refresh fallback to create_session when refresh fails
        mock_refresh.side_effect = PlanifyClientError(401, {"status": False, "message": "Revoked"})
        mock_create.return_value = {
            "access_token": "planify_access_3",
            "refresh_token": "planify_refresh_3",
            "user": {"id": 101},
            "partner": {"id": 12, "name": "Partner A"},
        }
        fallback_resp = self.client.post(
            "/api/sdk/refresh",
            headers={"Authorization": f"Bearer {partner_token}"},
        )
        self.assertEqual(fallback_resp.status_code, 200)
        self.assertEqual(fallback_resp.get_json()["access_token"], "planify_access_3")

        # 5. Logout revokes session
        logout_resp = self.client.post(
            "/api/sdk/logout",
            headers={"Authorization": f"Bearer {partner_token}"},
            json={"sdk_access_token": "planify_access_3"},
        )
        self.assertEqual(logout_resp.status_code, 200)
        mock_revoke.assert_called_once_with(
            access_token="planify_access_3", refresh_token="planify_refresh_3"
        )


if __name__ == "__main__":
    unittest.main()
