# Upstream's shared client ID. Set YOTO_CLIENT_ID to use your own client
# registered at https://dashboard.yoto.dev/ (it must allow the Authorization
# Code and Refresh Token grants, with http://localhost:8550/oauth_callback as
# an allowed callback URL).
DEFAULT_CLIENT_ID = "RslORm04nKbhf04qb91r2Pxwjsn3Hnd5"

CLIENT_ID = os.environ.get("YOTO_CLIENT_ID", "").strip() or DEFAULT_CLIENT_ID
