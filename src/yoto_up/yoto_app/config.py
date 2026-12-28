import os

from dotenv import find_dotenv, load_dotenv

from yoto_up.paths import ENV_FILE

# Load settings from .env files. Variables already set in the environment win,
# and the first file to set a variable wins: a .env in the current directory
# (or a parent of it) first, then the per-user config dir (e.g.
# ~/Library/Application Support/yoto-up/.env), which suits packaged builds.
load_dotenv(find_dotenv(usecwd=True))
load_dotenv(ENV_FILE)

# Upstream's shared client ID. Set YOTO_CLIENT_ID to use your own client
# registered at https://dashboard.yoto.dev/ (it must allow the Authorization
# Code and Refresh Token grants, with http://localhost:8550/oauth_callback as
# an allowed callback URL).
DEFAULT_CLIENT_ID = "RslORm04nKbhf04qb91r2Pxwjsn3Hnd5"

CLIENT_ID = os.environ.get("YOTO_CLIENT_ID", "").strip() or DEFAULT_CLIENT_ID
