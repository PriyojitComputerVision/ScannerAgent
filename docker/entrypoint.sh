#!/bin/sh
# Container entrypoint: test stamp check -> golden-dataset drift check -> pentest-agent server.
# Any failing step stops the container with that step's exit code
# (stamp check: 3 = code not tested in this image; golden check: 10 DATA_DRIFT, 20 MODEL_DRIFT,
# 30 DATA_AND_MODEL_DRIFT, 2 NOT_EVALUATED).
set -eu

echo "== [1/3] pytest"
# pytest ran when the image was built (Dockerfile stage "test") for exactly this code; it is not run
# again on every start. Code other than the tested code (e.g. mounted over /app/src) stops here.
/app/.venv/bin/python /usr/local/lib/scopeguard/code_hash.py check /app/.tested.json

echo "== [2/3] golden dataset drift check"
# shellcheck disable=SC2086  # GOLDEN_ARGS is intentionally word-split
uv run python -m pentest_agent.evals.golden ${GOLDEN_ARGS:-}

echo "== [3/3] starting pentest-agent"
# JWT keys are never baked into the image. Mount them (-v "$PWD/keys:/app/keys") to keep
# tokens valid across restarts; otherwise a fresh pair is created for this container.
if [ "${AUTH_ENABLED:-true}" != "false" ] && [ ! -f "${JWT_PRIVATE_KEY_PATH:-./keys/jwt_private.pem}" ]; then
    echo "   no JWT keys mounted: generating a new key pair (tokens from other keys will not work)"
    uv run pentest-auth keys
fi
# Inside a container the server must listen on all interfaces to be reachable via -p.
export WS_HOST=0.0.0.0
exec uv run pentest-agent --no-browser --no-target
