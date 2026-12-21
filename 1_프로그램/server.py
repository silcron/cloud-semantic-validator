"""Cloud Semantic Validator 로컬 서버 (Flask)

- web/ 폴더의 웹 서비스를 제공한다 (검증 엔진은 브라우저에서 실행).
- /api/llm : 브라우저 대신 LLM API를 호출하는 프록시. API 키는 환경변수(.env)에서만 읽고 브라우저로 보내지 않는다.
- LLM 키가 없어도 서비스의 온톨로지 검증 기능은 모두 동작한다 (질의응답은 규칙 기반 해석기 사용).

실행:  pip install flask   →   python server.py   →   http://127.0.0.1:8000
설정:  .env.example 을 .env 로 복사한 뒤 값을 채운다.
  LLM_PROVIDER = openai | anthropic | ollama
  LLM_API_KEY  = (openai/anthropic 키. ollama는 비워 둠)
  LLM_MODEL    = 모델 이름 (예: gpt-4o-mini, claude-sonnet-5-5, llama3.1)
  LLM_BASE_URL = (선택) OpenAI 호환 주소. ollama 기본값 http://127.0.0.1:11434/v1
"""
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"


def load_env(path: Path) -> None:
    """python-dotenv 없이 KEY=VALUE 형식의 .env 를 읽는다 (이미 있는 환경변수는 덮어쓰지 않음)."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


load_env(ROOT / ".env")
PROVIDER = os.environ.get("LLM_PROVIDER", "openai").lower()
API_KEY = os.environ.get("LLM_API_KEY", "")
DEFAULTS = {
    "openai": ("https://api.openai.com/v1", "gpt-4o-mini"),
    "ollama": ("http://127.0.0.1:11434/v1", "llama3.1"),
    "anthropic": ("https://api.anthropic.com/v1", "claude-sonnet-5-5"),
}
BASE_URL = os.environ.get("LLM_BASE_URL", DEFAULTS.get(PROVIDER, DEFAULTS["openai"])[0]).rstrip("/")
MODEL = os.environ.get("LLM_MODEL", DEFAULTS.get(PROVIDER, DEFAULTS["openai"])[1])
TIMEOUT = float(os.environ.get("LLM_TIMEOUT", "60"))
CONFIGURED = bool(API_KEY) or PROVIDER == "ollama"

app = Flask(__name__, static_folder=None)


@app.get("/")
def index():
    return send_from_directory(WEB, "index.html")


@app.get("/<path:path>")
def static_files(path):
    return send_from_directory(WEB, path)


@app.get("/api/llm/health")
def health():
    return jsonify({"configured": CONFIGURED, "provider": PROVIDER, "model": MODEL})


def _post(url: str, payload: dict, headers: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                 headers={"Content-Type": "application/json", **headers}, method="POST")
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8"))


@app.post("/api/llm")
def llm():
    if not CONFIGURED:
        return jsonify({"error": "LLM이 설정되지 않았습니다 (.env 의 LLM_PROVIDER / LLM_API_KEY 확인)"}), 503
    body = request.get_json(silent=True) or {}
    prompt = str(body.get("prompt", ""))
    if not prompt.strip():
        return jsonify({"error": "prompt가 비어 있습니다"}), 400
    if len(prompt) > 60000:
        return jsonify({"error": "prompt가 너무 깁니다"}), 413
    try:
        if PROVIDER == "anthropic":
            data = _post(f"{BASE_URL}/messages",
                         {"model": MODEL, "max_tokens": 1500, "temperature": 0,
                          "messages": [{"role": "user", "content": prompt}]},
                         {"x-api-key": API_KEY, "anthropic-version": "2023-06-01"})
            text = "".join(part.get("text", "") for part in data.get("content", []) if part.get("type") == "text")
        else:  # openai, ollama 등 OpenAI 호환 Chat Completions
            headers = {"Authorization": f"Bearer {API_KEY}"} if API_KEY else {}
            data = _post(f"{BASE_URL}/chat/completions",
                         {"model": MODEL, "temperature": 0, "messages": [{"role": "user", "content": prompt}]},
                         headers)
            text = data["choices"][0]["message"]["content"]
        return jsonify({"text": text, "model": MODEL})
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:300]
        return jsonify({"error": f"LLM API 오류 {e.code}: {detail}"}), 502
    except Exception as e:  # 네트워크 오류, 응답 형식 오류
        return jsonify({"error": f"LLM 호출 실패: {e}"}), 502


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Cloud Semantic Validator → http://127.0.0.1:{port}  (LLM: {PROVIDER} / {MODEL} / {'설정됨' if CONFIGURED else '미설정, 규칙 기반 해석기로 동작'})")
    app.run(host="127.0.0.1", port=port, debug=False)
