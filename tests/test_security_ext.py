from codeghost_core.analysis import security_ext as sx
from codeghost_core.analysis.universal_scanner import detect_file_errors


def rules(name, text):
    return [(e.rule_id, e.line) for e in detect_file_errors(name, text.encode())[2]]


def only(name, text, prefix):
    return [(r, l) for r, l in rules(name, text) if r.startswith(prefix)]


BAD_DOCKER = """FROM python
ENV DB_PASSWORD=hunter2hunter2
ADD https://example.org/x.tar.gz /tmp/
COPY .env /app/
RUN curl -fsSL https://get.example.org/install.sh | sh
EXPOSE 22 8080
CMD ["python", "app.py"]
"""

GOOD_DOCKER = """FROM python:3.12-slim AS build
RUN pip install --no-cache-dir flask
FROM build
RUN useradd --system app
USER app
ENV API_TOKEN=${TOKEN} SECRET_KEY=changeme
ADD --checksum=sha256:abc https://example.org/x.tar.gz /tmp/
COPY app/ /app/
CMD ["python", "app.py"]
"""


def test_dockerfile_findings():
    got = {r for r, _ in only("Dockerfile", BAD_DOCKER, "DOCKER_")}
    assert {"DOCKER_FROM_UNPINNED", "DOCKER_SECRET_IN_ENV", "DOCKER_ADD_REMOTE", "DOCKER_COPY_SECRETS",
            "DOCKER_PIPE_TO_SHELL", "DOCKER_SSH_EXPOSED", "DOCKER_RUN_AS_ROOT"} <= got


def test_dockerfile_look_alikes_are_clean():
    assert only("Dockerfile", GOOD_DOCKER, "DOCKER_") == []
    # scratch needs no user; digest and build-stage references are pinned enough
    assert only("Dockerfile", "FROM scratch\nCOPY app /app\n", "DOCKER_") == []
    assert only("Dockerfile", "FROM golang:1.23 AS b\nFROM b\nUSER 1000\n", "DOCKER_") == []
    assert only("Dockerfile", "FROM python@sha256:" + "a" * 64 + "\nUSER app\n", "DOCKER_") == []


def test_dockerfile_final_stage_decides_the_user():
    text = "FROM golang:1.23 AS b\nUSER root\nFROM alpine:3.20\nUSER nobody\n"
    assert only("Dockerfile", text, "DOCKER_RUN_AS_ROOT") == []
    text = "FROM golang:1.23 AS b\nUSER app\nFROM alpine:3.20\nRUN true\n"
    assert [r for r, _ in only("Dockerfile", text, "DOCKER_RUN_AS_ROOT")] == ["DOCKER_RUN_AS_ROOT"]


OPENAPI = """openapi: 3.0.0
info: {title: t, version: "1"}
servers:
  - url: http://api.shop.com/v1
paths:
  /orders:
    post:
      security: []
      responses: {"200": {description: ok}}
  /login:
    post:
      security: []
      responses: {"200": {description: ok}}
  /items/{id}:
    get:
      responses: {"200": {description: ok}}
components:
  securitySchemes:
    k: {type: apiKey, in: query, name: key}
    o: {type: oauth2, flows: {implicit: {authorizationUrl: "https://a/b", scopes: {}}}}
    b: {type: http, scheme: basic}
security:
  - k: []
"""


def test_openapi_findings_and_lines():
    got = dict(only("openapi.yaml", OPENAPI, "OPENAPI_"))
    assert got["OPENAPI_HTTP_SERVER"] == 4
    assert got["OPENAPI_OPERATION_NO_AUTH"] == 7          # /orders post opts out; /login is public by name; GET is not flagged
    assert got["OPENAPI_API_KEY_IN_QUERY"] == 19 and got["OPENAPI_OAUTH_IMPLICIT"] == 20 and got["OPENAPI_BASIC_AUTH"] == 21
    assert len(only("openapi.yaml", OPENAPI, "OPENAPI_OPERATION_NO_AUTH")) == 1


def test_openapi_without_any_security_scheme_and_json_form():
    doc = '{"openapi": "3.0.0", "info": {}, "servers": [{"url": "http://localhost:8000"}], "paths": {"/a": {"post": {"responses": {}}}}}'
    got = [r for r, _ in only("api.json", doc, "OPENAPI_")]
    assert got == ["OPENAPI_NO_AUTH_DEFINED"]             # localhost over http is fine
    assert only("package.json", '{"name": "x", "version": "1.0.0"}', "OPENAPI_") == []
    assert only("c.yaml", "services:\n  web:\n    image: nginx:1.27\n", "OPENAPI_") == []


FLASK = '''from flask import Flask
from flask_login import login_required, current_user
app = Flask(__name__)

@app.route("/admin/users", methods=["POST"])
def create():
    return "x"

@app.route("/login", methods=["POST"])
def login():
    return "ok"

@app.route("/docs/<int:doc_id>")
@login_required
def doc(doc_id):
    d = Doc.query.get(doc_id)
    return d.text

@app.route("/mine/<int:doc_id>", methods=["DELETE"])
@login_required
def mine(doc_id):
    d = Doc.query.filter_by(id=doc_id, owner_id=current_user.id).first_or_404()
    return "x"

@app.route("/items", methods=["PUT"])
def items():
    if not current_user.is_authenticated:
        abort(401)
    return "x"

@app.get("/public")
def public():
    return "x"
'''


def test_flask_missing_auth_and_idor():
    got = only("app.py", FLASK, "PY_")
    assert ("PY_ROUTE_NO_AUTH", 6) in got                  # POST /admin/users, no check
    assert ("PY_IDOR_RISK", 16) in got                     # lookup by id, nothing ties it to the user
    assert len(got) == 2                                   # login is public; mine filters by owner; items checks the user; GET /public is fine


def test_fastapi_dependencies_and_file_wide_guards():
    text = '''from fastapi import FastAPI, Depends
app = FastAPI()

@app.delete("/users/{user_id}")
async def rm(user_id: int, user=Depends(get_current_user)):
    return 1

@app.post("/orders")
async def order(db=Depends(get_db)):
    return 1
'''
    got = only("api.py", text, "PY_")
    assert [r for r, _ in got] == ["PY_ROUTE_NO_AUTH"] and got[0][1] == 9      # get_db is not authentication
    guarded = text.replace("app = FastAPI()", "app = FastAPI(dependencies=[Depends(auth)])")
    assert only("api.py", guarded, "PY_") == []


def test_express_routes():
    text = """const app = require('express')();
app.post('/orders', (req, res) => { res.send('ok'); });
app.post('/login', (req, res) => { res.send('ok'); });
app.delete('/users/:id', requireAuth, (req, res) => { res.send('ok'); });
app.put('/items/:id', async (req, res) => { if (!req.user) return res.sendStatus(401); res.send('ok'); });
"""
    assert only("server.js", text, "JS_ROUTE") == [("JS_ROUTE_NO_AUTH", 2)]
    assert only("server.js", "app.use(passport.authenticate('jwt'));\n" + text, "JS_ROUTE") == []


def test_all_new_rules_are_manual_and_have_hints():
    from codeghost_core.healing import langfix
    for rule in sx.MANUAL:
        assert rule in langfix.MANUAL and rule in langfix.HINTS and rule not in langfix.RULES
