"""Held-out cases: written AFTER the first benchmark run and after the rule changes it led to, and not used to tune anything.
They cover the same classes with different spellings, so they estimate how the fixes generalise.  The author still knows the rules,
so the numbers remain optimistic.  Tuple shape as in cases_python.py.
"""
H = []


def add(id, cls, cwe, exp, name, code, why):
    H.append((id, cls, cwe, exp, name, code, why))


add("h-py-sql-01", "sql_injection", "CWE-89", "pos", "views.py", '''from django.db import connection

def lookup(request):
    term = request.GET.get("q", "")
    with connection.cursor() as c:
        c.execute("SELECT id FROM items WHERE name LIKE '%" + term + "%'")
        return c.fetchall()
''', "Django cursor, concatenated LIKE")
add("h-py-sql-02", "sql_injection", "CWE-89", "pos", "repo.py", '''def by_status(conn, status):
    sql = "SELECT * FROM jobs WHERE status = '{}'".format(status)
    cur = conn.cursor()
    cur.execute(sql)
    return cur.fetchall()
''', "format into a variable then execute")
add("h-py-sql-03", "sql_injection", "CWE-89", "neg", "repo.py", '''def by_status(conn, status):
    cur = conn.cursor()
    cur.execute("SELECT * FROM jobs WHERE status = %(s)s", {"s": status})
    return cur.fetchall()
''', "named parameters")
add("h-py-cmd-01", "command_injection", "CWE-78", "pos", "tools.py", '''import os

def unzip(path):
    os.system(f"unzip -o {path} -d /tmp/out")
''', "os.system f-string")
add("h-py-cmd-02", "command_injection", "CWE-78", "pos", "tools.py", '''from subprocess import Popen

def run(cmd):
    return Popen(cmd, shell=True)
''', "from-import Popen with shell=True")
add("h-py-cmd-03", "command_injection", "CWE-78", "neg", "tools.py", '''from subprocess import run

def listing(path):
    return run(["ls", "-l", path], capture_output=True, text=True).stdout
''', "list args")
add("h-py-hash-01", "weak_hash", "CWE-327", "pos", "auth.py", '''import hashlib

def check_login(user, password):
    return user.pw_hash == hashlib.sha1(password.encode()).hexdigest()
''', "sha1 password check")
add("h-py-hash-02", "weak_hash", "CWE-327", "neg", "auth.py", '''import hashlib, os

def derive(password, salt=None):
    salt = salt or os.urandom(16)
    return salt, hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
''', "scrypt")
add("h-py-rand-01", "weak_random", "CWE-338", "pos", "ids.py", '''import random, string

def make_password():
    return "".join(random.choices(string.ascii_letters + string.digits, k=12))
''', "random.choices for a password")
add("h-py-tls-01", "tls_verification_off", "CWE-295", "pos", "client.py", '''import httpx

client = httpx.Client(verify=False)
''', "httpx verify False")
add("h-py-tls-02", "tls_verification_off", "CWE-295", "pos", "client.py", '''import urllib.request, ssl

def get(url):
    ctx = ssl._create_unverified_context()
    return urllib.request.urlopen(url, context=ctx).read()
''', "unverified context")
add("h-py-des-01", "deserialization", "CWE-502", "pos", "cache.py", '''import pickle, base64

def load_session(cookie):
    return pickle.loads(base64.b64decode(cookie))
''', "pickle of a cookie")
add("h-py-des-02", "deserialization", "CWE-502", "pos", "cfg.py", '''import yaml

def read(path):
    with open(path) as f:
        return yaml.load(f, Loader=yaml.Loader)
''', "yaml.Loader")
add("h-py-eval-01", "code_injection", "CWE-95", "pos", "x.py", '''def compute(formula, ctx):
    return eval(formula, {}, ctx)
''', "eval with empty globals (still unsafe)")
add("h-py-path-01", "path_traversal", "CWE-22", "pos", "srv.py", '''from flask import Flask, request

app = Flask(__name__)

@app.route("/dl")
def dl():
    with open(f"/srv/files/{request.args['f']}", "rb") as fh:
        return fh.read()
''', "f-string path from request")
add("h-py-ssrf-01", "ssrf", "CWE-918", "pos", "srv.py", '''import requests
from flask import request

def proxy():
    return requests.post(request.json["callback"], json={"ok": True}).status_code
''', "post to caller-supplied URL")
add("h-py-cfg-01", "debug_enabled", "CWE-489", "pos", "run.py", '''from myapp import create_app

app = create_app()
app.run(port=5000, debug=True)
''', "debug server")
add("h-js-sql-01", "sql_injection", "CWE-89", "pos", "api.js", '''router.get("/orders", async (req, res) => {
  const rows = await db.all("SELECT * FROM orders WHERE user = '" + req.query.user + "'");
  res.json(rows);
});
''', "sqlite all() concatenated")
add("h-js-cmd-01", "command_injection", "CWE-78", "pos", "img.js", '''const { exec } = require("child_process");
module.exports = (file) => exec(`convert ${file} out.png`, () => {});
''', "template literal exec")
add("h-js-xss-01", "xss", "CWE-79", "pos", "page.js", '''function show(msg) {
  $("#box").html(msg);
}
''', "jQuery html() with data")
add("h-js-xss-02", "xss", "CWE-79", "pos", "page.js", '''window.addEventListener("message", (e) => { document.body.innerHTML = e.data; });
''', "postMessage data to innerHTML")
add("h-js-tls-01", "tls_verification_off", "CWE-295", "pos", "net.js", '''const axios = require("axios");
const https = require("https");
axios.get(url, { httpsAgent: new https.Agent({ rejectUnauthorized: false }) });
''', "axios agent")
add("h-js-hash-01", "weak_hash", "CWE-327", "pos", "h.js", '''const crypto = require("crypto");
module.exports = (pw) => crypto.createHash("sha1").update(pw).digest("hex");
''', "sha1 password")
add("h-js-eval-01", "code_injection", "CWE-95", "pos", "t.js", '''setTimeout("doWork(" + id + ")", 100);
''', "string setTimeout")
add("h-java-sql-01", "sql_injection", "CWE-89", "pos", "Repo.java", '''import java.sql.*;
public class Repo {
    ResultSet byId(Connection c, String id) throws SQLException {
        return c.createStatement().executeQuery(String.format("SELECT * FROM t WHERE id = '%s'", id));
    }
}
''', "String.format query")
add("java-h-cmd-01", "command_injection", "CWE-78", "pos", "Sh.java", '''public class Sh {
    void run(String arg) throws Exception {
        Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", "echo " + arg});
    }
}
''', "sh -c with concatenation in an array")
add("h-java-xxe-01", "xxe", "CWE-611", "pos", "P.java", '''import javax.xml.stream.*;
public class P {
    XMLStreamReader r(java.io.InputStream in) throws Exception {
        return XMLInputFactory.newInstance().createXMLStreamReader(in);
    }
}
''', "StAX default factory")
add("h-java-des-01", "deserialization", "CWE-502", "pos", "D.java", '''import java.io.*;
public class D {
    Object read(byte[] b) throws Exception {
        try (ObjectInputStream o = new ObjectInputStream(new ByteArrayInputStream(b))) { return o.readObject(); }
    }
}
''', "try-with-resources readObject")
add("h-go-sql-01", "sql_injection", "CWE-89", "pos", "r.go", '''package main

import "database/sql"

func byID(db *sql.DB, id string) *sql.Row {
	return db.QueryRow("SELECT * FROM t WHERE id = " + id)
}
''', "QueryRow concatenation")
add("h-go-cmd-01", "command_injection", "CWE-78", "pos", "c.go", '''package main

import "os/exec"

func run(a string) ([]byte, error) {
	return exec.Command("bash", "-c", "echo "+a).Output()
}
''', "bash -c")
add("h-go-tls-01", "tls_verification_off", "CWE-295", "pos", "t.go", '''package main

import "crypto/tls"

var cfg = tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
''', "InsecureSkipVerify in a config")
add("h-php-sql-01", "sql_injection", "CWE-89", "pos", "q.php", '''<?php
$id = $_REQUEST['id'];
$res = $pdo->query("SELECT * FROM t WHERE id = $id");
''', "interpolated variable from REQUEST")
add("h-php-xss-01", "xss", "CWE-79", "pos", "o.php", '''<?php
print("Welcome, " . $_GET["user"]);
''', "print of GET")
add("h-php-inc-01", "path_traversal", "CWE-98", "pos", "inc.php", '''<?php
require_once $_GET["tpl"];
''', "require_once with GET")
add("h-c-mem-01", "unsafe_memory", "CWE-120", "pos", "m.c", '''#include <string.h>
void copy(const char *s) {
    char name[10];
    strcat(name, s);
}
''', "strcat into a fixed buffer")
add("h-c-mem-02", "unsafe_memory", "CWE-120", "pos", "n.c", '''#include <stdio.h>
void read_name(void) {
    char buf[16];
    scanf("%s", buf);
}
''', "unbounded scanf %s")
add("h-rs-cmd-01", "command_injection", "CWE-78", "pos", "x.rs", '''use std::process::Command;
fn go(a: &str) {
    Command::new("bash").args(["-c", &format!("echo {}", a)]).output().unwrap();
}
''', "bash -c with format")
add("h-docker-01", "container_root", "CWE-250", "pos", "Dockerfile", '''FROM ubuntu:22.04
RUN apt-get update && apt-get install -y curl
COPY app /app
ENTRYPOINT ["/app/run"]
''', "no USER")
add("h-docker-02", "image_unpinned", "CWE-1104", "pos", "Dockerfile", '''FROM alpine
USER nobody
CMD ["sh"]
''', "no tag at all")
add("h-k8s-01", "container_root", "CWE-250", "pos", "pod.yaml", '''apiVersion: v1
kind: Pod
metadata:
  name: x
spec:
  containers:
    - name: x
      image: busybox
      securityContext:
        runAsUser: 0
        allowPrivilegeEscalation: true
''', "root with escalation")
add("h-tf-01", "iac_public_exposure", "CWE-284", "pos", "net.tf", '''resource "aws_security_group" "web" {
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
''', "all ports open to the world")
add("h-gha-01", "ci_injection", "CWE-94", "pos", "build.yml", '''name: build
on: issue_comment
jobs:
  b:
    runs-on: ubuntu-latest
    steps:
      - run: ./check.sh "${{ github.event.comment.body }}"
''', "comment body into a shell step")
add("h-neg-01", "code_injection", "CWE-95", "neg", "util.py", '''import json

def load(text):
    return json.loads(text)

def total(items):
    return sum(i["price"] for i in items)
''', "ordinary code")
add("h-neg-02", "sql_injection", "CWE-89", "neg", "util.js", '''const rows = await db.query("SELECT * FROM users WHERE id = ?", [id]);
''', "parameterised JS")
add("h-neg-03", "unsafe_memory", "CWE-120", "neg", "ok.c", '''#include <stdio.h>
void f(const char *s) {
    char buf[32];
    snprintf(buf, sizeof buf, "%s", s);
}
''', "snprintf")
add("h-neg-04", "command_injection", "CWE-78", "neg", "ok.go", '''package main

import "os/exec"

func v() ([]byte, error) { return exec.Command("git", "--version").Output() }
''', "constant command")
add("h-neg-05", "container_root", "CWE-250", "neg", "Dockerfile", '''FROM gcr.io/distroless/static:nonroot
COPY app /app
USER nonroot
ENTRYPOINT ["/app"]
''', "distroless nonroot")
add("h-neg-06", "tls_verification_off", "CWE-295", "neg", "ok.py", '''import requests

def fetch(url):
    return requests.get(url, timeout=5, verify=True)
''', "verify=True")
add("h-neg-07", "weak_hash", "CWE-327", "neg", "ok.java", '''import java.security.MessageDigest;
public class Ok { byte[] h(byte[] d) throws Exception { return MessageDigest.getInstance("SHA-512").digest(d); } }
''', "SHA-512")
