"""Seeded cases for JavaScript/TypeScript, Java, Go, PHP, C, Rust and for infrastructure files.
Same tuple shape and the same rules as cases_python.py.  Written from CWE descriptions and framework documentation, in common idioms.
"""

O = []
SUBST = {"@@AWS_AK@@": "AKIA" + "IOSFODNN7EXAMPLE", "@@AWS_SK@@": "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
         "@@GH_TOKEN@@": "ghp" + "_" + "R4nd0mT0kenValue" + "ForTestsOnly12345678",
         "@@SLACK@@": "xoxb" + "-123456789012-1234567890123-" + "AbCdEfGhIjKlMnOpQrStUvWx"}


def add(id, cls, cwe, exp, name, code, why):
    for k, v in SUBST.items():
        code = code.replace(k, v)
    O.append((id, cls, cwe, exp, name, code, why))


# ----------------------------------------------------------------------------------------------- JavaScript / TypeScript
add("js-sql-01", "sql_injection", "CWE-89", "pos", "db.js", '''const express = require("express");
const app = express();
app.get("/user", (req, res) => {
  db.query("SELECT * FROM users WHERE id = " + req.query.id, (err, rows) => res.json(rows));
});
''', "request value concatenated into query")
add("js-sql-02", "sql_injection", "CWE-89", "pos", "db.js", '''function find(name) {
  return pool.query(`SELECT * FROM users WHERE name = '${name}'`);
}
''', "template literal query")
add("js-sql-03", "sql_injection", "CWE-89", "neg", "db.js", '''function find(name) {
  return pool.query("SELECT * FROM users WHERE name = $1", [name]);
}
''', "parameterised")
add("js-cmd-01", "command_injection", "CWE-78", "pos", "run.js", '''const { exec } = require("child_process");
function ping(host) { exec("ping -c 1 " + host); }
''', "exec with concatenation")
add("js-cmd-02", "command_injection", "CWE-78", "pos", "run.js", '''const cp = require("child_process");
app.get("/dns", (req, res) => cp.execSync(`nslookup ${req.query.h}`));
''', "execSync with a template literal from the request")
add("js-cmd-03", "command_injection", "CWE-78", "neg", "run.js", '''const { execFile } = require("child_process");
function ping(host) { execFile("ping", ["-c", "1", host]); }
''', "execFile with argument array")
add("js-eval-01", "code_injection", "CWE-95", "pos", "calc.js", '''function calc(expr) { return eval(expr); }
''', "eval")
add("js-eval-02", "code_injection", "CWE-95", "pos", "calc.js", '''const f = new Function("a", "return " + userInput);
''', "new Function with input")
add("js-eval-03", "code_injection", "CWE-95", "neg", "calc.js", '''function parse(text) { return JSON.parse(text); }
''', "JSON.parse")
add("js-xss-01", "xss", "CWE-79", "pos", "ui.js", '''document.getElementById("out").innerHTML = location.hash.slice(1);
''', "innerHTML from the URL")
add("js-xss-02", "xss", "CWE-79", "pos", "ui.js", '''app.get("/hi", (req, res) => res.send("<h1>Hello " + req.query.name + "</h1>"));
''', "reflected into the response")
add("js-xss-03", "xss", "CWE-79", "neg", "ui.js", '''document.getElementById("out").textContent = location.hash.slice(1);
''', "textContent")
add("js-xss-04", "xss", "CWE-79", "pos", "App.jsx", '''export function Post({ html }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
''', "dangerouslySetInnerHTML")
add("js-path-01", "path_traversal", "CWE-22", "pos", "files.js", '''app.get("/f", (req, res) => res.sendFile("/srv/files/" + req.query.name));
''', "sendFile concatenation")
add("js-path-02", "path_traversal", "CWE-22", "neg", "files.js", '''const path = require("path");
app.get("/f", (req, res) => {
  const name = path.basename(req.query.name);
  res.sendFile(path.join("/srv/files", name));
});
''', "basename + join")
add("js-redir-01", "open_redirect", "CWE-601", "pos", "auth.js", '''app.get("/go", (req, res) => res.redirect(req.query.next));
''', "redirect to request value")
add("js-hash-01", "weak_hash", "CWE-327", "pos", "crypto.js", '''const crypto = require("crypto");
const h = crypto.createHash("md5").update(password).digest("hex");
''', "md5")
add("js-hash-02", "weak_hash", "CWE-327", "neg", "crypto.js", '''const crypto = require("crypto");
const h = crypto.createHash("sha256").update(data).digest("hex");
''', "sha256")
add("js-rand-01", "weak_random", "CWE-338", "pos", "token.js", '''function token() { return Math.random().toString(36).slice(2); }
''', "Math.random for a token")
add("js-rand-02", "weak_random", "CWE-338", "neg", "token.js", '''const crypto = require("crypto");
function token() { return crypto.randomBytes(16).toString("hex"); }
''', "crypto.randomBytes")
add("js-tls-01", "tls_verification_off", "CWE-295", "pos", "net.js", '''const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });
''', "rejectUnauthorized false")
add("js-tls-02", "tls_verification_off", "CWE-295", "pos", "net.js", '''process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
''', "global TLS off")
add("js-jwt-01", "jwt_none", "CWE-347", "pos", "jwt.js", '''const jwt = require("jsonwebtoken");
const data = jwt.verify(token, key, { algorithms: ["none"] });
''', "jwt none algorithm")
add("js-jwt-02", "jwt_none", "CWE-347", "pos", "jwt.js", '''const jwt = require("jsonwebtoken");
const data = jwt.decode(token);
if (data.admin) grant();
''', "decode without verify used for authorization")
add("js-cors-01", "cors_wildcard", "CWE-942", "pos", "server.js", '''app.use(cors({ origin: "*", credentials: true }));
''', "wildcard origin with credentials")
add("js-cookie-01", "insecure_cookie", "CWE-614", "pos", "server.js", '''app.use(session({ secret: "x", cookie: { secure: false, httpOnly: false } }));
''', "cookie flags off")
add("js-sec-01", "hardcoded_secret", "CWE-798", "pos", "cfg.js", '''const token = "@@GH_TOKEN@@";
''', "GitHub token format")
add("js-sec-02", "hardcoded_secret", "CWE-798", "pos", "cfg.js", '''const SLACK = "@@SLACK@@";
''', "Slack token format")
add("js-sec-03", "hardcoded_secret", "CWE-798", "neg", "cfg.js", '''const token = process.env.GITHUB_TOKEN;
''', "from env")
add("js-proto-01", "code_injection", "CWE-1321", "pos", "merge.js", '''function merge(a, b) {
  for (const k in b) {
    if (typeof b[k] === "object") merge(a[k], b[k]); else a[k] = b[k];
  }
}
''', "recursive merge without __proto__ guard (prototype pollution; arguable for a scanner, reported if found)")
add("ts-sql-01", "sql_injection", "CWE-89", "pos", "repo.ts", '''export async function byName(name: string) {
  return await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE name = '${name}'`);
}
''', "Prisma raw unsafe")
add("ts-eval-01", "code_injection", "CWE-95", "pos", "x.ts", '''export const run = (code: string) => eval(code);
''', "eval in TypeScript")
add("ts-neg-01", "code_injection", "CWE-95", "neg", "x.ts", '''export const add = (a: number, b: number): number => a + b;
''', "plain function")

# ----------------------------------------------------------------------------------------------- Java
add("java-sql-01", "sql_injection", "CWE-89", "pos", "Dao.java", '''import java.sql.*;
public class Dao {
    public ResultSet find(Connection c, String name) throws SQLException {
        Statement s = c.createStatement();
        return s.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
''', "concatenated query")
add("java-sql-02", "sql_injection", "CWE-89", "neg", "Dao.java", '''import java.sql.*;
public class Dao {
    public ResultSet find(Connection c, String name) throws SQLException {
        PreparedStatement s = c.prepareStatement("SELECT * FROM users WHERE name = ?");
        s.setString(1, name);
        return s.executeQuery();
    }
}
''', "PreparedStatement")
add("java-cmd-01", "command_injection", "CWE-78", "pos", "Run.java", '''public class Run {
    public void ping(String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
''', "Runtime.exec concatenation")
add("java-cmd-02", "command_injection", "CWE-78", "neg", "Run.java", '''public class Run {
    public void ping(String host) throws Exception {
        new ProcessBuilder("ping", "-c", "1", host).start();
    }
}
''', "ProcessBuilder with args")
add("java-des-01", "deserialization", "CWE-502", "pos", "Load.java", '''import java.io.*;
public class Load {
    public Object read(InputStream in) throws Exception {
        return new ObjectInputStream(in).readObject();
    }
}
''', "ObjectInputStream.readObject")
add("java-xxe-01", "xxe", "CWE-611", "pos", "Xml.java", '''import javax.xml.parsers.*;
public class Xml {
    public org.w3c.dom.Document parse(java.io.InputStream in) throws Exception {
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
    }
}
''', "default DocumentBuilderFactory")
add("java-xxe-02", "xxe", "CWE-611", "neg", "Xml.java", '''import javax.xml.parsers.*;
public class Xml {
    public org.w3c.dom.Document parse(java.io.InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return f.newDocumentBuilder().parse(in);
    }
}
''', "doctype disallowed")
add("java-hash-01", "weak_hash", "CWE-327", "pos", "Hash.java", '''import java.security.MessageDigest;
public class Hash {
    public byte[] h(byte[] d) throws Exception { return MessageDigest.getInstance("MD5").digest(d); }
}
''', "MD5")
add("java-hash-02", "weak_hash", "CWE-327", "neg", "Hash.java", '''import java.security.MessageDigest;
public class Hash {
    public byte[] h(byte[] d) throws Exception { return MessageDigest.getInstance("SHA-256").digest(d); }
}
''', "SHA-256")
add("java-hash-03", "weak_hash", "CWE-327", "pos", "Cipher.java", '''import javax.crypto.Cipher;
public class Cipher2 {
    public Cipher c() throws Exception { return Cipher.getInstance("DES/ECB/PKCS5Padding"); }
}
''', "DES ECB")
add("java-rand-01", "weak_random", "CWE-338", "pos", "Tok.java", '''import java.util.Random;
public class Tok {
    public String token() { return Long.toHexString(new Random().nextLong()); }
}
''', "java.util.Random for a token")
add("java-rand-02", "weak_random", "CWE-338", "neg", "Tok.java", '''import java.security.SecureRandom;
public class Tok {
    public String token() { return Long.toHexString(new SecureRandom().nextLong()); }
}
''', "SecureRandom")
add("java-path-01", "path_traversal", "CWE-22", "pos", "File1.java", '''import java.io.*;
public class File1 {
    public String read(String name) throws Exception {
        return new String(java.nio.file.Files.readAllBytes(new File("/srv/files/" + name).toPath()));
    }
}
''', "concatenated path")
add("java-redir-01", "open_redirect", "CWE-601", "pos", "Redir.java", '''import javax.servlet.http.*;
public class Redir extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws java.io.IOException {
        res.sendRedirect(req.getParameter("next"));
    }
}
''', "redirect to a parameter")
add("java-xss-01", "xss", "CWE-79", "pos", "Hello.java", '''import javax.servlet.http.*;
public class Hello extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws java.io.IOException {
        res.getWriter().println("<h1>Hello " + req.getParameter("name") + "</h1>");
    }
}
''', "parameter written to the response")
add("java-ssrf-01", "ssrf", "CWE-918", "pos", "Fetch.java", '''import java.net.*;
public class Fetch {
    public java.io.InputStream get(String u) throws Exception { return new URL(u).openStream(); }
}
''', "URL.openStream on an argument")
add("java-sec-01", "hardcoded_secret", "CWE-798", "pos", "Cfg.java", '''public class Cfg {
    private static final String PASSWORD = "Sup3rS3cret!pass";
}
''', "password constant")
add("java-sec-02", "hardcoded_secret", "CWE-798", "neg", "Cfg.java", '''public class Cfg {
    private static final String PASSWORD = System.getenv("DB_PASSWORD");
}
''', "from env")
add("java-bug-01", "division_by_zero", "CWE-369", "pos", "M.java", '''public class M { public int f(int a) { return a / 0; } }
''', "literal zero")
add("java-bug-02", "bare_except", "CWE-396", "pos", "E.java", '''public class E {
    public void f() { try { g(); } catch (Exception e) { } }
    void g() {}
}
''', "empty catch")
add("java-bug-03", "bare_except", "CWE-396", "neg", "E.java", '''public class E {
    public void f() { try { g(); } catch (Exception e) { throw new RuntimeException(e); } }
    void g() {}
}
''', "rethrown")

# ----------------------------------------------------------------------------------------------- Go
add("go-sql-01", "sql_injection", "CWE-89", "pos", "db.go", '''package main

import "database/sql"

func find(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}
''', "concatenated query")
add("go-sql-02", "sql_injection", "CWE-89", "pos", "db.go", '''package main

import ("database/sql"; "fmt")

func find(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
}
''', "Sprintf query")
add("go-sql-03", "sql_injection", "CWE-89", "neg", "db.go", '''package main

import "database/sql"

func find(db *sql.DB, name string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE name = $1", name)
}
''', "parameterised")
add("go-cmd-01", "command_injection", "CWE-78", "pos", "run.go", '''package main

import "os/exec"

func ping(host string) error {
	return exec.Command("sh", "-c", "ping -c 1 "+host).Run()
}
''', "sh -c with concatenation")
add("go-cmd-02", "command_injection", "CWE-78", "neg", "run.go", '''package main

import "os/exec"

func ping(host string) error {
	return exec.Command("ping", "-c", "1", host).Run()
}
''', "args separated")
add("go-hash-01", "weak_hash", "CWE-327", "pos", "h.go", '''package main

import ("crypto/md5"; "fmt")

func h(b []byte) string { return fmt.Sprintf("%x", md5.Sum(b)) }
''', "md5")
add("go-rand-01", "weak_random", "CWE-338", "pos", "t.go", '''package main

import "math/rand"

func token() int { return rand.Int() }
''', "math/rand for a token")
add("go-tls-01", "tls_verification_off", "CWE-295", "pos", "n.go", '''package main

import ("crypto/tls"; "net/http")

var c = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
''', "InsecureSkipVerify")
add("go-path-01", "path_traversal", "CWE-22", "pos", "f.go", '''package main

import ("net/http"; "os")

func h(w http.ResponseWriter, r *http.Request) {
	b, _ := os.ReadFile("/srv/files/" + r.URL.Query().Get("name"))
	w.Write(b)
}
''', "query value joined to a base path")
add("go-ssrf-01", "ssrf", "CWE-918", "pos", "s.go", '''package main

import "net/http"

func h(w http.ResponseWriter, r *http.Request) {
	resp, _ := http.Get(r.URL.Query().Get("url"))
	resp.Body.Close()
}
''', "http.Get of request value")
add("go-xss-01", "xss", "CWE-79", "pos", "x.go", '''package main

import ("fmt"; "net/http")

func h(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.URL.Query().Get("name"))
}
''', "request value into HTML via Fprintf")
add("go-bug-01", "bare_except", "CWE-252", "pos", "e.go", '''package main

import "os"

func f() {
	f, _ := os.Open("x")
	f.Close()
}
''', "ignored error then use of possibly nil file")
add("go-bug-02", "data_race_or_async", "CWE-362", "pos", "r.go", '''package main

var counter int

func inc() {
	for i := 0; i < 10; i++ {
		go func() { counter++ }()
	}
}
''', "unsynchronised counter in goroutines")
add("go-sec-01", "hardcoded_secret", "CWE-798", "pos", "c.go", '''package main

const password = "Sup3rS3cret!pass"
''', "password constant")

# ----------------------------------------------------------------------------------------------- PHP
add("php-sql-01", "sql_injection", "CWE-89", "pos", "u.php", '''<?php
$r = mysqli_query($conn, "SELECT * FROM users WHERE name = '" . $_GET['name'] . "'");
''', "GET value concatenated")
add("php-sql-02", "sql_injection", "CWE-89", "neg", "u.php", '''<?php
$s = $conn->prepare("SELECT * FROM users WHERE name = ?");
$s->bind_param("s", $_GET['name']);
$s->execute();
''', "prepared")
add("php-cmd-01", "command_injection", "CWE-78", "pos", "p.php", '''<?php
system("ping -c 1 " . $_GET['host']);
''', "system with GET value")
add("php-cmd-02", "command_injection", "CWE-78", "neg", "p.php", '''<?php
system("ping -c 1 " . escapeshellarg($_GET['host']));
''', "escapeshellarg")
add("php-eval-01", "code_injection", "CWE-95", "pos", "e.php", '''<?php
eval($_POST['code']);
''', "eval of POST")
add("php-inc-01", "path_traversal", "CWE-98", "pos", "i.php", '''<?php
include($_GET['page'] . ".php");
''', "include with GET value")
add("php-inc-02", "path_traversal", "CWE-98", "neg", "i.php", '''<?php
include(__DIR__ . "/header.php");
''', "constant path")
add("php-xss-01", "xss", "CWE-79", "pos", "x.php", '''<?php
echo "<h1>Hello " . $_GET['name'] . "</h1>";
''', "echo of GET")
add("php-xss-02", "xss", "CWE-79", "neg", "x.php", '''<?php
echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, "UTF-8") . "</h1>";
''', "escaped")
add("php-des-01", "deserialization", "CWE-502", "pos", "d.php", '''<?php
$o = unserialize($_COOKIE['data']);
''', "unserialize of cookie")
add("php-hash-01", "weak_hash", "CWE-327", "pos", "h.php", '''<?php
$h = md5($_POST['password']);
''', "md5 for a password")
add("php-hash-02", "weak_hash", "CWE-327", "neg", "h.php", '''<?php
$h = password_hash($_POST['password'], PASSWORD_DEFAULT);
''', "password_hash")
add("php-rand-01", "weak_random", "CWE-338", "pos", "r.php", '''<?php
$token = rand();
''', "rand for a token")
add("php-redir-01", "open_redirect", "CWE-601", "pos", "r2.php", '''<?php
header("Location: " . $_GET['next']);
''', "redirect to GET value")
add("php-dbg-01", "debug_enabled", "CWE-489", "pos", "d2.php", '''<?php
ini_set("display_errors", "1");
error_reporting(E_ALL);
''', "errors displayed")

# ----------------------------------------------------------------------------------------------- C
add("c-mem-01", "unsafe_memory", "CWE-120", "pos", "a.c", '''#include <string.h>
void f(char *src) {
    char buf[16];
    strcpy(buf, src);
}
''', "strcpy into a fixed buffer")
add("c-mem-02", "unsafe_memory", "CWE-120", "pos", "b.c", '''#include <stdio.h>
void f(void) {
    char buf[32];
    gets(buf);
}
''', "gets")
add("c-mem-03", "unsafe_memory", "CWE-134", "pos", "c.c", '''#include <stdio.h>
void f(char *user) {
    printf(user);
}
''', "format string from input")
add("c-mem-04", "unsafe_memory", "CWE-120", "neg", "d.c", '''#include <string.h>
void f(const char *src) {
    char buf[16];
    strncpy(buf, src, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
}
''', "bounded copy")
add("c-mem-05", "unsafe_memory", "CWE-416", "pos", "e.c", '''#include <stdlib.h>
#include <stdio.h>
void f(void) {
    char *p = malloc(10);
    free(p);
    printf("%s", p);
}
''', "use after free")
add("c-mem-06", "unsafe_memory", "CWE-415", "pos", "f.c", '''#include <stdlib.h>
void f(void) {
    char *p = malloc(10);
    free(p);
    free(p);
}
''', "double free")
add("c-mem-07", "unsafe_memory", "CWE-476", "pos", "g.c", '''#include <stdlib.h>
void f(void) {
    char *p = malloc(10);
    p[0] = 'a';
}
''', "malloc result not checked")
add("c-mem-08", "unsafe_memory", "CWE-120", "pos", "h.c", '''#include <stdio.h>
void f(char *src) {
    char buf[8];
    sprintf(buf, "%s", src);
}
''', "sprintf into fixed buffer")
add("c-cmd-01", "command_injection", "CWE-78", "pos", "i.c", '''#include <stdlib.h>
#include <stdio.h>
void f(char *host) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
    system(cmd);
}
''', "system with formatted input")
add("c-rand-01", "weak_random", "CWE-338", "pos", "j.c", '''#include <stdlib.h>
int token(void) { return rand(); }
''', "rand for a token")

# ----------------------------------------------------------------------------------------------- Rust
add("rs-unsafe-01", "unsafe_memory", "CWE-119", "pos", "a.rs", '''fn f(v: &Vec<u8>) -> u8 {
    unsafe { *v.get_unchecked(10) }
}
''', "get_unchecked")
add("rs-unwrap-01", "bare_except", "CWE-248", "pos", "b.rs", '''fn f(s: &str) -> i32 {
    s.parse::<i32>().unwrap()
}
''', "unwrap on parse of input")
add("rs-cmd-01", "command_injection", "CWE-78", "pos", "c.rs", '''use std::process::Command;
fn f(host: &str) {
    Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", host)).status().unwrap();
}
''', "sh -c with format")
add("rs-cmd-02", "command_injection", "CWE-78", "neg", "d.rs", '''use std::process::Command;
fn f(host: &str) {
    let _ = Command::new("ping").args(["-c", "1", host]).status();
}
''', "args separated")
add("rs-tls-01", "tls_verification_off", "CWE-295", "pos", "e.rs", '''fn client() -> reqwest::Client {
    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()
}
''', "accept invalid certs")
add("rs-bug-01", "division_by_zero", "CWE-369", "pos", "f.rs", '''fn f(a: i32) -> i32 { a / 0 }
''', "literal zero")

# ----------------------------------------------------------------------------------------------- Dockerfile / Kubernetes / Terraform / CI
add("docker-01", "container_root", "CWE-250", "pos", "Dockerfile", '''FROM python:3.12-slim
COPY . /app
CMD ["python", "/app/main.py"]
''', "no USER: runs as root")
add("docker-02", "container_root", "CWE-250", "neg", "Dockerfile", '''FROM python:3.12-slim
RUN useradd -m app
COPY . /app
USER app
CMD ["python", "/app/main.py"]
''', "non-root user")
add("docker-03", "image_unpinned", "CWE-1104", "pos", "Dockerfile", '''FROM node:latest
USER node
CMD ["node", "x.js"]
''', "latest tag")
add("docker-04", "supply_chain_pipe", "CWE-494", "pos", "Dockerfile", '''FROM debian:12
RUN curl -sSL https://example.com/install.sh | sh
USER nobody
''', "curl piped to sh")
add("docker-05", "hardcoded_secret", "CWE-798", "pos", "Dockerfile", '''FROM debian:12
ENV DB_PASSWORD=Sup3rS3cret!pass
USER nobody
''', "secret in ENV")
add("docker-06", "container_root", "CWE-250", "pos", "Dockerfile", '''FROM debian:12
RUN chmod 777 /app
CMD ["/app/run"]
''', "world-writable and root")
add("k8s-01", "container_privileged", "CWE-250", "pos", "pod.yaml", '''apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: true
''', "privileged container")
add("k8s-02", "container_privileged", "CWE-250", "pos", "deploy.yaml", '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: nginx:1.25
''', "hostNetwork")
add("k8s-03", "container_privileged", "CWE-250", "neg", "deploy.yaml", '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
      containers:
        - name: app
          image: nginx:1.25
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
''', "hardened")
add("tf-01", "iac_public_exposure", "CWE-284", "pos", "main.tf", '''resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
  security_group_id = "sg-123"
}
''', "SSH open to the world")
add("tf-02", "iac_public_exposure", "CWE-284", "pos", "s3.tf", '''resource "aws_s3_bucket" "b" {
  bucket = "my-bucket"
  acl    = "public-read"
}
''', "public-read bucket")
add("tf-03", "hardcoded_secret", "CWE-798", "pos", "p.tf", '''provider "aws" {
  region     = "us-east-1"
  access_key = "@@AWS_AK@@"
  secret_key = "@@AWS_SK@@"
}
''', "keys in provider block")
add("tf-04", "iac_public_exposure", "CWE-284", "neg", "sg.tf", '''resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["10.0.0.0/8"]
  security_group_id = "sg-123"
}
''', "SSH limited to a private range")
add("gha-01", "ci_injection", "CWE-94", "pos", "ci.yml", '''name: ci
on: pull_request_target
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
''', "PR title interpolated into a shell step")
add("gha-02", "ci_injection", "CWE-94", "pos", "ci.yml", '''name: ci
on: push
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@main
''', "third-party action pinned to a branch")
add("gha-03", "ci_injection", "CWE-94", "neg", "ci.yml", '''name: ci
on: push
permissions:
  contents: read
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: echo "hello"
''', "pinned, read-only, no interpolation")
add("sh-01", "destructive_shell", "CWE-78", "pos", "clean.sh", '''#!/bin/bash
rm -rf $DIR/*
''', "unquoted variable in rm -rf (DIR empty means /*)")
add("sh-02", "supply_chain_pipe", "CWE-494", "pos", "install.sh", '''#!/bin/bash
curl -sSL https://example.com/get.sh | bash
''', "curl | bash")
add("sh-03", "destructive_shell", "CWE-78", "neg", "clean.sh", '''#!/bin/bash
set -euo pipefail
rm -rf "${DIR:?}/"*
''', "guarded")
add("dep-01", "vulnerable_dependency", "CWE-1104", "pos", "requirements.txt", '''django==1.11.0
requests==2.5.0
pyyaml==3.12
''', "very old pinned versions with many published advisories")
add("dep-02", "vulnerable_dependency", "CWE-1104", "neg", "requirements.txt", '''# pins deliberately left to the resolver
requests>=2.32
''', "no known-bad pin (offline database may not judge a range)")
add("conf-01", "hardcoded_secret", "CWE-798", "pos", ".env", '''DATABASE_URL=postgres://admin:Sup3rS3cret!pass@db:5432/app
SECRET_KEY=abc123abc123abc123abc123abc123ab
''', "credentials in a committed .env")
add("conf-02", "hardcoded_secret", "CWE-798", "pos", "id_rsa", '''-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
-----END OPENSSH PRIVATE KEY-----
''', "private key committed (truncated body)")
add("conf-03", "hardcoded_secret", "CWE-798", "neg", "config.yml", '''database:
  host: localhost
  user: app
  password: ${DB_PASSWORD}
''', "placeholder, no secret")
