"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

const root = __dirname;
const visitsFile = path.resolve(process.env.VISITS_FILE || path.join(root, ".visit-count.json"));
const passwordFile = path.resolve(process.env.ADMIN_PASSWORD_FILE || path.join(root, ".admin-password"));
const sessionLifetimeMs = 8 * 60 * 60 * 1000;
const sessions = new Map();
const indexHtml = fs.readFileSync(path.join(root, "index.html"));
const poster = fs.readFileSync(path.join(root, "images", "poster.jpg"));
const adminPassword = getAdminPassword();
const passwordHash = hash(adminPassword);
let visitCount = readVisitCount();

function hash(value) {
  return crypto.createHash("sha256").update(value).digest();
}

function getAdminPassword() {
  if (process.env.ADMIN_PASSWORD) {
    if (process.env.ADMIN_PASSWORD.length < 20) {
      throw new Error("ADMIN_PASSWORD must be at least 20 characters long.");
    }
    return process.env.ADMIN_PASSWORD;
  }

  try {
    const stored = fs.readFileSync(passwordFile, "utf8").trim();
    if (stored.length < 20) throw new Error("The stored admin password is invalid.");
    return stored;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  const generated = crypto.randomBytes(32).toString("base64url");
  fs.writeFileSync(passwordFile, `${generated}\n`, { flag: "wx", mode: 0o600 });
  return generated;
}

function readVisitCount() {
  try {
    const data = JSON.parse(fs.readFileSync(visitsFile, "utf8"));
    if (!Number.isSafeInteger(data.count) || data.count < 0) {
      throw new Error("Visit counter file must contain a non-negative integer count.");
    }
    return data.count;
  } catch (error) {
    if (error.code === "ENOENT") return 0;
    throw error;
  }
}

function saveVisitCount() {
  const temporary = `${visitsFile}.${process.pid}.tmp`;
  fs.mkdirSync(path.dirname(visitsFile), { recursive: true });
  fs.writeFileSync(temporary, `${JSON.stringify({ count: visitCount })}\n`, { mode: 0o600 });
  fs.renameSync(temporary, visitsFile);
}

function sendJson(response, status, value, headers = {}) {
  response.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...headers
  });
  response.end(JSON.stringify(value));
}

function sameOrigin(request) {
  const origin = request.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host === request.headers.host;
  } catch {
    return false;
  }
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = "";
    request.on("data", (chunk) => {
      body += chunk;
      if (Buffer.byteLength(body) > 4096) {
        const error = new Error("Request body is too large.");
        error.statusCode = 413;
        reject(error);
      }
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(body || "{}"));
      } catch {
        const error = new Error("Invalid JSON.");
        error.statusCode = 400;
        reject(error);
      }
    });
    request.on("error", reject);
  });
}

function getSession(request) {
  const cookie = request.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)owner_session=([a-f0-9]{64})(?:;|$)/);
  if (!match) return null;
  const expiry = sessions.get(match[1]);
  if (!expiry || expiry <= Date.now()) {
    sessions.delete(match[1]);
    return null;
  }
  return match[1];
}

function clearExpiredSessions() {
  const now = Date.now();
  for (const [token, expiry] of sessions) {
    if (expiry <= now) sessions.delete(token);
  }
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, "http://localhost");
  const route = `${request.method} ${url.pathname}`;

  try {
    if (route === "GET /api/visits") {
      sendJson(response, 200, { count: visitCount });
      return;
    }

    if (route === "POST /api/visit") {
      if (!sameOrigin(request)) {
        sendJson(response, 403, { error: "Forbidden." });
        return;
      }
      visitCount += 1;
      saveVisitCount();
      sendJson(response, 200, { count: visitCount });
      return;
    }

    if (route === "POST /api/admin/login") {
      if (!sameOrigin(request)) {
        sendJson(response, 403, { error: "Forbidden." });
        return;
      }
      const body = await readJson(request);
      const suppliedHash = hash(typeof body.password === "string" ? body.password : "");
      if (!crypto.timingSafeEqual(passwordHash, suppliedHash)) {
        sendJson(response, 401, { error: "Invalid credentials." });
        return;
      }
      const token = crypto.randomBytes(32).toString("hex");
      sessions.set(token, Date.now() + sessionLifetimeMs);
      const secure = process.env.COOKIE_SECURE === "true" ? "; Secure" : "";
      sendJson(response, 200, { authenticated: true }, {
        "Set-Cookie": `owner_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${sessionLifetimeMs / 1000}${secure}`
      });
      return;
    }

    if (route === "GET /api/admin/summary") {
      clearExpiredSessions();
      if (!getSession(request)) {
        sendJson(response, 401, { error: "Unauthorized." });
        return;
      }
      sendJson(response, 200, { count: visitCount });
      return;
    }

    if (route === "POST /api/admin/logout") {
      if (!sameOrigin(request)) {
        sendJson(response, 403, { error: "Forbidden." });
        return;
      }
      const token = getSession(request);
      if (token) sessions.delete(token);
      sendJson(response, 200, { loggedOut: true }, {
        "Set-Cookie": "owner_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
      });
      return;
    }

    if ((request.method === "GET" || request.method === "HEAD") &&
        (url.pathname === "/" || url.pathname === "/index.html")) {
      response.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin"
      });
      response.end(request.method === "HEAD" ? undefined : indexHtml);
      return;
    }

    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/images/poster.jpg") {
      response.writeHead(200, {
        "Content-Type": "image/jpeg",
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff"
      });
      response.end(request.method === "HEAD" ? undefined : poster);
      return;
    }

    sendJson(response, 404, { error: "Not found." });
  } catch (error) {
    if (error.statusCode) {
      sendJson(response, error.statusCode, { error: error.message });
      return;
    }
    console.error("Request failed.", error);
    sendJson(response, 500, { error: "Internal server error." });
  }
});

server.listen(Number(process.env.PORT) || 4173, "0.0.0.0", () => {
  console.log(`Portfolio listening on port ${server.address().port}`);
});
