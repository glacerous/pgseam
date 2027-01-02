#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const REPO = "glacerous/pgseam";
const TOOL = "pgseam";
const VERSION = require("../package.json").version;

function resolveTarget() {
  const platformMap = { darwin: "darwin", linux: "linux", win32: "windows" };
  const archMap = { x64: "amd64", arm64: "arm64" };
  const goos = platformMap[process.platform];
  const goarch = archMap[process.arch];
  if (!goos || !goarch) {
    throw new Error(`Unsupported platform/arch: ${process.platform}/${process.arch}`);
  }
  const ext = goos === "windows" ? "zip" : "tar.gz";
  const binName = goos === "windows" ? `${TOOL}.exe` : TOOL;
  const archive = `${TOOL}_${VERSION}_${goos}_${goarch}.${ext}`;
  return { goos, goarch, ext, binName, archive };
}

function downloadBuffer(url, redirects = 5) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { "User-Agent": `${TOOL}-npm/${VERSION}` } }, (res) => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        if (redirects <= 0) {
          return reject(new Error(`Too many redirects fetching ${url}`));
        }
        return resolve(downloadBuffer(res.headers.location, redirects - 1));
      }
      if (res.statusCode !== 200) {
        res.resume();
        return reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
      }
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve(Buffer.concat(chunks)));
      res.on("error", reject);
    });
    req.on("error", reject);
  });
}

function parseChecksum(checksumsText, archive) {
  for (const raw of checksumsText.split(/\r?\n/)) {
    const m = raw.trim().match(/^([a-fA-F0-9]{64})\s+\*?(.+)$/);
    if (m && m[2] === archive) {
      return m[1].toLowerCase();
    }
  }
  throw new Error(`Checksum for ${archive} not found in checksums.txt`);
}

function getCacheDir() {
  const base = process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache");
  try {
    const dir = path.join(base, TOOL, `v${VERSION}`);
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  } catch {
    const dir = path.join(os.tmpdir(), `${TOOL}-v${VERSION}`);
    fs.mkdirSync(dir, { recursive: true });
    return dir;
  }
}

function extractArchive(archivePath, destDir, ext) {
  if (ext === "zip") {
    const t = spawnSync("tar", ["-xf", archivePath, "-C", destDir], { stdio: "pipe" });
    if (t.status === 0) return;
    const ps = spawnSync(
      "powershell",
      ["-NoProfile", "-Command", `Expand-Archive -LiteralPath '${archivePath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`],
      { stdio: "inherit" }
    );
    if (ps.status !== 0) {
      throw new Error(`Failed to extract ${archivePath}`);
    }
    return;
  }
  const t = spawnSync("tar", ["-xzf", archivePath, "-C", destDir], { stdio: "inherit" });
  if (t.status !== 0) {
    throw new Error(`Failed to extract ${archivePath}`);
  }
}

async function ensureBinary() {
  const { ext, binName, archive } = resolveTarget();
  const cacheDir = getCacheDir();
  const binPath = path.join(cacheDir, binName);
  if (fs.existsSync(binPath)) {
    return binPath;
  }

  const baseUrl = `https://github.com/${REPO}/releases/download/v${VERSION}`;
  const [checksumsBuf, archiveBuf] = await Promise.all([
    downloadBuffer(`${baseUrl}/checksums.txt`),
    downloadBuffer(`${baseUrl}/${archive}`),
  ]);

  const expected = parseChecksum(checksumsBuf.toString("utf8"), archive);
  const actual = crypto.createHash("sha256").update(archiveBuf).digest("hex");
  if (actual !== expected) {
    throw new Error(`SHA256 mismatch for ${archive}: expected ${expected}, got ${actual}`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), `${TOOL}-dl-`));
  try {
    const archivePath = path.join(tmpDir, archive);
    fs.writeFileSync(archivePath, archiveBuf);
    extractArchive(archivePath, tmpDir, ext);
    const extracted = path.join(tmpDir, binName);
    if (!fs.existsSync(extracted)) {
      throw new Error(`Expected binary ${binName} not found in ${archive}`);
    }
    fs.copyFileSync(extracted, binPath);
    if (process.platform !== "win32") {
      fs.chmodSync(binPath, 0o755);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  return binPath;
}

(async () => {
  try {
    const binPath = await ensureBinary();
    const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
    if (res.error) throw res.error;
    process.exit(res.status === null ? 1 : res.status);
  } catch (err) {
    console.error(`${TOOL}: ${err.message}`);
    process.exit(1);
  }
})();
