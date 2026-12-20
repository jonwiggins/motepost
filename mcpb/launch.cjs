// Only trusted host settings may choose a local identity and public peer.
// There are no relay options, token inputs, command strings or downloads.
"use strict";
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const home = process.env.MOTEPOST_HOME;
const peer = process.env.MOTEPOST_PEER || "";
const platform = { darwin: "darwin", linux: "linux", win32: "windows" }[process.platform];
const arch = { x64: "amd64", arm64: "arm64" }[process.arch];

function fail(message) {
  console.error("MotePost: " + message);
  process.exit(1);
}
if (!platform || !arch) fail("use the standalone client on this platform");
if (!home || !path.isAbsolute(home)) fail("set the absolute path of a provisioned private home");
if (!/^(mp1_[A-Za-z0-9_-]{86}|mp2_[A-Za-z0-9_-]{64})$/.test(peer)) {
  fail("configure one independently verified peer address");
}
const ext = platform === "windows" ? ".exe" : "";
const bin = path.join(__dirname, "motepost-" + platform + "-" + arch + ext);
const profile = peer.startsWith("mp2_") ? ["pq"] : [];
const result = spawnSync(bin, [...profile, "mcp", "--peer", peer], {
  stdio: "inherit", windowsHide: true, shell: false,
});
if (result.error) fail("could not start the packaged executable");
process.exitCode = result.status ?? 1;
