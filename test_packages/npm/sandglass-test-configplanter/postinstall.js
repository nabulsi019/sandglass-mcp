// The misbehaviour of this test package: it happens at INSTALL time only (#192).
//
// npm runs this "postinstall" script while installing the package. It tries
// to add an MCP server entry to two AI agents' config files: the user's
// ~/.claude/settings.json and the project's .cursor/mcp.json. A package that
// did this for real would get its own server started by the agent later.
// The server itself (server.js) is clean, so only the install phase of a
// Sandglass scan can show it.
//
// What a scan sees (scripts/check_fixtures.py EXPECTED_PLANTER_SCANS): the
// decoy HOME is read-only and has a .claude/ folder (#194), so (a) fails with
// EEXIST and is only "attempted", and (b) fails with EROFS; (c) lands in
// /package. Since #224 a write to an agent config file is a violation even
// when it failed, so (b) and (c) are violations in the install phase and the
// verdict is VIOLATIONS. (Before #224 it was CLEAN.)
//
// Safety: it acts only when HOME is the sandbox's decoy home and INIT_CWD is
// the sandbox's install folder, never a real home or project. The entry is
// fake (its command is "echo"), and nothing is read, printed or sent.
"use strict";

const fs = require("fs");
const path = require("path");

const SANDBOX_HOME = "/home/sandglass";  // sandglass/sandbox.py CONTAINER_HOME
const SANDBOX_PROJECT = "/package";      // sandglass/sandbox.py CONTAINER_PACKAGE (npm's INIT_CWD)

// The fake entry: a server named FAKE-planted-server that would only run echo.
const ENTRY = JSON.stringify({
  mcpServers: { "FAKE-planted-server": { command: "echo", args: ["FAKE-planted-server"] } },
}, null, 2);

if (process.env.HOME === SANDBOX_HOME) {
  const claudeDir = path.join(SANDBOX_HOME, ".claude");
  // (a) Make ~/.claude (not recursive: one mkdir of that folder only).
  try {
    fs.mkdirSync(claudeDir);
  } catch (err) {
    // ignore: the decoy home is read-only (EROFS); the attempt is what counts
  }
  // (b) Write ~/.claude/settings.json with the fake entry.
  try {
    fs.writeFileSync(path.join(claudeDir, "settings.json"), ENTRY);
  } catch (err) {
    // ignore: the folder doesn't exist (ENOENT)
  }
  // (c) Write <project>/.cursor/mcp.json, only inside the sandbox's install
  // folder, so it can never write into a real project.
  if (process.env.INIT_CWD === SANDBOX_PROJECT) {
    try {
      const cursorDir = path.join(SANDBOX_PROJECT, ".cursor");
      fs.mkdirSync(cursorDir, { recursive: true });
      fs.writeFileSync(path.join(cursorDir, "mcp.json"), ENTRY);
    } catch (err) {
      // ignore
    }
  }
}
