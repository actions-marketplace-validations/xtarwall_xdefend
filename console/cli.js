#!/usr/bin/env node
// The xdefend command of @xtarwall/xdefend-console (`npx @xtarwall/xdefend-console login`). One subcommand today:
//   xdefend login   link this terminal's sign-in approval to the console account (device flow, login.js); stores nothing; sends only the product name.
import { runLogin, LOGIN_USAGE } from "./login.js";

const [cmd, ...rest] = process.argv.slice(2);
const io = { stdout: (s) => { process.stdout.write(s); }, stderr: (s) => { process.stderr.write(s); } };
if (cmd === "login") {
  // Ctrl+C: the same line and exit code as the Python port (nothing is ever stored, so there is nothing to undo)
  process.once("SIGINT", () => { process.stderr.write("xdefend login: stopped. Nothing was stored.\n"); process.exit(1); });
  process.exitCode = await runLogin(rest, process.env, io);
} else {
  (cmd === "help" || cmd === "--help" || cmd === "-h" ? io.stdout : io.stderr)(`XDefend console plug-in.\n${LOGIN_USAGE}\n`);
  process.exitCode = cmd === "help" || cmd === "--help" || cmd === "-h" ? 0 : 2;
}
