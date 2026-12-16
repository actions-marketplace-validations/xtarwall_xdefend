import { createServer } from "node:http";
import { createLiveGuard as makeGuard } from "@xtarwall/xdefend";
import { createConsoleReporter } from "@xtarwall/xdefend-console";

const guard = makeGuard({
  mode: process.env.XDEFEND_MODE === "block" ? "block" : "observe",
  reporter: createConsoleReporter({ consoleUrl: process.env.XTARWALL_CONSOLE_URL, orgId: process.env.XTARWALL_ORG_ID, tripKey: process.env.XTARWALL_TRIP_KEY }),
});
const check = guard.express();

createServer((req, res) => check(req, res, () => res.end("hello"))).listen(3000);
