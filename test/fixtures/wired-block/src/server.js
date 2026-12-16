import express from "express";
import { createLiveGuard, createDecoyGuard } from "@xtarwall/xdefend";

// a commented-out guard must not count: createLiveGuard({ mode: "observe" }).express()
const decoys = createDecoyGuard({
  routes: [{ decoyId: "d-route", path: "/admin-old" }],
  canaries: [{ decoyId: "d-key", sha256: process.env.CANARY_SHA256 }],
});
const guard = createLiveGuard({ mode: "block", decoys });

const app = express();
app.set("trust proxy", 1);
app.use(express.json());
app.use(
  guard.express(),
);
app.get("/", (req, res) => res.send("ok"));
app.listen(3000);
