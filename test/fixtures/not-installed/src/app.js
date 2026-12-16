import express from "express";

// TODO: mount the guard (app.use(guard.express())) once the routes settle
const app = express();
app.get("/", (req, res) => res.send("ok"));
app.listen(3000);
