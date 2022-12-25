const express = require("express");
const app = express();

const entryRouter = require("./routes/entry");
const indexRouter = require("./routes/index");

app.use(express.json());
app.use("/entry", entryRouter);
app.use("/", indexRouter);

app.listen(3000, () => {
  console.log("Server listening on port 3000");
});
