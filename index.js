const express = require("express");
const app = express();

const entryRouter = require("./routes/entry");

app.use(express.json());
app.use("/entry", entryRouter);

app.listen(3000, () => {
  console.log("Server listening on port 3000");
});
