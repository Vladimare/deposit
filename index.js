const express = require('express');
const app = express();
const port = 3000;

const entryRouter = require("./routes/entry");
const indexRouter = require("./routes/index");

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.use("/entry", entryRouter);
app.use("/", indexRouter);
app.use(express.static('public'));

//app.use('/', require('./routes'));

app.use((req, res, next) => {
  res.status(404).send("Sorry can't find that!");
});

app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).send('Something broke!');
});

app.listen(port, () => {
  console.log(`Server listening on port ${port}`);
});
