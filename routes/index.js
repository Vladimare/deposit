const express = require("express");
const router = express.Router();
const path = require("path");

router.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "../public/"));
});

const {
  addEntry,
  readEntries,
  searchEntries,
} = require("../entry");

router.post("/", (req, res) => {
  const { name, login, password, url } = req.body;
  addEntry(name, login, password, url);
  res.sendStatus(200);
});

//router.get("/", (req, res) => {
//  const entries = readEntries();
//  res.send(entries);
//});

router.get("/search", (req, res) => {
  const { query } = req.query;
  const entries = searchEntries(query);
  res.send(entries);
});

module.exports = router;
