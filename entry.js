const fs = require("fs");

const { encryptPassword, decryptPassword } = require("./crypto");

async function addEntry(name, login, password, url) {
  const encryptedPassword = await encryptPassword(password);
  const entry = {
    name: name,
    login: login,
    password: encryptedPassword,
    url: url,
  };

  const entries = readEntries();
  entries.push(entry);
  fs.writeFileSync("entries.json", JSON.stringify(entries));
}

function readEntries() {
  try {
    const entries = JSON.parse(fs.readFileSync("entries.json"));
    return entries;
  } catch (error) {
    return [];
  }
}

function searchEntries(query) {
  const entries = readEntries();
  const results = entries.filter((entry) =>
    Object.values(entry).some((value) =>
      typeof value === "string" ? value.includes(query) : false
    )
  );
  return results;
}

module.exports = {
  addEntry,
  readEntries,
  searchEntries,
};
