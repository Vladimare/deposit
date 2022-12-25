const addEntryForm = document.getElementById("add-entry-form");
const searchForm = document.getElementById("search-form");
const entriesTable = document.getElementById("entries");

addEntryForm.addEventListener("submit", (event) => {
  event.preventDefault();

  const name = event.target.elements.name.value;
  const login = event.target.elements.login.value;
  const password = event.target.elements.password.value;
  const url = event.target.elements.url.value;

  fetch("/entry", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      name: name,
      login: login,
      password: password,
      url: url,
    }),
  }).then(() => {
    event.target.reset();
    loadEntries();
  });
});

searchForm.addEventListener("submit", (event) => {
  event.preventDefault();

  const query = event.target.elements.query.value;

  fetch(`/entry/search?query=${query}`)
    .then((res) => res.json())
    .then((entries) => {
      displayEntries(entries);
    });
});

function loadEntries() {
  fetch("/entry")
    .then((res) => res.json())
    .then((entries) => {
      displayEntries(entries);
    });
}

function displayEntries(entries) {
  const entriesTableBody = entriesTable.querySelector("tbody");
  entriesTableBody.innerHTML = "";

  entries.forEach((entry) => {
    const row = document.createElement("tr");
    row.innerHTML = `
      <td>${entry.name}</td>
      <td>${entry.login}</td>
      <td>${entry.url}</td>
      <td>
        <button data-name="${entry.name}" class="edit-button">Edit</button>
        <button data-name="${entry.name}" class="delete-button">Delete</button>
      </td>
    `;
    entriesTableBody.appendChild(row);
  });

  const editButtons = entriesTableBody.querySelectorAll(".edit-button");
  editButtons.forEach((button) => {
    button.addEventListener("click", (event) => {
      const name = event.target.dataset.name;
      const row = event.target.parentNode.parentNode;
      const fields = row.querySelectorAll("td");
      fields[0].innerHTML = `<input type="text" value="${fields[0].textContent}" />`;
      fields[1].innerHTML = `<input type="text" value="${fields[1].textContent}" />`;
      fields[2].innerHTML = `<input type="text" value="${fields[2].textContent}" />`;
      fields[3].innerHTML = `
        <button data-name="${name}" class="save-button">Save</button>
        <button data-name="${name}" class="cancel-button">Cancel</button>
      `;
    });
  });

  const deleteButtons = entriesTableBody.querySelectorAll(".delete-button");
  deleteButtons.forEach((button) => {
    button.addEventListener("click", (event) => {
      const name = event.target.dataset.name;

      fetch(`/entry/${name}`, {
        method: "DELETE",
      }).then(() => {
        loadEntries();
      });
    });
  });

  const saveButtons = entriesTableBody.querySelectorAll(".save-button");
  saveButtons.forEach((button) => {
    button.addEventListener("click", (event) => {
      const name = event.target.dataset.name;
      const row = event.target.parentNode.parentNode;
      const fields = row.querySelectorAll("td");
      const newName = fields[0].querySelector("input").value;
      const login = fields[1].querySelector("input").value;
      const url = fields[2].querySelector("input").value;

      fetch(`/entry/${name}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          name: newName,
          login: login,
          url: url,
        }),
      }).then(() => {
        loadEntries();
      });
    });
  });

  const cancelButtons = entriesTableBody.querySelectorAll(".cancel-button");
  cancelButtons.forEach((button) => {
    button.addEventListener("click", (event) => {
      loadEntries();
    });
  });
}

loadEntries();
