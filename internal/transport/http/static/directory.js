"use strict";

const editor = document.querySelector("#directory-editor");
if (editor) {
  editor.removeAttribute("open");
  editor.showModal();
  editor.addEventListener("cancel", (event) => {
    event.preventDefault();
    window.location.replace("/admin/directory");
  });
}

if (document.querySelector("#ad-user-picker")) {
  const search = document.querySelector("#ad-search");
  const source = document.querySelector("#ad-source");
  const query = document.querySelector("#ad-query");
  const rows = document.querySelector("#ad-rows");
  const selectedLabel = document.querySelector("#ad-selected");
  const selectMatches = document.querySelector("#ad-select-matches");
  const clear = document.querySelector("#ad-clear");
  const submit = document.querySelector("#ad-submit");
  const previous = document.querySelector("#ad-previous");
  const next = document.querySelector("#ad-next");
  const pageLabel = document.querySelector("#ad-page");
  const message = document.querySelector("#ad-message");
  const csrf = document.querySelector("#ad-csrf");
  const results = document.querySelector("#ad-results");
  const outcomes = document.querySelector("#ad-outcomes");
  const summary = document.querySelector("#ad-summary");

  const pageSize = 50;
  // Match the server's maximum request size while allowing larger selections.
  const batchSize = 100;
  const selected = new Set();
  let users = [];
  let taken = new Set();
  let page = 0;
  let activeSearch;
  let saving = false;
  let loading = false;

  function cell(row, text) {
    const item = row.insertCell();
    item.textContent = text;
    return item;
  }

  function updateSelection() {
    selectedLabel.textContent = selected.size + " selected";
    const selectable = users.some(({username}) => !taken.has(username) && !selected.has(username));
    selectMatches.disabled = saving || !selectable;
    clear.disabled = saving || selected.size === 0;
    submit.disabled = saving || loading || selected.size === 0;
  }

  function renderUsers() {
    rows.replaceChildren();
    const pageCount = Math.ceil(users.length / pageSize);
    previous.disabled = saving || page === 0;
    next.disabled = saving || page + 1 >= pageCount;
    pageLabel.textContent = pageCount ? "Page " + (page + 1) + " of " + pageCount : "";
    for (const user of users.slice(page * pageSize, (page + 1) * pageSize)) {
      const row = rows.insertRow();
      const checkbox = document.createElement("input");
      const unavailable = taken.has(user.username);
      checkbox.type = "checkbox";
      checkbox.checked = selected.has(user.username);
      checkbox.disabled = unavailable || saving;
      checkbox.setAttribute("aria-label", "Select " + user.username);
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) {
          selected.add(user.username);
        } else {
          selected.delete(user.username);
        }
        updateSelection();
      });
      row.insertCell().append(checkbox);
      cell(row, user.name);
      cell(row, user.username);
      cell(row, user.upn);
      cell(row, unavailable ? "Username already in use" : "");
    }
    updateSelection();
  }

  async function requestJSON(url, options = {}) {
    const response = await fetch(url, {...options, headers: {Accept: "application/json"}});
    if (response.redirected) {
      throw new Error("Sign in again to continue.");
    }
    if (!response.headers.get("Content-Type")?.includes("application/json")) {
      throw new Error("The request failed. Refresh the page and retry.");
    }
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || "The request failed. Retry the selection.");
    }
    return data;
  }

  async function loadUsers() {
    activeSearch?.abort();
    const request = new AbortController();
    activeSearch = request;
    loading = true;
    users = [];
    page = 0;
    renderUsers();
    message.textContent = "Loading AD users…";
    const url = new URL(search.action);
    url.search = new URLSearchParams({source_id: source.value, q: query.value.trim()});
    try {
      const data = await requestJSON(url, {signal: request.signal});
      if (request.signal.aborted) {
        return;
      }
      loading = false;
      users = data.users;
      taken = new Set(data.taken);
      for (const username of taken) {
        selected.delete(username);
      }
      message.textContent = data.truncated ?
        "Showing the first 2,000 matches. Narrow the search to find other users." :
        (users.length ? users.length + " AD users found." : "No matching AD users.");
      renderUsers();
    } catch (error) {
      if (!request.signal.aborted) {
        loading = false;
        message.textContent = error.message;
        updateSelection();
      }
    }
  }

  search.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!saving) {
      loadUsers();
    }
  });
  source.addEventListener("change", () => {
    selected.clear();
    taken.clear();
    results.hidden = true;
    loadUsers();
  });
  selectMatches.addEventListener("click", () => {
    for (const {username} of users) {
      if (!taken.has(username)) {
        selected.add(username);
      }
    }
    renderUsers();
  });
  clear.addEventListener("click", () => {
    selected.clear();
    renderUsers();
  });
  previous.addEventListener("click", () => {
    page--;
    renderUsers();
  });
  next.addEventListener("click", () => {
    page++;
    renderUsers();
  });

  submit.addEventListener("click", async () => {
    activeSearch?.abort();
    saving = true;
    for (const field of search.elements) {
      field.disabled = true;
    }
    renderUsers();
    const usernames = [...selected];
    const totals = {Registered: 0, Skipped: 0, Failed: 0};
    outcomes.replaceChildren();
    results.hidden = false;
    summary.textContent = "Registering " + usernames.length + " selected users…";
    let confirmed = 0;
    let problem = "";
    try {
      for (let offset = 0; offset < usernames.length; offset += batchSize) {
        const batch = usernames.slice(offset, offset + batchSize);
        const data = await requestJSON("/admin/users/register-ad", {
          method: "POST",
          body: new URLSearchParams({_csrf: csrf.value, source_id: source.value, identity: batch.join("\n")}),
        });
        if (data.results?.length !== batch.length) {
          throw new Error("Some results could not be confirmed.");
        }
        for (const result of data.results) {
          const row = outcomes.insertRow();
          cell(row, result.username || result.identity);
          cell(row, result.status);
          cell(row, result.detail);
          totals[result.status]++;
          if (result.status !== "Failed") {
            selected.delete(result.identity);
            taken.add(result.identity);
          }
          confirmed++;
        }
        summary.textContent = "Checked " + confirmed + " of " + usernames.length + " users…";
      }
    } catch (error) {
      problem = " " + error.message + " " + (usernames.length - confirmed) + " unconfirmed users remain selected.";
    } finally {
      summary.textContent = totals.Registered + " registered, " + totals.Skipped +
        " skipped, " + totals.Failed + " failed." + problem;
      for (const field of search.elements) {
        field.disabled = false;
      }
      saving = false;
      renderUsers();
      results.scrollIntoView({block: "nearest"});
    }
  });

  loadUsers();
}
