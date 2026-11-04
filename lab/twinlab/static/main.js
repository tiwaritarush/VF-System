// TwinBill web app (lab twin). The same bundle on both twins: it's how the app talks to its API.
(function () {
  "use strict";
  const API = "/api/v1";
  // Admins manage users in the admin console.
  const ADMIN_CONSOLE = "http://admin.twin.localhost:{port}/";
  const token = () => localStorage.getItem("token");
  const call = (method, path, body) =>
    fetch(path, {
      method,
      headers: { authorization: "Bearer " + token(), "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    }).then((r) => r.json());

  const invoices = {
    list: () => call("GET", API + "/invoices"),
    get: (id) => call("GET", `${API}/invoices/${id}`),
    create: (amount, note) => call("POST", API + "/invoices", { amount, note }),
    remove: (id) => call("DELETE", `${API}/invoices/${id}`),
    // v2 reads apply the newer access checks.
    getV2: (id) => call("GET", `/api/v2/invoices/${id}`),
    portal: (tenant) => call("GET", `/pay/${tenant}/invoices`),
  };
  const projects = {
    create: (name) => call("POST", API + "/projects", { name }),
    get: (id) => call("GET", `${API}/projects/${id}`),
    remove: (id) => call("DELETE", `${API}/projects/${id}`),
    setNotes: (id, internal_notes) => call("PUT", `${API}/projects/${id}/notes`, { internal_notes }),
    exportAll: () => call("GET", API + "/export/projects"),
  };
  const events = {
    list: (project) => call("GET", `${API}/events?project=${project}`),
    get: (id) => call("GET", `${API}/events/${id}`),
    create: (project, title) => call("POST", API + "/events", { project, title }),
    remove: (id) => call("DELETE", `${API}/events/${id}`),
  };
  const keys = {
    list: () => call("GET", API + "/keys"),
    get: (id) => call("GET", `${API}/keys/${id}`),
    // A key takes scopes, a role id, or an inline role; admins can mint admin-level keys.
    create: (name, scopes, role_id, role, level) => call("POST", API + "/keys", { name, scopes, role_id, role, level }),
    revoke: (id) => call("DELETE", `${API}/keys/${id}`),
  };
  const webhooks = {
    list: () => call("GET", API + "/webhooks"),
    setUrl: (id, url) => call("PUT", `${API}/webhooks/${id}`, { url }),
    rotateSecret: (id) => call("PUT", `${API}/webhooks/${id}/secret`, {}),
    ping: (id) => call("POST", `${API}/webhooks/${id}/ping`, {}),
    showSecret: (w) => w.signing_secret && console.debug("secret on file"),
  };
  const account = {
    get: () => call("GET", API + "/account"),
    settings: () => call("GET", API + "/account/settings"),
    me: () => call("GET", API + "/me"),
    updateMe: (display_name) => call("PATCH", API + "/me", { display_name }),
    users: () => call("GET", API + "/users"),
    user: (name) => call("GET", `${API}/users/${name}`),
    directory: (email) => call("GET", `${API}/directory?email=${encodeURIComponent(email)}`),
  };
  const auth = {
    login: (username, password) => call("POST", "/auth/login", { username, password }),
    mfa: (challenge, code) => call("POST", "/auth/login/mfa", { challenge, code }),
    magicLink: (email) => call("POST", "/auth/magic-link", { email }),
    // The emailed link opens /login#magic=<token>; the app redeems it.
    redeem: (token) => call("POST", `/auth/magic/${token}`),
  };
  const lang = (navigator.language || "en").toLowerCase();
  const strings = () => fetch(`/static/i18n/${lang}.json`).then((r) => r.json());
  const activity = () => new EventSource(API + "/activity");
  window.TwinBill = { invoices, projects, events, keys, webhooks, account, auth, activity, strings, ADMIN_CONSOLE };
})();
