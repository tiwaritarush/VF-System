// TwinBill admin console (admin.twin.localhost). Admin-only actions.
(function () {
  "use strict";
  const call = (method, path, body) =>
    fetch(path, {
      method,
      headers: { authorization: "Bearer " + localStorage.getItem("token"), "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    }).then((r) => r.json());
  window.Admin = {
    users: () => call("GET", "/api/v1/users"),
    setRole: (name, role) => call("PUT", `/api/v1/users/${name}/role`, { role }),
    deleteProject: (id) => call("DELETE", `/api/v2/projects/${id}`),
    exportProjects: () => call("GET", "/api/v1/export/projects"),
  };
})();
