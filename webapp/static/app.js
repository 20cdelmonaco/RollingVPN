(function () {
  "use strict";

  const pill = document.getElementById("status-pill");

  function setText(id, value) {
    const el = document.getElementById(id);
    if (el && value !== undefined && value !== null) {
      el.textContent = value;
    }
  }

  function refresh() {
    fetch("/api/status", { headers: { Accept: "application/json" } })
      .then((resp) => (resp.ok ? resp.json() : null))
      .then((data) => {
        if (!data) return;

        if (pill) {
          pill.textContent = data.running ? "running" : "stopped";
          pill.classList.toggle("pill-on", !!data.running);
          pill.classList.toggle("pill-off", !data.running);
        }

        setText("stat-running", data.running ? "RUNNING" : "STOPPED");
        setText("stat-pid", "pid: " + (data.pid || "—"));
        if (data.external_ip) setText("stat-ip", data.external_ip);

        if (data.counts) {
          setText("stat-servers", data.counts.servers);
          setText("stat-proxies", data.counts.proxies);
          setText("stat-chains", data.counts.chains);
        }
        if (data.active_chain) setText("stat-chain", data.active_chain);
      })
      .catch(() => {});
  }

  refresh();
  setInterval(refresh, 5000);
})();
