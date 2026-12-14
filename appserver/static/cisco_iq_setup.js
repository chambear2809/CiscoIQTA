require(["splunkjs/mvc", "splunk.util", "splunkjs/mvc/simplexml/ready!"], function (mvc, util) {
  "use strict";

  const mounted = new Promise((resolve) => {
    const existing = document.getElementById("cisco-iq-setup");
    if (existing) {
      resolve(existing);
      return;
    }
    const observer = new MutationObserver(() => {
      const mounted = document.getElementById("cisco-iq-setup");
      if (!mounted) return;
      clearTimeout(deadline);
      observer.disconnect();
      resolve(mounted);
    });
    const deadline = setTimeout(() => {
      observer.disconnect();
      resolve(null);
    }, 15000);
    observer.observe(document.body, { childList: true, subtree: true });
  });
  mounted.then(mount);

  function mount(root) {
    if (!root) return;

    const prefix = "cisco_iq_setup_";
    const inputPath = "data/inputs/cisco_iq";
    const credentialPath = "storage/passwords";
    const baseFeeds = ["assets", "coverages", "findings", "hardware_lifecycle", "software_lifecycle"];
    const catalogs = ["procedures", "security_advisories", "field_notices"];
    const service = mvc.createService({ owner: "nobody", app: "CiscoIQTA" });
    const managed = new Map();

    function element(tag, attributes = {}, ...children) {
      const node = document.createElement(tag);
      for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
      node.append(...children);
      return node;
    }

    function field(label, control, help) {
      const wrapper = element("div", { class: "ciq-field" }, element("label", { for: control.id }, label), control);
      if (help) {
        const id = control.id + "-help";
        control.setAttribute("aria-describedby", id);
        wrapper.append(element("p", { class: "ciq-help", id }, help));
      }
      return wrapper;
    }

    const connection = element("select", { id: "ciq-connection" }, element("option", { value: "" }, "Add a connection"));
    const account = element("input", { id: "ciq-account", required: "", maxlength: "120", placeholder: "e.g. Network operations" });
    const region = element("select", { id: "ciq-region", required: "" },
      element("option", { value: "US" }, "United States (US)"),
      element("option", { value: "EMEA" }, "Europe, Middle East and Africa (EMEA)"),
      element("option", { value: "APJC" }, "Asia Pacific, Japan and China (APJC)"));
    const token = element("input", {
      id: "ciq-token", type: "password", autocomplete: "new-password", required: "", spellcheck: "false",
    });
    const newTokenHelp = "Use a Cisco IQ token with read access. Splunk stores it encrypted.";
    const tokenField = field("API token", token, newTokenHelp);
    const index = element("input", { id: "ciq-index", value: "main", maxlength: "80", required: "" });
    const interval = element("input", {
      id: "ciq-interval", type: "number", value: "1", min: "1", max: "720", required: "",
    });
    const collectCatalogs = element("input", {
      id: "ciq-catalogs", type: "checkbox", "aria-describedby": "ciq-catalogs-help",
    });
    const advanced = element("details", { id: "ciq-advanced", class: "ciq-advanced" },
      element("summary", {}, "Advanced settings"),
      element("div", { class: "ciq-grid" },
        field("Destination index", index, "Choose an existing Splunk index. Dashboards default to main."),
        field("Collect every (hours)", interval, "From 1 to 720 hours (30 days).")),
      element("div", { class: "ciq-toggle" }, collectCatalogs,
        element("div", {},
          element("label", { for: collectCatalogs.id }, "Collect reference catalogs"),
          element("p", { id: "ciq-catalogs-help", class: "ciq-help" },
            "Adds procedure, advisory, and field notice details. Requires read access to those feeds."))));
    const submit = element("button", { id: "ciq-submit", class: "btn btn-primary", type: "submit", disabled: "" },
      "Save and start collection");
    const health = element("a", { id: "ciq-open-health", hidden: "" }, "Open Collection Health");
    const status = element("p", { id: "ciq-status", class: "ciq-status", role: "status", "aria-live": "polite" },
      "Loading connections…");
    const form = element("form", { id: "ciq-setup-form", autocomplete: "off" },
      field("Connection", connection),
      element("div", { class: "ciq-grid" },
        field("Account label", account, "This label identifies the connection in events and dashboards."),
        field("Cisco IQ region", region)),
      tokenField, advanced, element("div", { class: "ciq-actions" }, submit, health), status);
    root.replaceChildren(form);

    function say(message, kind = "") {
      status.textContent = message;
      status.dataset.kind = kind;
    }

    function setBusy(busy) {
      for (const control of form.elements) control.disabled = busy;
      form.setAttribute("aria-busy", String(busy));
    }

    async function request(path, method = "GET", data = {}) {
      const query = { output_mode: "json" };
      const result = await service.request(path, method, method === "GET" ? { ...data, ...query } : query,
        method === "POST" ? data : {});
      const body = result.data || result;
      return typeof body === "string" ? (body ? JSON.parse(body) : {}) : body;
    }

    function inputUrl(name) { return inputPath + "/" + encodeURIComponent(name); }
    function credentialUrl(name) { return credentialPath + "/" + encodeURIComponent(":" + name + ":"); }
    function responseStatus(error) { return Number(error?.status || error?.response?.status); }
    function newName() {
      const bytes = window.crypto.getRandomValues(new Uint8Array(16));
      return prefix + Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
    }
    function isDisabled(value) { return [true, 1, "1", "true"].includes(value); }

    function setHealth(value) {
      health.hidden = !value;
      if (value) {
        const query = new URLSearchParams({
          "form.index": value.index, "form.account": value.account, "form.region": value.region,
        });
        health.href = util.make_url("/app/CiscoIQTA/cisco_iq_collection_health") + "?" + query;
      }
    }

    function selectConnection(name) {
      const saved = managed.get(name);
      account.value = saved?.account || "";
      region.value = saved?.region || "US";
      index.value = saved?.index || "main";
      interval.value = saved ? String(Number(saved.interval || 3600) / 3600) : "1";
      collectCatalogs.checked = Boolean(saved && String(saved.endpoints).split(",").some((feed) => catalogs.includes(feed)));
      token.value = "";
      token.required = !saved?.credential_name;
      document.getElementById("ciq-token-help").textContent = token.required
        ? newTokenHelp : "Leave blank to keep the saved token.";
      submit.textContent = saved ? "Save changes" : "Save and start collection";
      setHealth(saved);
    }

    function putConnection(name, saved) {
      managed.set(name, saved);
      let option = Array.from(connection.options).find((item) => item.value === name);
      if (!option) {
        option = element("option", { value: name });
        connection.append(option);
      }
      option.textContent = saved.account + " (" + saved.region + ")";
    }

    async function load() {
      const result = await request(inputPath, "GET", { count: 0 });
      for (const entry of result.entry || []) {
        if (entry.name.startsWith(prefix)) putConnection(entry.name, entry.content);
      }
    }

    async function removeOwnedCredential(name) {
      if (name?.startsWith(prefix)) await request(credentialUrl(name), "DELETE");
    }

    form.addEventListener("invalid", (event) => {
      if (advanced.contains(event.target)) advanced.open = true;
    }, true);
    connection.addEventListener("change", () => {
      selectConnection(connection.value);
      say("");
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      account.value = account.value.trim();
      index.value = index.value.trim();
      if (!form.reportValidity()) return;

      const editing = managed.has(connection.value);
      const name = editing ? connection.value : newName();
      const suppliedToken = token.value.trim();
      if (!suppliedToken && !editing) {
        say("Enter a Cisco IQ API token.", "error");
        token.focus();
        return;
      }
      const payload = {
        account: account.value, region: region.value, index: index.value,
        interval: String(Number(interval.value) * 3600),
        endpoints: (collectCatalogs.checked ? [...baseFeeds, ...catalogs] : baseFeeds).join(","),
      };
      setBusy(true);
      say("Saving connection…");

      try {
        let selectedIndex;
        try {
          selectedIndex = await request("data/indexes/" + encodeURIComponent(payload.index));
        } catch {
          advanced.open = true;
          say("Choose a Splunk index you can access.", "error");
          return;
        }
        if (!selectedIndex.entry?.length || isDisabled(selectedIndex.entry[0].content.disabled)) {
          advanced.open = true;
          say("Choose an active Splunk index.", "error");
          return;
        }

        const old = editing ? (await request(inputUrl(name))).entry?.[0]?.content : null;
        if (editing && !old) throw new Error("Saved Cisco IQ input no longer exists.");
        const previous = old?.credential_name;
        const credential = suppliedToken ? newName() : previous;
        if (!credential) {
          token.required = true;
          say("Enter a Cisco IQ API token for this connection.", "error");
          return;
        }
        const changes = { ...payload, credential_name: credential };

        if (suppliedToken) {
          try {
            await request(credentialPath, "POST", { name: credential, password: suppliedToken });
          } catch (error) {
            // A storage write may have completed before its response was lost.
            await removeOwnedCredential(credential).catch(() => {});
            throw error;
          }
        }
        try {
          await request(editing ? inputUrl(name) : inputPath, "POST",
            editing ? changes : { ...changes, name, sourcetype: "cisco:ig:collection" });
        } catch (error) {
          // A lost save response can arrive after Splunk updated the stanza.
          if (suppliedToken) {
            let referenced;
            try {
              const current = await request(inputUrl(name));
              referenced = current.entry?.[0]?.content?.credential_name === credential;
            } catch (lookupError) {
              if (responseStatus(lookupError) === 404) referenced = false;
            }
            if (referenced === false) {
              await removeOwnedCredential(credential).catch(() => {});
            }
          }
          throw error;
        }

        putConnection(name, { ...old, ...changes });
        connection.value = name;
        selectConnection(name);
        let message = isDisabled(old?.disabled) ? "Changes saved. This input is disabled."
          : editing ? "Changes saved." : "Connection saved. Splunk will start collection automatically.";
        if (payload.index !== "main") {
          message += " Set Index to '" + payload.index + "' on the dashboards.";
        }
        say(message, "success");
        if (suppliedToken && previous?.startsWith(prefix)) {
          await removeOwnedCredential(previous).catch(() => {
            let cleanup = "Connection saved. Splunk could not remove the previous credential.";
            if (payload.index !== "main") {
              cleanup += " Set Index to '" + payload.index + "' on the dashboards.";
            }
            say(cleanup, "success");
          });
        }
      } catch {
        say("Could not save the connection. Check Splunk permissions and try again.", "error");
      } finally {
        setBusy(false);
      }
    });

    if (location.protocol !== "https:" && !["localhost", "127.0.0.1", "[::1]", "::1"].includes(location.hostname)) {
      setBusy(true);
      say("Open Splunk Web over HTTPS to configure Cisco IQ.", "error");
      return;
    }
    setBusy(true);
    load().then(() => {
      say("");
      setBusy(false);
    }).catch(() => say("Could not load connections. Check Splunk permissions and reload the page.", "error"));
  }
});
