// The audit form and the scan dialog, used by the dashboard and the product tour.
const form = $("scan-form"), input = $("url"), hint = $("hint");
const idleHint = hint.innerHTML;

// ------------------------------------------------------------ address field
function describeAddress(value) {
  const text = value.trim();
  if (!text) return ["", ""];
  if (/\s/.test(text)) return ["Addresses cannot contain spaces.", "bad"];
  if (/^(ftp|file|javascript|data):/i.test(text)) return ["Only http and https pages can be audited.", "bad"];
  if (!/^(https?:\/\/)?[^\/]+\.[^\/]{2,}/i.test(text)) return ["Enter a full domain, such as example.com.", ""];
  if (/^http:\/\//i.test(text)) return ["This address is not encrypted. It can still be audited.", ""];
  return ["Ready. Press Enter to run the audit.", "good"];
}
function note(text, tone) {
  if (text) hint.textContent = text;
  else hint.innerHTML = idleHint;
  hint.dataset.tone = tone || "";
}
input.addEventListener("input", () => note(...describeAddress(input.value)));
addEventListener("keydown", event => {
  if (event.key === "/" && document.activeElement !== input && !$("scanning").open) {
    event.preventDefault();
    input.focus();
  }
});
// ----------------------------------------------------------------- scanning
const dialog = $("scanning");
const messages = {
  open: "Opening the page",
  detect: "Inspecting content and layout",
  verify: "Testing behaviour",
  report: "Preparing the report",
};
let running = false, ticker = null, began = 0, seen_ = new Set();

// One log line per real event reported by the server.
function record(key, text) {
  if (seen_.has(key)) return;
  seen_.add(key);
  const line = document.createElement("li"), time = document.createElement("time");
  time.textContent = ((Date.now() - began) / 1000).toFixed(1) + "s";
  line.append(time, text);
  $("log").append(line);
  $("log").scrollTop = $("log").scrollHeight;
}
const plain = key => key.replaceAll("_", " ");

function startClock() {
  clearInterval(ticker);
  began = Date.now();
  $("elapsed").textContent = "0s";
  ticker = setInterval(() =>
    $("elapsed").textContent = Math.round((Date.now() - began) / 1000) + "s", 1000);
}

function showProgress(job) {
  const order = ["open", "detect", "verify", "report"];
  const stage = job.stage === "test" ? "verify" : job.stage;
  const now = Math.max(0, order.indexOf(stage));
  document.querySelectorAll("#steps li").forEach(item => {
    const at = order.indexOf(item.dataset.step);
    item.className = at < now ? "done" : at === now ? "now" : "";
  });
  const tests = Array.isArray(job.tests) ? job.tests : [];
  const found = Array.isArray(job.found) ? job.found : [];
  const share = [12, 35, 55, 92][now] + Math.min(tests.length * 5, now === 2 ? 30 : 0);
  $("bar").style.width = share + "%";
  if (now >= 1) record("loaded", "Page loaded in an isolated browser");
  if (now >= 2) record("found", found.length
    ? `Inspection flagged ${found.length} indicator${found.length > 1 ? "s" : ""}`
    : "Inspection flagged nothing");
  tests.forEach((name, i) => record("test" + i, `Testing ${plain(name)}`));
  if (now >= 3) record("report", "Assembling the report");
  const testing = job.stage === "test" && tests.at(-1);
  $("status").textContent = testing
    ? `Testing ${plain(testing)} behaviour` : (messages[stage] || "Working");
  new Set(found).forEach(key =>
    document.querySelector(`[data-flag="${key}"]`)?.classList.add("on"));
}

function fail(text, reportUrl = null) {
  running = false;
  clearInterval(ticker);
  dialog.classList.add("failed");
  $("scan-title").textContent = "Audit could not complete";
  $("scan-error").textContent = text;
  $("scan-error").hidden = false;
  $("status").textContent = "The audit could not finish";
  dialog.querySelector(".mascot").classList.add("mascot-sad");
  $("close-scan").textContent = "Try another address";
  const link = $("open-report");
  if (reportUrl) {
    link.href = reportUrl;
    link.textContent = "View failure report";
    link.hidden = false;
  } else {
    link.hidden = true;
  }
}

async function watch(jobId) {
  while (running) {
    const response = await fetch("/progress/" + jobId);
    if (!response.ok) throw new Error("lost");
    const job = await response.json();
    showProgress(job);
    if (job.done) {
      if (job.error) {
        record("failed", "Scan failed: " + job.error);
        return fail(job.error, job.report || null);
      }
      running = false;
      clearInterval(ticker);
      dialog.classList.add("solved");
      $("scan-title").textContent = "Audit complete";
      $("status").textContent = "Opening the report";
      $("bar").style.width = "100%";
      record("done", "Audit complete");
      toast("Audit complete");
      document.querySelectorAll("#steps li").forEach(item => item.className = "done");
      const link = $("open-report");
      link.href = job.report;
      link.textContent = "Open report";
      link.hidden = false;
      $("close-scan").textContent = "Stay here";
      link.focus();
      setTimeout(() => dialog.open && location.assign(job.report), 1200);
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 400));
  }
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (running) return dialog.showModal();
  if (!input.value.trim()) {
    note("Enter a website address to audit.", "bad");
    return input.focus();
  }
  dialog.className = "scanning";
  $("scan-url").textContent = input.value.trim();
  $("scan-error").hidden = true;
  $("open-report").hidden = true;
  $("scan-title").textContent = "Audit in progress";
  $("close-scan").textContent = "Hide";
  document.querySelectorAll("[data-flag]").forEach(node => node.classList.remove("on"));
  dialog.querySelector(".mascot").classList.remove("mascot-sad");
  seen_ = new Set();
  $("log").replaceChildren();
  dialog.showModal();
  running = true;
  startClock();
  record("start", "Requesting the page");
  showProgress({ stage: "open", found: [], tests: [] });
  try {
    const response = await fetch(form.action, {
      method: "POST", body: new FormData(form), headers: { Accept: "application/json" },
    });
    let data = {};
    try { data = await response.json(); } catch { data = {}; }
    if (!response.ok) return fail(data.error || `Server error (HTTP ${response.status}).`);
    await watch(data.job);
  } catch {
    fail("Lost contact with the scanner. Is the app still running?");
  }
});
$("close-scan").addEventListener("click", () => dialog.close());
dialog.addEventListener("close", () => {
  if (dialog.classList.contains("failed")) input.focus();
  if (running) note("The audit is still running. Press Run audit to watch it.", "");
});

// Sample pages: buttons on the dashboard, or ?sample= from the command palette.
function runSample(element) {
  input.value = element.dataset.url;
  form.requestSubmit();
}
all(".quick [data-sample]").forEach(button => button.addEventListener("click", () => runSample(button)));
const wanted = new URLSearchParams(location.search).get("sample");
if (wanted) {
  const match = document.querySelector(`[data-sample="${CSS.escape(wanted)}"]`);
  history.replaceState(null, "", location.pathname);
  if (match) runSample(match);
}
