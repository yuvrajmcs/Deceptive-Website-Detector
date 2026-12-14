// Product tour: the live demo, the navbar and hero motion.
$("hero-start").addEventListener("click", () => setTimeout(() => input.focus({ preventScroll: true }), 500));

// ---------------------------------------------------------------- live demo
const demoTabs = $("demo-tabs"), demoResult = $("demo-result");
if (demoTabs) {
  const idle = demoResult.innerHTML;
  let demoUrl = demoTabs.querySelector("[aria-selected=true]").dataset.url, ticket = 0;

  demoTabs.addEventListener("tabchange", event => {
    demoUrl = event.detail.dataset.url;
    $("demo-frame").src = "/demo/" + event.detail.dataset.sample;
    demoResult.innerHTML = idle;
    $("demo-run").disabled = false;
    ticket++;   // ignore a result that arrives for the previous sample
  });

  const add = (parent, tag, text, className) => {
    const node = document.createElement(tag);
    node.textContent = text;
    if (className) node.className = className;
    parent.append(node);
    return node;
  };
  const failDemo = (message, reportUrl = null) => {
    demoResult.replaceChildren();
    add(demoResult, "p", message, "alert");
    if (reportUrl) {
      add(demoResult, "a", "View failure report", "btn small").href = reportUrl;
    }
  };
  const showDemo = (data, link) => {
    demoResult.replaceChildren();
    add(demoResult, "p", data.summary, "demo-summary");
    const list = add(demoResult, "ul", "");
    const rows = data.findings.map(f => [f.title, f.evidence, f.verification.status])
      .concat(data.other_checks.map(c => [
        c.kind === "consent_rejection" ? "Cookie rejection" : c.title, c.observed_outcome, c.status]));
    rows.forEach(([title, evidence, status]) => {
      const row = add(list, "li", "");
      const words = add(row, "div", "");
      add(words, "strong", title);
      add(words, "small", evidence);
      const text = status.replaceAll("_", " ");
      add(row, "span", text[0].toUpperCase() + text.slice(1), "badge " + status);
    });
    add(demoResult, "a", "Open the full report", "btn small").href = link;
  };

  $("demo-run").addEventListener("click", async () => {
    const mine = ++ticket, button = $("demo-run");
    button.disabled = true;
    demoResult.replaceChildren();
    const note_ = add(demoResult, "p", "Auditing the page", "muted");
    [70, 100, 85, 92, 60].forEach(width => add(demoResult, "div", "", "skeleton").style.width = width + "%");
    try {
      const body = new FormData(form);
      body.set("url", demoUrl);
      let response = await fetch(form.action, { method: "POST", body, headers: { Accept: "application/json" } });
      let job = await response.json();
      if (!response.ok) throw new Error(job.error);
      const id = job.job;
      do {
        await new Promise(resolve => setTimeout(resolve, 500));
        job = await (await fetch("/progress/" + id)).json();
        if (mine !== ticket) return;
        note_.textContent = messages[job.stage === "test" ? "verify" : job.stage];
      } while (!job.done);
      if (job.error) {
        if (mine === ticket) failDemo(job.error, job.report || null);
        return;
      }
      showDemo(await (await fetch(job.report + "/json")).json(), job.report);
      toast("Audit complete");
    } catch (error) {
      if (mine === ticket) failDemo(error.message || "Lost contact with the scanner.");
    } finally {
      if (mine === ticket) button.disabled = false;
    }
  });
}

// ------------------------------------------------- navbar, parallax, steps
const navbar = $("navbar"), rail = $("rail");
function onScroll() {
  navbar.classList.toggle("shrunk", scrollY > 24);
  const box = rail.getBoundingClientRect();
  const done = Math.max(0, Math.min(1, (innerHeight * 0.7 - box.top) / box.height));
  rail.style.setProperty("--done", done);
  rail.querySelectorAll("li").forEach(item =>
    item.classList.toggle("lit", item.getBoundingClientRect().top < innerHeight * 0.7));
}
addEventListener("scroll", onScroll, { passive: true });
onScroll();

if (!calm) {
  addEventListener("pointermove", event => {
    const x = event.clientX / innerWidth - 0.5, y = event.clientY / innerHeight - 0.5;
    all("[data-depth]").forEach(card =>
      card.style.translate = `${x * card.dataset.depth}px ${y * card.dataset.depth}px`);
  }, { passive: true });
}
