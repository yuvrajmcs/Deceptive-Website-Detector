// Report page: filters, screenshot pins, the detail drawer and test replay.
const rows = all(".finding");
const search = $("search"), drawer = $("drawer");
const state = { pattern: "", status: "", text: "" };

function showTab(name) {
  document.querySelector(`[aria-controls="t-${name}"]`).click();
}

// ------------------------------------------------------------------ filters
function applyFilters() {
  let shown = 0;
  rows.forEach(row => {
    const match = (!state.pattern || row.dataset.pattern === state.pattern)
      && (!state.status || row.dataset.status === state.status)
      && (!state.text || row.textContent.toLowerCase().includes(state.text)
          || row.querySelector("template").content.textContent.toLowerCase().includes(state.text));
    row.hidden = !match;
    shown += match;
  });
  $("none-match").hidden = shown > 0 || !rows.length;
  if ($("clear-filters")) $("clear-filters").hidden = !(state.pattern || state.status || state.text);
  all("#pins button").forEach(pin => pin.hidden = rows[pin.dataset.i].hidden);
}
function setStatus(status) {
  state.status = status;
  all("[data-status][aria-pressed]").forEach(button =>
    button.setAttribute("aria-pressed", button.dataset.status === status));
  applyFilters();
}
all(".segments [data-status]").forEach(button =>
  button.addEventListener("click", () => setStatus(button.dataset.status)));
search?.addEventListener("input", () => { state.text = search.value.trim().toLowerCase(); applyFilters(); });
$("clear-filters")?.addEventListener("click", () => {
  state.pattern = state.text = "";
  search.value = "";
  setStatus("");
});
// Charts filter the findings list.
all("[data-filter]").forEach(mark => mark.addEventListener("click", () => {
  state.pattern = "";
  setStatus(mark.dataset.filter);
  showTab("findings");
}));
all("[data-only]").forEach(bar => bar.addEventListener("click", () => {
  state.pattern = bar.dataset.only;
  setStatus("");
  showTab("findings");
}));

// ------------------------------------------------------------------- drawer
let openRow = null;
function openDrawer(row) {
  openRow = row;
  $("drawer-body").replaceChildren(row.querySelector("template").content.cloneNode(true));
  drawer.showModal();
  point(row);
}
rows.forEach(row => row.querySelector("button").addEventListener("click", () => openDrawer(row)));
$("drawer-close").addEventListener("click", () => drawer.close());
drawer.addEventListener("click", event => event.target === drawer && drawer.close());

$("copy").addEventListener("click", async () => {
  const body = $("drawer-body");
  const text = [body.querySelector("h2").textContent, ...[...body.querySelectorAll("dt")]
    .map(term => `${term.textContent}: ${term.nextElementSibling.textContent.trim()}`)].join("\n");
  try {
    await navigator.clipboard.writeText(text);
    toast("Finding copied");
  } catch {
    toast("The browser blocked copying");
  }
});

// ---------------------------------------------------------- screenshot pins
const shot = $("shot");
const boxOf = row => row.dataset.box.split(",").map(Number);

function placePins() {
  $("shot-loading").hidden = true;
  rows.forEach((row, index) => {
    if (!row.dataset.box) return;
    const [x, y, width, height] = boxOf(row);
    const pin = document.createElement("button");
    pin.type = "button";
    pin.textContent = row.dataset.n;
    pin.dataset.i = index;
    pin.setAttribute("aria-label", "Open finding " + row.dataset.n);
    Object.assign(pin.style, {
      left: x / shot.naturalWidth * 100 + "%", top: y / shot.naturalHeight * 100 + "%",
      width: width / shot.naturalWidth * 100 + "%", height: height / shot.naturalHeight * 100 + "%",
    });
    pin.addEventListener("click", () => openDrawer(row));
    $("pins").append(pin);
  });
}
function point(row) {
  if (!shot || !row.dataset.box || !shot.clientHeight) return;
  all("#pins button").forEach(pin => pin.classList.toggle("on", rows[pin.dataset.i] === row));
  const frame = $("frame");
  frame.scrollTo({ top: boxOf(row)[1] / shot.naturalHeight * shot.clientHeight - frame.clientHeight / 3,
                   behavior: calm ? "auto" : "smooth" });
}
rows.forEach(row => ["pointerenter", "focusin"].forEach(type => row.addEventListener(type, () => point(row))));
if (shot) {
  const failed = () => {
    $("shot-loading").hidden = true;
    $("caption").textContent = "The screenshot could not be loaded.";
    shot.hidden = true;
  };
  if (shot.complete) shot.naturalWidth ? placePins() : failed();
  else {
    shot.addEventListener("load", placePins);
    shot.addEventListener("error", failed);
  }
}

// ------------------------------------------------------------------- extras
all("[data-replay]").forEach(button => button.addEventListener("click", () => {
  const steps = [...button.parentElement.querySelectorAll(".flow li")];
  button.disabled = true;
  steps.forEach(step => step.classList.add("waiting"));
  steps.forEach((step, index) => setTimeout(() => {
    step.classList.remove("waiting");
    if (index === steps.length - 1) button.disabled = false;
  }, 250 + index * 750));
}));
$("print").addEventListener("click", () => print());
