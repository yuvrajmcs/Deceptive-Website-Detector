// Behaviour shared by every page.
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const $ = id => document.getElementById(id);
const all = selector => [...document.querySelectorAll(selector)];

function store(key, value) {
  try {
    if (value === undefined) return localStorage.getItem(key);
    localStorage.setItem(key, value);
  } catch { /* storage is optional */ }
  return null;
}

function toast(message) {
  const item = document.createElement("p");
  item.textContent = message;
  $("toasts").append(item);
  setTimeout(() => item.remove(), 3200);
}
all("[data-toast]").forEach(button => button.addEventListener("click", () => toast(button.dataset.toast)));

// ------------------------------------------------------------------- theme
function toggleTheme() {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  store("theme", next);
}
all("[data-theme-toggle]").forEach(button => button.addEventListener("click", toggleTheme));

// ---------------------------------------------------------- command palette
const palette = $("palette"), paletteInput = $("palette-input");
const options = all("#palette-list li");
let chosen = 0;

const visible = () => options.filter(option => !option.hidden);
function choose(index) {
  const list = visible();
  chosen = list.length ? (index + list.length) % list.length : 0;
  options.forEach(option => option.setAttribute("aria-selected", option === list[chosen]));
  list[chosen]?.scrollIntoView({ block: "nearest" });
}
function openPalette() {
  if (palette.open) return palette.close();
  paletteInput.value = "";
  options.forEach(option => option.hidden = false);
  palette.querySelector(".palette-empty").hidden = true;
  palette.showModal();
  choose(0);
}
function run(option) {
  if (!option) return;
  palette.close();
  if (option.dataset.action === "theme") toggleTheme();
  else location.assign(option.dataset.href);
}
all("[data-palette]").forEach(button => button.addEventListener("click", openPalette));
addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    openPalette();
  }
});
paletteInput.addEventListener("input", () => {
  const wanted = paletteInput.value.trim().toLowerCase();
  options.forEach(option => option.hidden = !option.textContent.toLowerCase().includes(wanted));
  palette.querySelector(".palette-empty").hidden = visible().length > 0;
  choose(0);
});
paletteInput.addEventListener("keydown", event => {
  if (event.key === "ArrowDown") { event.preventDefault(); choose(chosen + 1); }
  if (event.key === "ArrowUp") { event.preventDefault(); choose(chosen - 1); }
  if (event.key === "Enter") run(visible()[chosen]);
});
options.forEach(option => option.addEventListener("click", () => run(option)));
palette.addEventListener("click", event => event.target === palette && palette.close());

// ------------------------------------------------------------------- menus
const menus = all("[data-menu]");
function closeMenus(except) {
  menus.forEach(button => {
    if (button === except) return;
    button.setAttribute("aria-expanded", "false");
    $(button.dataset.menu).hidden = true;
  });
}
menus.forEach(button => button.addEventListener("click", event => {
  event.stopPropagation();
  closeMenus(button);
  const panel = $(button.dataset.menu);
  panel.hidden = !panel.hidden;
  button.setAttribute("aria-expanded", !panel.hidden);
}));
addEventListener("click", () => closeMenus());
addEventListener("keydown", event => event.key === "Escape" && closeMenus());

// ------------------------------------------------------------------ sidebar
const shell = $("shell");
if (shell) {
  const nav = shell.querySelector(".sidebar nav"), pill = nav.querySelector(".nav-pill");
  const movePill = link => {
    pill.style.opacity = link ? 1 : 0;
    if (link) { pill.style.height = link.offsetHeight + "px"; pill.style.translate = `0 ${link.offsetTop}px`; }
  };
  const current = () => nav.querySelector("[aria-current]");
  nav.querySelectorAll("a").forEach(link => {
    link.addEventListener("pointerenter", () => movePill(link));
    link.addEventListener("focus", () => movePill(link));
  });
  nav.addEventListener("pointerleave", () => movePill(current()));
  const setCollapsed = on => {
    shell.classList.toggle("collapsed", on);
    $("collapse").setAttribute("aria-label", on ? "Expand sidebar" : "Collapse sidebar");
    setTimeout(() => movePill(current()), 260);
  };
  $("collapse").addEventListener("click", () => {
    const on = !shell.classList.contains("collapsed");
    setCollapsed(on);
    store("collapsed", on ? "1" : "0");
  });
  setCollapsed(store("collapsed") === "1");
  movePill(current());

  const openNav = on => { shell.classList.toggle("nav-open", on); $("scrim").hidden = !on; };
  $("open-nav").addEventListener("click", () => { openNav(true); nav.querySelector("a").focus(); });
  $("scrim").addEventListener("click", () => openNav(false));
  addEventListener("keydown", event => event.key === "Escape" && openNav(false));
}

// --------------------------------------------------------------------- tabs
all(".tabs").forEach(list => {
  const tabs = [...list.querySelectorAll("[role=tab]")], ink = list.querySelector(".tab-ink");
  const slide = () => {
    const on = tabs.find(tab => tab.getAttribute("aria-selected") === "true");
    if (!on || !ink) return;
    ink.style.width = on.offsetWidth + "px";
    ink.style.translate = `${on.offsetLeft}px ${on.offsetTop}px`;
    ink.style.height = on.offsetHeight + "px";
  };
  const select = tab => {
    tabs.forEach(other => {
      const on = other === tab;
      other.setAttribute("aria-selected", on);
      other.tabIndex = on ? 0 : -1;
      const panel = other.getAttribute("aria-controls");
      if (panel) $(panel).hidden = !on;
    });
    slide();
    list.dispatchEvent(new CustomEvent("tabchange", { detail: tab }));
  };
  tabs.forEach((tab, index) => {
    tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
    tab.addEventListener("click", () => select(tab));
    tab.addEventListener("keydown", event => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      if (!step) return;
      const next = tabs[(index + step + tabs.length) % tabs.length];
      select(next);
      next.focus();
    });
  });
  slide();
  new ResizeObserver(slide).observe(list);
});

// --------------------------------------------------------- history filtering
$("history-search")?.addEventListener("input", event => {
  const wanted = event.target.value.trim().toLowerCase();
  let shown = 0;
  all(".history tr[data-url]").forEach(row => {
    row.hidden = !row.dataset.url.includes(wanted);
    shown += !row.hidden;
  });
  $("history-empty").hidden = shown > 0;
});

// ------------------------------------------------- reveal on scroll, count up
function countUp(node) {
  const target = Number(node.dataset.count), began = performance.now();
  if (calm || !target) return;
  (function step(now) {
    const part = Math.max(0, Math.min(1, (now - began) / 900));
    node.textContent = Math.round(target * (1 - (1 - part) ** 3));
    if (part < 1) requestAnimationFrame(step);
  })(began);
}
const seen = new IntersectionObserver(entries => entries.forEach(entry => {
  if (!entry.isIntersecting) return;
  entry.target.classList.remove("waiting");
  entry.target.querySelectorAll("[data-count]").forEach(countUp);
  seen.unobserve(entry.target);
}), { threshold: 0 });
// Content is visible by default; only sections below the fold start hidden.
all(".reveal").forEach(section => {
  if (!calm && section.getBoundingClientRect().top > innerHeight) section.classList.add("waiting");
  seen.observe(section);
});
all(".content .stats").forEach(section => seen.observe(section));
