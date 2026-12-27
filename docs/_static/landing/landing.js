// Landing page behavior: the theme switch, the tab groups and the copy buttons. The text is all in
// the HTML, so the page reads fine when this script is blocked; the first tab of each group then
// stays shown.

const THEME_KEY = "ossiq-theme";
// Browser chrome color, <meta name="theme-color">.
const THEME_COLORS = { dark: "#1e1e1e", light: "#f5f2eb" };

const themeButtons = document.querySelectorAll("[data-theme-set]");

// ---------- theme ----------

// localStorage throws when site data is blocked; the choice then lasts for this visit only.
function storedTheme() {
  try {
    return localStorage.getItem(THEME_KEY);
  } catch {
    return null;
  }
}

function storeTheme(value) {
  try {
    localStorage.setItem(THEME_KEY, value);
  } catch {}
}

// The same lookup as the inline script in <head>, which runs first to avoid a flash.
let theme =
  storedTheme() || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");

function setTheme(next) {
  theme = next === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  for (const button of themeButtons) {
    button.setAttribute("aria-pressed", String(button.dataset.themeSet === theme));
  }
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", THEME_COLORS[theme]);
  storeTheme(theme);
}

for (const button of themeButtons) {
  button.addEventListener("click", () => setTheme(button.dataset.themeSet));
}
setTheme(theme);

// ---------- tabs ----------

/** Selects `tab` and shows only the panel it controls, within its own tab list. */
function selectTab(tab) {
  for (const other of tab.closest('[role="tablist"]').querySelectorAll('[role="tab"]')) {
    const selected = other === tab;
    other.setAttribute("aria-selected", String(selected));
    other.tabIndex = selected ? 0 : -1;
    document.getElementById(other.getAttribute("aria-controls")).hidden = !selected;
  }
}

for (const list of document.querySelectorAll('[role="tablist"]')) {
  const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
  for (const tab of tabs) tab.addEventListener("click", () => selectTab(tab));
  // Arrow keys wrap around; Home and End jump to the ends.
  list.addEventListener("keydown", (event) => {
    const here = tabs.indexOf(document.activeElement);
    const target = {
      ArrowRight: tabs[(here + 1) % tabs.length],
      ArrowLeft: tabs[(here - 1 + tabs.length) % tabs.length],
      Home: tabs[0],
      End: tabs[tabs.length - 1],
    }[event.key];
    if (!target || here < 0) return;
    event.preventDefault();
    target.focus();
    selectTab(target);
  });
}

// ---------- copy ----------

// The buttons start hidden: without this script, or on plain HTTP where browsers withhold the
// clipboard, they would do nothing.
if (navigator.clipboard) {
  for (const button of document.querySelectorAll("[data-copy]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(button.dataset.copy);
        button.textContent = "Copied";
        window.gtag?.("event", "copy_command", { command: button.dataset.copy });
      } catch {
        button.textContent = "Failed";
      }
      setTimeout(() => (button.textContent = "Copy"), 1500);
    });
  }
}
