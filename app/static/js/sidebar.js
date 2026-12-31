(function () {
  const storageKey = "kaya.sidebar.openMenus";
  const collapseStorageKey = "kaya.sidebar.collapsed";
  const dashboardPath = "/dashboard";
  const menus = Array.from(document.querySelectorAll("[data-sidebar-menu]"));
  const resetLinks = Array.from(document.querySelectorAll("[data-reset-sidebar]"));
  const collapseButton = document.querySelector("[data-sidebar-collapse]");
  const mobileToggle = document.querySelector("[data-mobile-nav-toggle]");
  const mobileOverlay = document.querySelector("[data-mobile-nav-overlay]");
  const mobilePageTitle = document.querySelector("[data-mobile-page-title]");
  const sidebar = document.querySelector("#app-navigation");
  let flyout = null;
  let flyoutOwner = null;
  let flyoutCloseTimer = null;

  function setCollapsed(collapsed) {
    document.body.classList.toggle("sidebar-collapsed", collapsed);
    localStorage.setItem(collapseStorageKey, collapsed ? "1" : "0");
    if (collapseButton) {
      collapseButton.classList.toggle("is-collapsed", collapsed);
      collapseButton.title = collapsed ? "Expand sidebar" : "Collapse sidebar";
      collapseButton.setAttribute("aria-label", collapseButton.title);
      collapseButton.setAttribute("aria-expanded", collapsed ? "false" : "true");
    }
  }

  function saveState() {
    const openMenus = menus
      .filter((menu) => menu.open)
      .map((menu) => menu.dataset.sidebarMenu);
    localStorage.setItem(storageKey, JSON.stringify(openMenus));
  }

  function isCollapsed() {
    return document.body.classList.contains("sidebar-collapsed");
  }

  function isMobileNav() {
    return window.matchMedia("(max-width: 1023px)").matches;
  }

  function setMobileNav(open) {
    const shouldOpen = Boolean(open && isMobileNav());
    document.body.classList.toggle("mobile-nav-open", shouldOpen);
    mobileToggle?.setAttribute("aria-expanded", shouldOpen ? "true" : "false");
    mobileToggle?.setAttribute("aria-label", shouldOpen ? "Close navigation" : "Open navigation");
    if (sidebar) {
      if (isMobileNav()) {
        sidebar.toggleAttribute("inert", !shouldOpen);
        sidebar.setAttribute("aria-hidden", shouldOpen ? "false" : "true");
      } else {
        sidebar.removeAttribute("inert");
        sidebar.removeAttribute("aria-hidden");
      }
    }
    if (shouldOpen) {
      const target = document.querySelector(".sidebar .nav-link.active") || document.querySelector(".sidebar a.nav-link");
      target?.scrollIntoView({ block: "nearest" });
      target?.focus({ preventScroll: true });
    }
  }

  function closeFlyout() {
    if (flyout) flyout.remove();
    flyout = null;
    flyoutOwner = null;
    window.clearTimeout(flyoutCloseTimer);
    flyoutCloseTimer = null;
  }

  function scheduleFlyoutClose() {
    window.clearTimeout(flyoutCloseTimer);
    flyoutCloseTimer = window.setTimeout(closeFlyout, 180);
  }

  function cancelFlyoutClose() {
    window.clearTimeout(flyoutCloseTimer);
    flyoutCloseTimer = null;
  }

  function openFlyout(menu) {
    if (!isCollapsed() || isMobileNav()) return;
    const summary = menu.querySelector("summary");
    const children = menu.querySelector(":scope > .nav-children");
    if (!summary || !children) return;
    if (flyoutOwner === menu && flyout) {
      cancelFlyoutClose();
      return;
    }

    closeFlyout();
    flyoutOwner = menu;
    flyout = document.createElement("div");
    flyout.className = "sidebar-flyout-popover";

    const title = document.createElement("div");
    title.className = "sidebar-flyout-title";
    title.textContent = summary.querySelector(".nav-label")?.textContent?.trim() || "Menu";

    const content = children.cloneNode(true);
    content.classList.add("sidebar-flyout-content");
    flyout.append(title, content);
    document.body.appendChild(flyout);

    const rect = summary.getBoundingClientRect();
    const flyoutRect = flyout.getBoundingClientRect();
    const top = Math.max(8, Math.min(rect.top, window.innerHeight - flyoutRect.height - 8));
    flyout.style.left = `${rect.right + 10}px`;
    flyout.style.top = `${top}px`;

    flyout.addEventListener("mouseenter", cancelFlyoutClose);
    flyout.addEventListener("mouseleave", scheduleFlyoutClose);
    flyout.addEventListener("focusin", cancelFlyoutClose);
    flyout.addEventListener("focusout", (event) => {
      if (!flyout?.contains(event.relatedTarget)) scheduleFlyoutClose();
    });
  }

  function clearState() {
    localStorage.removeItem(storageKey);
    menus.forEach((menu) => {
      menu.open = false;
    });
  }

  if (window.location.pathname === dashboardPath) {
    clearState();
  } else {
    try {
      const openMenus = new Set(JSON.parse(localStorage.getItem(storageKey) || "[]"));
      menus.forEach((menu) => {
        menu.open = openMenus.has(menu.dataset.sidebarMenu);
      });
    } catch {
      clearState();
    }
  }

  menus.forEach((menu) => {
    menu.addEventListener("toggle", saveState);
  });

  resetLinks.forEach((link) => {
    link.addEventListener("click", clearState);
  });

  setCollapsed(localStorage.getItem(collapseStorageKey) === "1");

  mobileToggle?.addEventListener("click", () => setMobileNav(!document.body.classList.contains("mobile-nav-open")));
  mobileOverlay?.addEventListener("click", () => setMobileNav(false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && document.body.classList.contains("mobile-nav-open")) {
      setMobileNav(false);
      mobileToggle?.focus();
    }
  });
  window.addEventListener("resize", () => {
    if (!isMobileNav() || !document.body.classList.contains("mobile-nav-open")) setMobileNav(false);
  });
  setMobileNav(false);

  if (collapseButton) {
    collapseButton.addEventListener("click", () => {
      closeFlyout();
      setCollapsed(!document.body.classList.contains("sidebar-collapsed"));
    });
  }

  menus.forEach((menu) => {
    const summary = menu.querySelector("summary");
    menu.addEventListener("mouseenter", () => openFlyout(menu));
    menu.addEventListener("mouseleave", scheduleFlyoutClose);
    menu.addEventListener("focusin", () => openFlyout(menu));
    menu.addEventListener("focusout", (event) => {
      if (!menu.contains(event.relatedTarget) && !flyout?.contains(event.relatedTarget)) scheduleFlyoutClose();
    });
    if (summary) {
      summary.addEventListener("click", (event) => {
        if (isMobileNav()) return;
        if (!isCollapsed()) return;
        event.preventDefault();
        if (flyoutOwner === menu && flyout) {
          closeFlyout();
        } else {
          openFlyout(menu);
        }
      });
    }
  });

  const currentPath = window.location.pathname.replace(/\/+$/, "") || "/";
  const navLinks = Array.from(document.querySelectorAll(".sidebar a.nav-link[href]"));
  let activeLink = null;
  let activeMatchLength = -1;

  navLinks.forEach((link) => {
    const href = link.getAttribute("href");
    if (!href) return;
    const hrefPath = href.replace(/\/+$/, "") || "/";
    const matches =
      currentPath === hrefPath ||
      (!["/dashboard", "/admin"].includes(hrefPath) && currentPath.startsWith(`${hrefPath}/`));
    if (matches && hrefPath.length > activeMatchLength) {
      activeLink = link;
      activeMatchLength = hrefPath.length;
    }
  });

  // A page whose URL doesn't sit under its parent's can name that menu link with <h1 data-nav-parent="/path">.
  const navParent = document.querySelector("main h1[data-nav-parent]")?.dataset.navParent;
  if (navParent) activeLink = navLinks.find((link) => link.getAttribute("href") === navParent) || activeLink;

  navLinks.forEach((link) => link.classList.toggle("active", link === activeLink));
  if (activeLink) {
    activeLink.closest("details")?.setAttribute("open", "");
    activeLink.closest(".nav-group")?.setAttribute("open", "");
  }

  const breadcrumbs = document.querySelector("[data-breadcrumbs]");
  if (breadcrumbs) {
    const crumbs = [];
    // A page whose menu label already names it can opt out with <h1 data-breadcrumb-skip>.
    const headingElement = document.querySelector("main h1");
    const heading = headingElement?.hasAttribute("data-breadcrumb-skip") ? "" : headingElement?.textContent?.trim();
    if (activeLink) {
      const group = activeLink.closest(".nav-group")?.querySelector("summary .nav-label")?.textContent?.trim();
      const page = activeLink.querySelector(".nav-label")?.textContent?.trim();
      if (group) crumbs.push({ label: group });
      if (page) crumbs.push({ label: page, href: activeLink.getAttribute("href") });
    }
    if (heading && (!crumbs.length || heading !== crumbs[crumbs.length - 1].label)) crumbs.push({ label: heading });
    if (crumbs.length) {
      breadcrumbs.replaceChildren();
      crumbs.forEach((crumb, index) => {
        const last = index === crumbs.length - 1;
        if (index) {
          const separator = document.createElement("span");
          separator.className = "breadcrumb-sep";
          separator.setAttribute("aria-hidden", "true");
          separator.textContent = "/";
          breadcrumbs.append(separator);
        }
        const item = document.createElement(!last && crumb.href ? "a" : "span");
        item.textContent = crumb.label;
        if (!last && crumb.href) item.href = crumb.href;
        item.className = last ? "breadcrumb-current" : "breadcrumb-item";
        if (last) item.setAttribute("aria-current", "page");
        breadcrumbs.append(item);
      });
    }
  }
  if (mobilePageTitle && !breadcrumbs) {
    const heading = document.querySelector("main h1");
    if (heading?.textContent?.trim()) mobilePageTitle.textContent = heading.textContent.trim();
  }

  navLinks.forEach((link) => link.addEventListener("click", () => setMobileNav(false)));

  document.addEventListener("click", (event) => {
    if (flyout && !flyout.contains(event.target) && !event.target.closest("[data-sidebar-menu]")) {
      closeFlyout();
    }
    document.querySelectorAll(".account-menu[open]").forEach((menu) => {
      if (!menu.contains(event.target)) {
        menu.open = false;
      }
    });
  });
})();
