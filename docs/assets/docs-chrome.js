// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

// The documentation chrome that CSS cannot do on its own (#2312): the
// light/dark switch, the copy button on a code block, and the "On this
// page" list. It runs in the browser, which is why it has no
// Entering/Leaving pair: there is no service log here. The menu itself
// stays a checkbox and <details>, drawn by the layout.
(function () {
  var THEME_KEY = "iya-docs-theme";

  function isDark() {
    return document.documentElement.getAttribute("data-theme") === "dark";
  }

  function remember(theme) {
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (e) {
      // Storage can be blocked. The choice lasts for this page only.
    }
  }

  function paintTheme(dark) {
    var button = document.querySelector(".theme-toggle");
    if (dark) {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    if (!button) {
      return;
    }
    button.setAttribute("aria-pressed", dark ? "true" : "false");
    if (dark) {
      button.setAttribute("aria-label", "Switch to light mode");
    } else {
      button.setAttribute("aria-label", "Switch to dark mode");
    }
  }

  function bindTheme() {
    var button = document.querySelector(".theme-toggle");
    paintTheme(isDark());
    if (!button) {
      return;
    }
    button.addEventListener("click", function () {
      var dark = !isDark();
      paintTheme(dark);
      remember(dark ? "dark" : "light");
    });
  }

  function codeText(block) {
    var code = block.querySelector("code");
    if (code) {
      return code.textContent || "";
    }
    var pre = block.querySelector("pre");
    if (pre) {
      return pre.textContent || "";
    }
    return block.textContent || "";
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (e) {
      // The selection API can throw when the document is not focused.
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function writeClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(function () {
        return true;
      }, function () {
        return fallbackCopy(text);
      });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function markCopied(button) {
    button.textContent = "Copied";
    button.classList.add("is-copied");
    window.setTimeout(function () {
      button.textContent = "Copy";
      button.classList.remove("is-copied");
    }, 1600);
  }

  function dressCode() {
    // div, not every .highlighter-rouge: kramdown puts that class on
    // inline code as well, and a copy button there breaks the sentence.
    var blocks = document.querySelectorAll(
      ".page-content div.highlighter-rouge, .page-content pre");
    var i;
    for (i = 0; i < blocks.length; i++) {
      var block = blocks[i];
      if (block.closest(".code-block")) {
        continue;
      }
      if (block.tagName === "PRE" && block.closest(".highlighter-rouge")) {
        continue;
      }
      var wrap = document.createElement("div");
      wrap.className = "code-block";
      var button = document.createElement("button");
      button.type = "button";
      button.className = "code-copy";
      button.textContent = "Copy";
      button.addEventListener("click", function (event) {
        var target = event.currentTarget;
        var held = target.parentNode;
        writeClipboard(codeText(held)).then(function (ok) {
          if (ok) {
            markCopied(target);
          }
        });
      });
      block.parentNode.insertBefore(wrap, block);
      wrap.appendChild(button);
      wrap.appendChild(block);
    }
  }

  function headingId(heading) {
    if (heading.id) {
      return heading.id;
    }
    var named = heading.querySelector("[id]");
    if (named) {
      return named.id;
    }
    return "";
  }

  function fillToc() {
    var nav = document.getElementById("page-toc");
    var article = document.querySelector(".page-content .wrapper");
    var heads;
    var list;
    var label;
    var i;
    if (!nav || !article) {
      return;
    }
    heads = article.querySelectorAll("h2, h3");
    if (heads.length < 2) {
      return;
    }
    label = document.createElement("p");
    label.className = "page-toc-label";
    label.textContent = "On this page";
    list = document.createElement("ul");
    for (i = 0; i < heads.length; i++) {
      var id = headingId(heads[i]);
      var item;
      var link;
      if (!id) {
        continue;
      }
      item = document.createElement("li");
      link = document.createElement("a");
      link.href = "#" + id;
      link.textContent = heads[i].textContent.replace(/\s+/g, " ").trim();
      if (heads[i].tagName === "H3") {
        link.className = "page-toc-h3";
      } else {
        link.className = "page-toc-h2";
      }
      item.appendChild(link);
      list.appendChild(item);
    }
    if (!list.children.length) {
      return;
    }
    nav.appendChild(label);
    nav.appendChild(list);
    nav.hidden = false;
    watchToc(nav, heads);
  }

  function watchToc(nav, heads) {
    if (!("IntersectionObserver" in window)) {
      return;
    }
    var observer = new IntersectionObserver(function (entries) {
      var e;
      for (e = 0; e < entries.length; e++) {
        if (!entries[e].isIntersecting) {
          continue;
        }
        var id = headingId(entries[e].target);
        var links = nav.querySelectorAll("a");
        var n;
        for (n = 0; n < links.length; n++) {
          if (links[n].getAttribute("href") === "#" + id) {
            links[n].classList.add("is-current");
          } else {
            links[n].classList.remove("is-current");
          }
        }
      }
    }, { rootMargin: "0px 0px -70% 0px", threshold: 0 });
    var h;
    for (h = 0; h < heads.length; h++) {
      observer.observe(heads[h]);
    }
  }

  bindTheme();
  dressCode();
  fillToc();
})();
