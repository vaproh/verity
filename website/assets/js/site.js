/* Verity showcase site — theme, navigation, decision bench, tabs, copy, audio, lightbox. */
(function () {
  "use strict";

  var docEl = document.documentElement;
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  /* ------------------------------------------------------------------ Theme */
  var THEME_KEY = "verity-site-theme";
  var themeBtn = $("#theme-toggle");
  var mqDark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function storedTheme() {
    try {
      var v = localStorage.getItem(THEME_KEY);
      return v === "light" || v === "dark" ? v : null;
    } catch (e) { return null; }
  }
  function applyTheme(theme) {
    docEl.dataset.theme = theme;
    if (themeBtn) {
      var next = theme === "dark" ? "light" : "dark";
      themeBtn.setAttribute("aria-label", "Switch to " + next + " theme");
      themeBtn.setAttribute("title", "Switch to " + next + " theme");
    }
  }
  applyTheme(docEl.dataset.theme === "dark" ? "dark" : "light");
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      var next = docEl.dataset.theme === "dark" ? "light" : "dark";
      applyTheme(next);
      try { localStorage.setItem(THEME_KEY, next); } catch (e) {}
    });
  }
  if (mqDark) {
    var onScheme = function (e) { if (!storedTheme()) applyTheme(e.matches ? "dark" : "light"); };
    if (mqDark.addEventListener) mqDark.addEventListener("change", onScheme);
    else if (mqDark.addListener) mqDark.addListener(onScheme);
  }

  /* ----------------------------------------------------------- Mobile menu */
  var menuBtn = $("#menu-toggle");
  var siteNav = $("#site-nav");
  function setMenu(open) {
    if (!menuBtn || !siteNav) return;
    siteNav.classList.toggle("is-open", open);
    menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
    menuBtn.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  }
  if (menuBtn && siteNav) {
    menuBtn.addEventListener("click", function () {
      setMenu(menuBtn.getAttribute("aria-expanded") !== "true");
    });
    siteNav.addEventListener("click", function (e) {
      if (e.target.closest && e.target.closest("a")) setMenu(false);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && menuBtn.getAttribute("aria-expanded") === "true") {
        setMenu(false);
        menuBtn.focus();
      }
    });
    var mqWide = window.matchMedia ? window.matchMedia("(min-width: 921px)") : null;
    if (mqWide && mqWide.addEventListener) {
      mqWide.addEventListener("change", function (e) { if (e.matches) setMenu(false); });
    }
  }

  /* --------------------------------------------------------- Decision bench
     Effective points are round(points × confidence × weight), weight 1.0.
     The calibration cases reproduce internal/risk/engine/engine_test.go.
     This models the risk band only; production v3 adds the agent-hardened
     action policy and optional ordered site policies on top (Argon2id ticket
     PoW + strong first visit, quota'd Argon2id PoW after; risk block band wins). */
  var SIGNALS = {
    uaAutomation: { name: "ua.automation", value: "headlesschrome", conf: 0.9, pts: 36, dispo: "suspicious", why: "User-Agent contains automation identifier headlesschrome" },
    uaHttpPython: { name: "ua.http_library", value: "python-requests", conf: 0.9, pts: 27, dispo: "suspicious", why: "User-Agent identifies an HTTP library or CLI client: python-requests" },
    uaHttpCurl: { name: "ua.http_library", value: "curl", conf: 0.9, pts: 27, dispo: "suspicious", why: "User-Agent identifies an HTTP library or CLI client: curl" },
    uaBrowser: { name: "ua.browser", value: "", conf: 0.6, pts: 5, dispo: "suspicious", why: "browser could not be identified as a mainstream browser" },
    uaPresent: { name: "ua.present", value: "missing", conf: 0.9, pts: 63, dispo: "suspicious", why: "User-Agent header is missing or empty" },
    report: { name: "browser.report", value: "missing", conf: 0.8, pts: 12, dispo: "suspicious", why: "no browser telemetry: script did not run or was not reported" },
    sessionNew: { name: "session.token", value: "new", conf: 0.8, pts: 8, dispo: "unknown", why: "new session: no history yet" },
    sessionHistory: { name: "session.history", value: "2", conf: 0.8, pts: -6, dispo: "normal", why: "previously verified session" },
    reuse1: { name: "behavior.token_reuse", value: "1", conf: 0.9, pts: 77, dispo: "confirmed_abuse", why: "verification token reuse attempt recorded" },
    reuse3: { name: "behavior.token_reuse", value: "3", conf: 0.95, pts: 86, dispo: "confirmed_abuse", why: "repeated verification token reuse attempts" }
  };

  var CLIENTS = {
    chrome: [],
    headless: ["uaAutomation"],
    python: ["uaHttpPython", "uaBrowser"],
    curl: ["uaHttpCurl", "uaBrowser"],
    none: ["uaPresent", "uaBrowser"]
  };

  var BANDS = [
    {
      key: "passive", name: "Passive", low: 0, high: 19, action: "allow", state: "passive",
      desc: "Risk allows passive approval. Production hardening overrides it: a new client gets a ticket PoW + strong challenge (cognitive puzzles lead by default), and a verified returning client gets a silent PoW within the cheap-token quota.",
      note: "The risk band allows passive approval, but production keeps it off by default. A new client sees a ticket proof of work and then a strong challenge. Eight procedural cognitive puzzle families (including the animated temporal sequence_recall) lead the default strong order, with image and text fallbacks and a two-step chain under strong or suspicious conditions. A verified returning client gets a silent proof of work within 3 tokens/min and 10/hour, then steps up again."
    },
    {
      key: "monitor", name: "Monitor", low: 20, high: 39, action: "monitor", state: "monitor",
      desc: "Return a silent Argon2id memory-bound proof-of-work, solved invisibly in a Web Worker via lazy widget-pq.wasm.",
      note: "The widget reads “Checking your browser…” while a memory-bound Argon2id proof-of-work (difficulty 8 = 16 MiB, 2 passes) runs in a Web Worker through lazy widget-pq.wasm. The visitor waits a moment and does nothing. If WebAssembly is unavailable it shows a localized error instead of falling back."
    },
    {
      key: "challenge", name: "Challenge", low: 40, high: 69, action: "challenge", state: "challenge",
      desc: "Issue a random interactive challenge from the site’s interactive order.",
      note: "An interactive challenge from the site’s order: arithmetic, image selection or text. Shown here: arithmetic, three attempts, with Refresh and an audio alternative."
    },
    {
      key: "strong", name: "Strong", low: 70, high: 89, action: "strong_challenge", state: "strong",
      desc: "Issue a stronger challenge from the site’s strong order (cognitive puzzles lead by default).",
      note: "A stronger challenge from the strong order. Cognitive puzzles lead by default, with image and text fallbacks. Strong or suspicious sessions escalate to a two-step chain. Shown here: the image pairs fallback (six tiles, two identical) with the audio alternative still available."
    },
    {
      key: "block", name: "Block", low: 90, high: 100, action: "block", state: "block",
      desc: "Reject with HTTP 429 risk_blocked (Retry-After: 60). No challenge is created.",
      note: "No challenge is created: POST /api/v1/challenges answers HTTP 429 risk_blocked with Retry-After: 60, and the widget shows a temporary error with a 60 s retry."
    }
  ];

  var PRESETS = {
    returning: { client: "chrome", telemetry: true, session: "returning", behavior: "none" },
    clean: { client: "chrome", telemetry: true, session: "new", behavior: "none" },
    noreport: { client: "chrome", telemetry: false, session: "new", behavior: "none" },
    headless: { client: "headless", telemetry: true, session: "new", behavior: "none" },
    python: { client: "python", telemetry: false, session: "new", behavior: "none" },
    empty: { client: "none", telemetry: false, session: "none", behavior: "none" },
    reuse: { client: "chrome", telemetry: true, session: "new", behavior: "reuse1" },
    repeat: { client: "chrome", telemetry: true, session: "new", behavior: "reuse3" }
  };

  function signalsFor(state) {
    var keys = (CLIENTS[state.client] || []).slice();
    if (!state.telemetry) keys.push("report");
    if (state.session === "new") keys.push("sessionNew");
    else if (state.session === "returning") keys.push("sessionHistory");
    if (state.behavior === "reuse1") keys.push("reuse1");
    else if (state.behavior === "reuse3") keys.push("reuse3");
    return keys.map(function (k) { return SIGNALS[k]; });
  }

  function evaluate(state) {
    var signals = signalsFor(state);
    var raw = signals.reduce(function (sum, s) { return sum + s.pts; }, 0);
    var score = Math.max(0, Math.min(100, raw));
    var band = BANDS[0];
    for (var i = 0; i < BANDS.length; i++) {
      if (score >= BANDS[i].low && score <= BANDS[i].high) { band = BANDS[i]; break; }
    }
    return { signals: signals, raw: raw, score: score, band: band };
  }

  /* Same format as the engine's summarize(): top four contributors by |points|. */
  function summaryFor(score, band, signals) {
    var contributors = signals
      .map(function (s, i) { return { s: s, i: i }; })
      .filter(function (x) { return x.s.pts !== 0; })
      .sort(function (a, b) { return Math.abs(b.s.pts) - Math.abs(a.s.pts) || a.i - b.i; })
      .slice(0, 4)
      .map(function (x) { return x.s.name + " " + (x.s.pts > 0 ? "+" : "-") + Math.abs(x.s.pts); });
    if (!contributors.length) return "score " + score + " (" + band.key + "): no risk signals";
    return "score " + score + " (" + band.key + "): " + contributors.join(", ");
  }

  function formulaFor(score, signals) {
    var expr = "0";
    signals.forEach(function (s) {
      if (!s.pts) return;
      expr += s.pts > 0 ? " + " + s.pts : " − " + Math.abs(s.pts);
    });
    return "clamp(" + expr + ", 0, 100) = " + score;
  }

  var bench = $(".bench");
  var controls = $(".bench-controls");
  if (bench && controls) {
    var q = function (id) { return document.getElementById(id); };
    var scoreEl = q("score"), bandPill = q("band-pill"), bandRange = q("band-range");
    var needle = q("needle"), railFlag = q("rail-flag"), formulaEl = q("formula");
    var actionCode = q("action-code"), actionDesc = q("action-desc");
    var visitorState = q("visitor-state"), visitorStage = q("visitor-stage"), visitorNote = q("visitor-note");
    var ledgerSummary = q("ledger-summary"), signalsList = q("signals"), live = q("bench-live");
    var telemetryInput = q("telemetry"), telemetryPts = q("telemetry-pts"), telemetryNote = q("telemetry-note");
    var presetBtns = $$(".preset", bench);
    var radios = {
      client: $$('input[name="client"]', controls),
      session: $$('input[name="session"]', controls),
      behavior: $$('input[name="behavior"]', controls)
    };

    var radioValue = function (list) {
      for (var i = 0; i < list.length; i++) if (list[i].checked) return list[i].value;
      return "";
    };
    var readState = function () {
      return {
        client: radioValue(radios.client) || "chrome",
        telemetry: !!(telemetryInput && telemetryInput.checked),
        session: radioValue(radios.session) || "new",
        behavior: radioValue(radios.behavior) || "none"
      };
    };
    var syncOptionClasses = function () {
      $$(".opt", controls).forEach(function (label) {
        var input = label.querySelector('input[type="radio"]');
        if (input) label.classList.toggle("is-on", input.checked);
      });
    };
    var applyState = function (p) {
      radios.client.forEach(function (i) { i.checked = i.value === p.client; });
      radios.session.forEach(function (i) { i.checked = i.value === p.session; });
      radios.behavior.forEach(function (i) { i.checked = i.value === p.behavior; });
      if (telemetryInput) telemetryInput.checked = !!p.telemetry;
      syncOptionClasses();
    };

    var renderSignals = function (signals) {
      signalsList.replaceChildren();
      var rows = signals.filter(function (s) { return s.pts !== 0; });
      if (!rows.length) {
        var empty = document.createElement("li");
        empty.className = "sig-empty";
        empty.textContent = "No signal scored above zero for this request.";
        signalsList.appendChild(empty);
        return;
      }
      rows.forEach(function (s) {
        var li = document.createElement("li");
        li.className = "signal";

        var id = document.createElement("div");
        id.className = "sig-id";
        var name = document.createElement("code");
        name.className = "sig-name";
        name.textContent = s.name;
        var dispo = document.createElement("span");
        dispo.className = "sig-dispo";
        dispo.dataset.d = s.dispo;
        dispo.textContent = s.dispo.replace("_", " ");
        id.appendChild(name);
        id.appendChild(dispo);

        var what = document.createElement("div");
        what.className = "sig-what";
        var why = document.createElement("p");
        why.className = "sig-why";
        why.textContent = s.why;
        what.appendChild(why);
        if (s.value !== "") {
          var val = document.createElement("span");
          val.className = "sig-val mono";
          val.appendChild(document.createTextNode("value "));
          var b = document.createElement("b");
          b.textContent = s.value;
          val.appendChild(b);
          what.appendChild(val);
        }

        var conf = document.createElement("span");
        conf.className = "sig-conf";
        conf.textContent = String(s.conf);

        var pts = document.createElement("span");
        pts.className = "sig-pts" + (s.pts < 0 ? " is-neg" : "");
        pts.textContent = (s.pts > 0 ? "+" : s.pts < 0 ? "−" : "") + Math.abs(s.pts);

        li.appendChild(id);
        li.appendChild(what);
        li.appendChild(conf);
        li.appendChild(pts);
        signalsList.appendChild(li);
      });
    };

    var render = function (announce) {
      var state = readState();
      var res = evaluate(state);
      var band = res.band;

      bench.dataset.band = band.key;
      scoreEl.textContent = String(res.score);
      bandPill.textContent = band.name;
      bandRange.textContent = "band " + band.low + "–" + band.high;
      needle.style.setProperty("--p", String(res.score));
      railFlag.textContent = String(res.score);
      actionCode.textContent = band.action;
      actionDesc.textContent = band.desc;
      formulaEl.textContent = formulaFor(res.score, res.signals);

      $$(".band-key > div", bench).forEach(function (el) {
        el.classList.toggle("is-on", el.dataset.band === band.key);
      });

      if (telemetryPts) telemetryPts.textContent = state.telemetry ? "0" : "+12";
      if (telemetryNote) telemetryNote.textContent = state.telemetry ? "JS, WebCrypto, Worker · 14 ms init" : "no report: browser.report missing, +12";

      visitorState.textContent = band.key;
      if (visitorStage.dataset.state !== band.state) {
        visitorStage.dataset.state = band.state;
        var tpl = document.getElementById("tpl-widget-" + band.state);
        if (tpl) visitorStage.replaceChildren(tpl.content.cloneNode(true));
      }
      visitorNote.textContent = band.note;

      ledgerSummary.textContent = summaryFor(res.score, band, res.signals);
      renderSignals(res.signals);

      var matched = null;
      Object.keys(PRESETS).forEach(function (key) {
        var p = PRESETS[key];
        if (p.client === state.client && p.telemetry === state.telemetry && p.session === state.session && p.behavior === state.behavior) matched = key;
      });
      presetBtns.forEach(function (btn) {
        btn.setAttribute("aria-pressed", btn.dataset.preset === matched ? "true" : "false");
      });

      if (announce && live) {
        live.textContent = "Score " + res.score + " of 100, " + band.name + " band. Action " + band.action + ". " + band.desc;
      }
    };

    presetBtns.forEach(function (btn) {
      var p = PRESETS[btn.dataset.preset];
      if (!p) return;
      var scoreOut = btn.querySelector("[data-preset-score]");
      if (scoreOut) scoreOut.textContent = String(evaluate(p).score);
      btn.addEventListener("click", function () {
        applyState(p);
        render(true);
      });
    });

    controls.addEventListener("change", function () {
      syncOptionClasses();
      render(true);
    });

    applyState(PRESETS.headless);
    render(false);
  }

  /* ------------------------------------------------------------------ Tabs */
  $$("[data-tabs]").forEach(function (root) {
    var tabs = $$('[role="tab"]', root);
    if (!tabs.length) return;
    var select = function (tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;
        var panel = document.getElementById(t.getAttribute("aria-controls"));
        if (panel) panel.hidden = !on;
      });
      if (focus) tab.focus();
    };
    tabs.forEach(function (tab, i) {
      tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
      tab.addEventListener("click", function () { select(tab, false); });
      tab.addEventListener("keydown", function (e) {
        var idx = null;
        if (e.key === "ArrowRight") idx = (i + 1) % tabs.length;
        else if (e.key === "ArrowLeft") idx = (i - 1 + tabs.length) % tabs.length;
        else if (e.key === "Home") idx = 0;
        else if (e.key === "End") idx = tabs.length - 1;
        if (idx === null) return;
        e.preventDefault();
        select(tabs[idx], true);
      });
    });
  });

  /* ------------------------------------------------------------ Copy button */
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return legacyCopy(text); });
    }
    return Promise.resolve(legacyCopy(text));
  }
  function legacyCopy(text) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (e) {}
    ta.remove();
    return ok;
  }
  $$("[data-copy]").forEach(function (btn) {
    var codeEl = btn.closest(".code") && btn.closest(".code").querySelector("pre code");
    var titleEl = btn.closest(".code") && btn.closest(".code").querySelector(".code-title");
    if (titleEl) btn.setAttribute("aria-label", "Copy " + titleEl.textContent);
    btn.addEventListener("click", function () {
      if (!codeEl) return;
      copyText(codeEl.textContent).then(function (ok) {
        var label = btn.querySelector("span");
        var use = btn.querySelector("use");
        btn.classList.toggle("is-copied", ok);
        if (label) label.textContent = ok ? "Copied" : "Press Ctrl+C";
        if (use) use.setAttribute("href", ok ? "#i-check" : "#i-copy");
        clearTimeout(btn._resetTimer);
        btn._resetTimer = setTimeout(function () {
          btn.classList.remove("is-copied");
          if (label) label.textContent = "Copy";
          if (use) use.setAttribute("href", "#i-copy");
        }, 1800);
      });
    });
  });

  /* --------------------------------------------------------- Audio preview */
  var audio = $("#audio-demo"), playBtn = $("#audio-play"), playLabel = $("#audio-play-label");
  var answerInput = $("#audio-answer"), checkBtn = $("#audio-check"), audioStatus = $("#audio-status");
  var AUDIO_ANSWER = "18937"; /* generated by internal/providers/audio for this static sample */
  if (audio && playBtn && audioStatus) {
    var idleAudioText = audioStatus.textContent;
    var setPlaying = function (playing) {
      playBtn.classList.toggle("is-playing", playing);
      if (playLabel) playLabel.textContent = playing ? "Playing…" : "Play audio";
    };
    playBtn.addEventListener("click", function () {
      if (audio.paused) {
        var p = audio.play();
        if (p && p.then) {
          p.then(function () {
            setPlaying(true);
            audioStatus.className = "audio-status";
            audioStatus.textContent = idleAudioText;
          }).catch(function () {
            setPlaying(false);
            audioStatus.className = "audio-status is-err";
            audioStatus.textContent = "Could not play audio. Press Play audio to try again.";
          });
        }
      } else {
        audio.pause();
      }
    });
    audio.addEventListener("pause", function () { setPlaying(false); });
    audio.addEventListener("ended", function () { setPlaying(false); });
    if (checkBtn && answerInput) {
      var checkAudio = function () {
        var clean = (answerInput.value || "").replace(/[\s-]/g, "");
        if (!clean) {
          audioStatus.className = "audio-status is-err";
          audioStatus.textContent = "Enter the digits you hear first.";
          answerInput.focus();
          return;
        }
        if (clean === AUDIO_ANSWER) {
          audioStatus.className = "audio-status is-ok";
          audioStatus.textContent = "Correct. That is what the provider generated. In a real challenge the answer is checked server-side.";
        } else {
          audioStatus.className = "audio-status is-err";
          audioStatus.textContent = "Not quite. Play the sample again and try once more.";
        }
      };
      checkBtn.addEventListener("click", checkAudio);
      answerInput.addEventListener("keydown", function (e) {
        if (e.key === "Enter") { e.preventDefault(); checkAudio(); }
      });
    }
  }

  /* --------------------------------------------------------------- Lightbox */
  var lightbox = $("#lightbox"), lbImg = $("#lightbox-img"), lbCap = $("#lightbox-caption"), lbClose = $("#lightbox-close");
  if (lightbox && lbImg && typeof lightbox.showModal === "function") {
    $$(".shot-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var thumb = btn.querySelector("img");
        lbImg.src = btn.dataset.full || "";
        lbImg.alt = thumb ? thumb.alt : "";
        if (thumb) {
          lbImg.width = thumb.getAttribute("width") || 1200;
          lbImg.height = thumb.getAttribute("height") || 1300;
        }
        lbCap.textContent = btn.dataset.caption || "";
        lightbox.showModal();
      });
    });
    if (lbClose) lbClose.addEventListener("click", function () { lightbox.close(); });
    lightbox.addEventListener("click", function (e) { if (e.target === lightbox) lightbox.close(); });
  } else {
    $$(".shot-btn").forEach(function (btn) { btn.disabled = true; });
  }

  /* ------------------------------------------------------ Scroll & entrance
     Progressive enhancement: content stays visible without JS, when the user
     prefers reduced motion, or if IntersectionObserver is unavailable. */
  var reduceMotion = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
  var motionAllowed = function () { return !(reduceMotion && reduceMotion.matches); };
  if ("IntersectionObserver" in window && docEl.classList) {
    if (motionAllowed()) docEl.classList.add("reveal-motion");
    if (reduceMotion && reduceMotion.addEventListener) {
      reduceMotion.addEventListener("change", function () {
        docEl.classList.toggle("reveal-motion", motionAllowed());
      });
    }
    var revealTargets = $$(".claim, .hard-card, .sec-item, .provider, .stat, .shot, .fact, .pack, .arena-game, .arena-note, .arena-measured, .arena-live, .crypto-grid .sec-item");
    if (revealTargets.length) {
      docEl.classList.add("reveal-ready");
      revealTargets.forEach(function (el, i) {
        el.classList.add("reveal-item");
        el.style.setProperty("--reveal-delay", ((i % 6) * 55) + "ms");
      });
      var revealObs = new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            revealObs.unobserve(entry.target);
          }
        });
      }, { rootMargin: "0px 0px -8% 0px", threshold: 0.05 });
      revealTargets.forEach(function (el) {
        if (!motionAllowed() || (el.getBoundingClientRect && el.getBoundingClientRect().top < window.innerHeight * 0.92)) {
          el.classList.add("is-visible");
        } else {
          revealObs.observe(el);
        }
      });
      if (reduceMotion && reduceMotion.addEventListener) {
        reduceMotion.addEventListener("change", function () {
          if (reduceMotion.matches) revealTargets.forEach(function (el) { el.classList.add("is-visible"); });
        });
      }
    }
  }
  /* Subtle score pulse when the bench result changes. */
  var scoreEl = document.getElementById("score");
  if (scoreEl && scoreEl.animate && motionAllowed && !docEl.classList.contains("no-motion")) {
    var lastScore = scoreEl.textContent;
    var scoreObserver = new MutationObserver(function () {
      if (scoreEl.textContent === lastScore) return;
      lastScore = scoreEl.textContent;
      if (!motionAllowed()) return;
      scoreEl.classList.remove("is-pulsing");
      void scoreEl.offsetWidth;
      scoreEl.classList.add("is-pulsing");
    });
    scoreObserver.observe(scoreEl, { childList: true, characterData: true, subtree: true });
  }

})();
