// Your own connection to this page, told the way Ice tells one. Everything comes from what the browser measured
// (Navigation and Resource Timing). Only what was seen is said, and none of it is sent anywhere.
"use strict";

const calm = matchMedia("(prefers-reduced-motion: reduce)");
const dark = matchMedia("(prefers-color-scheme: dark)");
const chosen = { stop: "" };

// Words, as in PlainWords.swift

const short = (value) => value >= 10 ? String(Math.round(value)) : String(Math.round(value * 10) / 10);
const bytes = (count) => count < 1e3 ? `${count} bytes` : count < 1e6 ? `${short(count / 1e3)} KB` : `${short(count / 1e6)} MB`;
const plural = (count, noun) => `${count} ${noun}${count === 1 ? "" : "s"}`;
const brief = (ms) => ms < 0.95 ? "<1 ms" : ms < 1e3 ? `${Math.round(ms)} ms` : ms < 6e4 ? `${short(ms / 1e3)} s` : ms < 36e5 ? `${Math.floor(ms / 6e4)} min` : `${short(ms / 36e5)} h`;
const spelled = (ms) => {
  if (ms < 0.95) return "less than a millisecond";
  if (ms < 1e3) return plural(Math.round(ms), "millisecond");
  if (ms < 6e4) return plural(Math.floor(ms / 1e3), "second");
  if (ms < 36e5) return plural(Math.floor(ms / 6e4), "minute");
  return short(ms / 36e5) === "1" ? "1 hour" : `${short(ms / 36e5)} hours`;
};
const language = { h2: "HTTP/2", h3: "HTTP/3", "http/1.1": "HTTP/1.1" };

function browserName() {
  const brands = (navigator.userAgentData?.brands ?? []).map((brand) => brand.brand);
  for (const [brand, name] of [["Microsoft Edge", "Edge"], ["Brave", "Brave"], ["Opera", "Opera"], ["Google Chrome", "Chrome"]]) if (brands.includes(brand)) return name;
  const agent = navigator.userAgent;
  for (const [mark, name] of [[/Edg/, "Edge"], [/OPR/, "Opera"], [/Firefox|FxiOS/, "Firefox"], [/CriOS|Chrome/, "Chrome"], [/Safari/, "Safari"]]) if (mark.test(agent)) return name;
  return "Your browser";
}

// What was measured

const host = location.hostname;
const browser = browserName();
const isSecure = location.protocol === "https:";
const place = host.endsWith("mihaicristian.dev") ? " at Cloudflare" : "";
const visit = { tls: "", chunks: [], files: new Map(), other: { count: 0, language: "" } };

/** Times are in milliseconds from the moment the page was asked for. One that wasn't measured is missing. */
function measure() {
  const page = performance.getEntriesByType("navigation")[0];
  if (!page) return { page: null, isFresh: false };
  const isFresh = page.connectEnd > page.connectStart;
  const secure = page.secureConnectionStart;
  return {
    page, isFresh,
    lookup: page.domainLookupEnd > page.domainLookupStart ? { at: page.domainLookupEnd, took: page.domainLookupEnd - page.domainLookupStart } : null,
    connect: isFresh ? { at: secure > page.connectStart ? secure : page.connectEnd, took: (secure > page.connectStart ? secure : page.connectEnd) - page.connectStart } : null,
    secure: isFresh && isSecure ? { at: page.connectEnd, took: secure > page.connectStart ? page.connectEnd - secure : null } : null,
  };
}

// The line

/** Heights are on the app's fixed scale: 100 bytes are barely there, 10 MB fill it. */
const height = (count) => count > 0 ? Math.min(1, Math.max(0.08, (Math.log10(count) - 1.4) / 5.6)) : 0;
const ease = (share) => 1 - (1 - share) ** 3;

const colors = {};
function readColors() {
  const style = getComputedStyle(document.documentElement);
  for (const name of ["text", "faint", "accent"]) colors[name] = style.getPropertyValue(`--${name}`).trim();
}

/** Clears a canvas at the screen's own resolution and gives back what to draw with. */
function sheet(canvas) {
  const width = canvas.clientWidth, tall = canvas.clientHeight, scale = Math.min(3, devicePixelRatio || 1);
  if (canvas.width !== Math.round(width * scale) || canvas.height !== Math.round(tall * scale)) {
    canvas.width = Math.round(width * scale);
    canvas.height = Math.round(tall * scale);
  }
  const pen = canvas.getContext("2d");
  pen.setTransform(scale, 0, 0, scale, 0, 0);
  pen.clearRect(0, 0, width, tall);
  return { pen, width, middle: tall / 2, reach: tall / 2 - 5 };
}

/** One bar: sent above the line, received below it. */
function bar(pen, x, wide, middle, reach, sent, received, color) {
  pen.fillStyle = color;
  if (sent > 0) { pen.globalAlpha = 0.9; pen.fillRect(x - wide / 2, middle - 3 - Math.max(1.5, sent * reach), wide, Math.max(1.5, sent * reach)); }
  if (received > 0) { pen.globalAlpha = 0.45; pen.fillRect(x - wide / 2, middle + 3, wide, Math.max(1.5, received * reach)); }
  pen.globalAlpha = 1;
}

function hairline(pen, width, middle) {
  pen.fillStyle = colors.faint;
  pen.fillRect(0, middle - 0.5, width, 1);
}

/** Your traffic between two moments. What came since the last look grows by `share`. */
function drawVisit(canvas, from, to, share, isRow) {
  const { pen, width, middle, reach } = sheet(canvas);
  if (!width) return;
  if (isRow) hairline(pen, width, middle);
  // The bars stand for 1, 2, 4... milliseconds, whichever leaves each of them enough room.
  let step = 1;
  while (step / (to - from) * width < (isRow ? 5 : 7)) step *= 2;
  const wide = Math.max(1.5, Math.min(4, step / (to - from) * width - 1.5)), sums = new Map();
  for (const { start, end, count, isDrawn } of visit.chunks) {
    const first = Math.floor(start / step), last = Math.floor(end / step);
    for (let place = first; place <= last; place++) {
      const part = last === first ? 1 : (Math.min(end, (place + 1) * step) - Math.max(start, place * step)) / (end - start);
      const sum = sums.get(place) ?? { old: 0, all: 0 };
      sum.all += count * part;
      if (isDrawn) sum.old += count * part;
      sums.set(place, sum);
    }
  }
  const color = !isRow && chosen.stop === "talked" ? colors.accent : colors.text;
  for (const [place, sum] of sums) {
    const x = ((place + 0.5) * step - from) / (to - from) * width;
    if (x > -wide && x < width + wide) bar(pen, Math.min(width - wide / 2, x), wide, middle, isRow ? reach : 24, 0, height(sum.old) + (height(sum.all) - height(sum.old)) * share, color);
  }
}

/** The made-up rows: "when,sent,received", when in hundredths of the line. */
function drawSample(canvas) {
  const { pen, width, middle, reach } = sheet(canvas);
  hairline(pen, width, middle);
  for (const part of canvas.dataset.bars.split(" ").filter(Boolean)) {
    const [when, sent, received] = part.split(",").map(Number);
    bar(pen, when / 100 * width, 4, middle, reach, sent, received, colors.text);
  }
}

// The page

function start() {
  const $ = (query) => document.querySelector(query), all = (query) => [...document.querySelectorAll(query)];
  if (!$("#line")) return;
  const seen = measure();
  const talk = $(".talk"), carried = $("#carried"), trail = carried.querySelector("canvas"), whole = $("#whole");
  const label = (stop, words) => { const small = $(`.stop[data-stop="${stop}"] small`); if (small.textContent !== words) small.textContent = words; };
  const title = (stop, words) => { const heading = $(`.panel[data-panel="${stop}"] [data-title]`); if (heading.textContent !== words) heading.textContent = words; };
  const facts = (stop, list) => {
    const place = $(`.panel[data-panel="${stop}"] dl`), known = list.filter(([, value]) => value);
    if (place.dataset.shown === JSON.stringify(known)) return;
    place.dataset.shown = JSON.stringify(known);
    place.replaceChildren(...known.map(([name, value]) => {
      const row = document.createElement("div"), left = document.createElement("dt"), right = document.createElement("dd");
      [left.textContent, right.textContent] = [name, value];
      row.append(left, right);
      return row;
    }));
  };
  const say = (place, parts) => {
    const spot = $(`[data-say="${place}"]`), words = parts.map((part) => Array.isArray(part) ? part[1] : part).join("");
    if (spot.textContent === words) return;
    // Someone may be on one of these words with the keyboard.
    const held = spot.contains(document.activeElement) ? document.activeElement.dataset.pick : null;
    spot.replaceChildren(...parts.map((part) => {
      if (!Array.isArray(part)) return part;
      const link = document.createElement("a");
      [link.href, link.dataset.pick, link.textContent] = ["#line", part[0], part[1]];
      link.setAttribute("role", "button");
      return link;
    }));
    if (held) spot.querySelector(`[data-pick="${held}"]`)?.focus({ preventScroll: true });
  };

  for (const spot of all("[data-browser]")) spot.textContent = browser;
  for (const spot of all("[data-host]")) spot.textContent = host;
  carried.setAttribute("aria-label", `${browser} ${host}, back to your connection`);

  // What doesn't change any more

  const began = new Date(performance.timeOrigin);
  const clock = [began.getHours(), began.getMinutes(), began.getSeconds()].map((part) => String(part).padStart(2, "0")).join(":");
  let from = "";
  try { from = document.referrer && new URL(document.referrer).hostname !== host ? new URL(document.referrer).hostname : ""; } catch {}
  label("started", clock);
  title("started", `${browser} opened this page`);
  facts("started", [["At", clock], ["Came from", from]]);

  const { page, isFresh, lookup, connect, secure } = seen;
  const spoken = language[page?.nextHopProtocol] ?? "";
  label("lookedUp", lookup ? `+${brief(lookup.at)}` : "earlier");
  title("lookedUp", lookup ? `Looked up ${host}` : `${browser} already knew where ${host} is`);
  facts("lookedUp", [["Took", lookup && spelled(lookup.took)]]);
  label("connected", connect ? `+${brief(connect.at)}` : "earlier");
  title("connected", isFresh ? `Reached ${host}${place}` : `${browser} was already connected to ${host}`);
  facts("connected", [["Took", connect && spelled(connect.took)], ["Speaks", spoken]]);
  label("secured", !isSecure ? "" : secure ? `+${brief(secure.at)}` : "earlier");
  if (!isSecure) $('.stop[data-stop="secured"] b').textContent = "Not encrypted";

  const tellSecurity = () => {
    title("secured", !isSecure ? "Nothing protects this connection" : visit.tls ? `Encrypted with ${visit.tls}` : "Encrypted");
    facts("secured", [["Took", secure?.took != null && spelled(secure.took)], ["Asked for", isSecure && host]]);
  };
  tellSecurity();
  if (!page) say("reached", [["started", browser], " reached ", ["connected", host + place], "."]);
  else if (isFresh) say("reached", [["started", browser], " ", ["lookedUp", lookup ? `looked up ${host}` : `knew where ${host} is`], " and ", ["connected", `reached it${place}`], "."]);
  else say("reached", [["started", browser], " ", ["connected", `was already connected to ${host}${place && ","}${place}`], "."]);

  // What goes on

  const got = () => [...visit.files.values()].reduce((sum, count) => sum + count, 0);
  const tellTalk = () => {
    const total = got(), count = visit.files.size;
    const amount = total ? `got ${bytes(total)} back` : "got this page back";
    say("talked", [
      ...(isSecure ? ["Over ", ["secured", visit.other.count ? "two encrypted connections" : "an encrypted connection"], " it "] : [["secured", "Without encryption"], ", it "]),
      ["talked", amount], ", and ", ["now", "you’re still here"], ".",
    ]);
    title("talked", total ? `Got ${bytes(total)} in ${plural(count, "answer")}` : "Got this page");
    const largest = [...visit.files].filter(([, size]) => size).sort((one, other) => other[1] - one[1]).slice(0, visit.other.count ? 2 : 3);
    facts("talked", [...largest.map(([name, size]) => [bytes(size), name]), [visit.other.language, visit.other.count && `${bytes(visit.other.count)}, a second connection`]]);
  };
  const tellTime = () => {
    const now = performance.now();
    label("now", `+${brief(Math.floor(now / 1e3) * 1e3 || now)}`);
    title("now", `Here for ${spelled(now)}`);
  };

  /** Bytes, with the stretch of time they came in. */
  const add = (name, count, start, end, protocol) => {
    visit.files.set(name, (visit.files.get(name) ?? 0) + count);
    if (count) visit.chunks.push({ start, end: Math.max(start + 0.1, end), count, isDrawn: false });
    // One connection speaks one language. Browsers often go on in HTTP/3, and that is a second connection.
    if (count && protocol && page?.nextHopProtocol && protocol !== page.nextHopProtocol) {
      visit.other.count += count;
      visit.other.language = language[protocol] ?? protocol;
    }
  };
  const file = (url) => new URL(url, location).pathname.split("/").pop() || "this page";

  // The film is counted piece by piece while it comes in, so its own entry is left out.
  const heard = (entry) => {
    if (entry.initiatorType === "fetch" && /film-/.test(entry.name)) return;
    if (new URL(entry.name).host === location.host) add(file(entry.name), entry.transferSize || 0, entry.responseStart || entry.startTime, entry.responseEnd, entry.nextHopProtocol);
  };

  // Under the title the graph covers the time in which something came in. In the row at the top it is the last minute,
  // and it glides on once a second.
  const isRowShown = () => carried.classList.contains("shown");
  const first = page?.requestStart ?? 0, last = () => Math.max(0, ...visit.chunks.map((chunk) => chunk.end));
  const reachOf = (now) => isRowShown() ? [now - 6e4, now] : [first, Math.max(first + 40, last() * 1.01)];
  let shown = null, frame = 0, beat = 0, isLate = false, wasRow = false;
  const paint = ([from, to], share) => drawVisit(isRowShown() ? trail : talk, from, to, share, isRowShown());
  const still = () => { if (!frame) paint(shown = reachOf(performance.now()), 1); };

  /** Moves the bars on to this moment, in the app's quarter of a second. */
  const move = () => {
    if (frame) return void (isLate = true);
    const began = performance.now(), isRow = isRowShown(), target = reachOf(began);
    const before = shown && wasRow === isRow ? shown : target;
    wasRow = isRow;
    const settle = () => {
      paint(shown = isRow === isRowShown() ? target : reachOf(performance.now()), 1);
      for (const chunk of visit.chunks) chunk.isDrawn = true;
      frame = 0;
      if (isLate) { isLate = false; move(); }
    };
    if (calm.matches) return settle();
    const next = () => {
      const share = ease(Math.min(1, (performance.now() - began) / 240));
      if (share >= 1) return settle();
      paint(before.map((edge, index) => edge + (target[index] - edge) * share), share);
      frame = requestAnimationFrame(next);
    };
    frame = requestAnimationFrame(next);
  };

  const tellSpan = () => { if (last()) label("talked", `+${brief(first)} to +${brief(last())}`); };

  const tell = () => { tellTalk(); tellSpan(); move(); };

  // Only while somebody looks: once a second at first, and then whenever the words change or the bars would have moved.
  const tick = () => {
    clearTimeout(beat);
    if (document.hidden) return;
    tellTime();
    const now = performance.now(), isGliding = isRowShown() && now - last() < 62e3;
    if (isGliding) move();
    beat = setTimeout(tick, now < 6e4 || isGliding ? 1e3 - now % 1e3 : 6e4 - now % 6e4);
  };
  document.addEventListener("visibilitychange", tick);

  // Where the window is wider than the screen, the arrow keys move it as well.
  const pan = $(".pan");
  const letScroll = () => { if (pan.scrollWidth > pan.clientWidth) pan.tabIndex = 0; else pan.removeAttribute("tabindex"); };
  const again = () => { readColors(); all("canvas[data-bars]").forEach(drawSample); letScroll(); still(); };
  dark.addEventListener("change", again);
  new ResizeObserver(again).observe($("main"));

  new PerformanceObserver((list) => {
    list.getEntries().forEach(heard);
    tell();
  }).observe({ type: "resource", buffered: true });
  const whenLoaded = () => setTimeout(() => {
    const done = performance.getEntriesByType("navigation")[0];
    if (done) add("this page", done.transferSize || 0, done.responseStart, done.responseEnd);
    tell();
  });
  document.readyState === "complete" ? whenLoaded() : addEventListener("load", whenLoaded, { once: true });

  // Cloudflare says which encryption it agreed on. The answer has more in it, and only this is read.
  if (isSecure) fetch("/cdn-cgi/trace").then((answer) => answer.ok ? answer.text() : "").then((text) => {
    const version = /^tls=TLSv([\d.]+)$/m.exec(text)?.[1];
    if (version) { visit.tls = `TLS ${version}`; tellSecurity(); }
  }).catch(() => {});

  // Choosing a stop

  /** What a panel says right now, as one text. It is said once, and not again when a number in it goes on. */
  const told = (panel) => [...panel.querySelectorAll("h2, dl > div, p, span")].map((part) => part.matches("div") ? `${part.firstChild.textContent}: ${part.lastChild.textContent}.` : part.textContent.trim().replace(/([^.])$/, "$1.")).join(" ");
  const pick = (stop) => {
    chosen.stop = stop === chosen.stop ? "" : stop;
    for (const button of all(".stop")) button.setAttribute("aria-pressed", String(button.dataset.stop === chosen.stop));
    for (const panel of all("[data-panel]")) panel.classList.toggle("shown", panel.dataset.panel === chosen.stop);
    whole.classList.toggle("shown", Boolean(chosen.stop));
    $("#spoken").textContent = told($(`[data-panel="${chosen.stop}"]`));
    still();
  };
  whole.addEventListener("click", () => { const last = chosen.stop; pick(""); $(`.stop[data-stop="${last}"]`)?.focus({ preventScroll: true }); });
  const stops = all(".stop");
  for (const button of stops) button.addEventListener("click", () => pick(button.dataset.stop));
  $("#line").addEventListener("keydown", (event) => {
    const to = { ArrowRight: 1, ArrowLeft: -1 }[event.key], at = stops.indexOf(document.activeElement);
    if (!to || at < 0) return;
    event.preventDefault();
    const next = stops[Math.min(stops.length - 1, Math.max(0, at + to))];
    next.focus();
    if (next.dataset.stop !== chosen.stop) pick(next.dataset.stop);
  });
  addEventListener("keydown", (event) => { if (event.key === "Escape" && chosen.stop) pick(""); });
  const follow = (event) => {
    const link = event.target.closest?.("a[data-pick]");
    if (!link || (event.type === "keydown" && event.key !== " ")) return;
    event.preventDefault();
    pick(link.dataset.pick);
    $(`.stop[data-stop="${link.dataset.pick}"]`).focus({ preventScroll: true, focusVisible: event.type === "keydown" || event.detail === 0 });
  };
  $("#story").addEventListener("click", follow);
  $("#story").addEventListener("keydown", follow);

  // Out of sight, the line goes on as a row at the top.

  carried.hidden = false;
  new IntersectionObserver(([entry]) => {
    carried.classList.toggle("shown", !entry.isIntersecting && entry.boundingClientRect.top < 0);
    still();
    tick();
  }, { rootMargin: "-52px 0px 0px" }).observe($("#line"));

  // The film

  const film = $("#film"), play = $("#play");
  let asked = null, wanted = !calm.matches && !navigator.connection?.saveData, isNear = false;
  const load = () => asked ??= (async () => {
    const name = dark.matches ? "film-dark.mp4" : "film-light.mp4", answer = await fetch(`/media/${name}`);
    if (!answer.ok) throw new Error(String(answer.status));
    const parts = [], reader = answer.body.getReader();
    const pieces = [];
    for (let last = performance.now(); ;) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      pieces.push([value.length, last, last = performance.now()]);
    }
    // One that was kept from an earlier visit didn't come over this connection.
    await new Promise((resolve) => setTimeout(resolve));
    const entry = performance.getEntriesByName(answer.url).at(-1);
    if (entry?.transferSize !== 0) for (const piece of pieces) add(name, ...piece, entry?.nextHopProtocol);
    tell();
    film.src = URL.createObjectURL(new Blob(parts, { type: "video/mp4" }));
  })();
  const roll = async () => {
    try {
      if (wanted && isNear) { await load(); if (wanted && isNear) await film.play(); } else film.pause();
    } catch { asked = film.src ? asked : null; wanted = false; }
    play.textContent = wanted ? "Pause" : "Play";
    play.setAttribute("aria-label", `${play.textContent} the film`);
  };
  film.addEventListener("playing", () => film.classList.add("ready"));
  play.hidden = false;
  play.addEventListener("click", () => { wanted = !wanted; roll(); });
  dark.addEventListener("change", () => { asked = null; film.classList.remove("ready"); film.removeAttribute("src"); film.load(); roll(); });
  new IntersectionObserver(([entry]) => { isNear = entry.isIntersecting; roll(); }, { threshold: 0.2 }).observe(film);

  readColors();
  all("canvas[data-bars]").forEach(drawSample);
  tellTalk();
  tick();
  document.documentElement.classList.add("opening");
}

document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", start) : start();
