"use strict";
const { invoke } = window.__TAURI__.core;
const win = window.__TAURI__.window.getCurrentWindow();
const $ = (id) => document.getElementById(id);
const NS = "http://www.w3.org/2000/svg";

/* Every string reaches the page as text, never as HTML: names come from files on disk. */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else if (k.startsWith("aria-") || k === "title" || k === "role") e.setAttribute(k, v);
    else e[k] = v;
  }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
  return e;
}
function ic(name, cls = "", filled = false) {
  const [size, ...ds] = ICONS[name][filled ? 1 : 0];
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", `0 0 ${size} ${size}`);
  s.setAttribute("class", "i " + cls);
  s.setAttribute("aria-hidden", "true");
  for (const d of ds) { const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); s.append(p); }
  return s;
}
const btn = (c, g, t, f, o = {}) => el("button", { class: c, onclick: f, ...o }, g && ic(g), t && el("span", {}, t));
const icon = (g, t, f) => btn("s", g, "", f, { title: t, "aria-label": t });
const path = (p) => el("span", { class: "sub path", title: p }, p);
const badge = (k, t) => el("span", { class: "badge " + k }, t);
const sw = (t, on, f, dis = false) => el("label", { class: "sw" }, el("input", { type: "checkbox", role: "switch", checked: on, disabled: dis, onchange: (e) => f(e.target.checked), "aria-label": t }));
const row = (g, t, d, ...c) => el("div", { class: "row item" }, typeof g === "string" ? ic(g, "ic") : g, el("div", { class: "grow" }, el("div", { class: "t1" }, t), d && el("div", { class: "sub" }, d)), ...c);
const group = (...k) => el("div", { class: "card group" }, ...k);
const empty = (g, t, s, ...k) => el("div", { class: "empty" }, ic(g), el("div", { class: "t1" }, t), el("div", { class: "sub" }, s), ...k);

let cleanInfo = null;
let S = null, page = "home", toastT, gamesList = null, tw = null, facts = null, evs = [], cats = [];
const open = new Set();
/* Expander that survives re-rendering. */
function exp(key, title, ...kids) {
  return el("details", { open: open.has(key), ontoggle: (e) => (e.target.open ? open.add(key) : open.delete(key)) },
    el("summary", {}, el("span", { class: "grow" }, title), ic("down", "chev")), el("div", { class: "body" }, ...kids));
}
function toast(t) {
  $("toast").textContent = t; $("toast").hidden = false;
  clearTimeout(toastT); toastT = setTimeout(() => ($("toast").hidden = true), 5000);
}
async function call(name, args, done) {
  try { const r = await invoke(name, args); if (done) toast(done); await refresh(true); return r; }
  catch (e) { toast(String(e)); await refresh(true); }
}
/* Safe choice focused; Esc means no. */
function ask(title, text, yes, danger) {
  return new Promise((ok) => {
    const d = $("dlg");
    d.querySelector("h3").textContent = title; d.querySelector("p").textContent = text;
    const no = btn("b", null, "إلغاء", () => d.close("no"));
    d.querySelector("footer").replaceChildren(btn(danger ? "p danger" : "p", null, yes, () => d.close("yes")), no);
    d.onclose = () => ok(d.returnValue === "yes");
    d.returnValue = ""; d.showModal(); no.focus();
  });
}

const pages = { protect: ["الحالة", "shield", protectPage], apps: ["البرامج المعزولة", "app", appsPage], act: ["الحجر والسجل", "record", activity], home: ["الرئيسية", "home", home], games: ["الألعاب", "game", gamesPage], tune: ["التحسينات", "speed", tune], set: ["الإعدادات", "set", settings] };
/* Two sections, one app: protection and games share the tray icon, the settings and the log. */
const sections = { protect: ["الحماية", "shield", ["protect", "apps", "act", "set"]], games: ["الألعاب", "game", ["home", "games", "tune", "set"]] };
let section = localStorage.getItem("section") || "games";
const lastPage = { protect: "protect", games: "home" };
function sectionBar() {
  const y = S && S.system, bad = y ? y.items.some((i) => i.bad) : false, sus = y ? y.items.length > 0 : false;
  $("sect").replaceChildren(...Object.entries(sections).map(([k, [t, g]]) => el("button", { role: "tab", "aria-selected": String(k === section), tabIndex: -1, onclick: () => { if (k !== section) { lastPage[section] = page; section = k; localStorage.setItem("section", k); go(lastPage[k]); } } },
    ic(g, "", k === section), el("span", {}, t), k === "protect" && (bad || sus) && el("span", { class: "dot" + (bad ? " bad" : "") }))));
}
function nav() {
  sectionBar();
  $("nav").replaceChildren(...sections[section][2].map((k) => [k, pages[k]]).map(([k, [t, g]]) => {
    const on = k === page;
    return el("button", { class: k === "set" ? "push" : "", "aria-label": t, title: t, "aria-current": on ? "page" : "false", onclick: () => go(k) }, ic(g, "", on), el("span", {}, t),
      k === "games" && S && S.suggested.length > 0 && el("span", { class: "count" }, String(S.suggested.length)),
      k === "act" && S && S.quarantine.length > 0 && el("span", { class: "count" }, String(S.quarantine.length)));
  }));
}
async function go(p) {
  if (!sections[section][2].includes(p)) { section = Object.keys(sections).find((k) => sections[k][2].includes(p)); localStorage.setItem("section", section); }
  page = p; await refresh(true);
  document.querySelector("main").scrollTop = 0;
  const e = $("page"); e.classList.remove("in"); void e.offsetWidth; e.classList.add("in");
}

/* ---------- protection (from Hisn) ---------- */
let progs = [], zones = [], tele = null, advice = [], boostTools = null, abResult = null, def, defAge = null, allowed = [];
const base = (p) => p.split("\\").pop();
const tr = (r) => r.startsWith("Defender:") ? "كشفه Defender: " + r.slice(9).trim()
  : r.includes("double extension") ? "برنامج متنكر كمستند"
  : r.includes("downloaded") ? "بلا ناشر معروف ومحمّل من الإنترنت"
  : r.includes("modified after") ? "عُدّل بعد توقيعه الأصلي"
  : r.includes("replaces a Windows") ? "مكتبة تحل محل ملف من Windows: غالباً كراك أو تعديل للعبة، وأحياناً فيروس"
  : r.includes("unsigned") ? "بلا ناشر معروف"
  : r.includes("text-direction") ? "اسم فيه رموز خفية"
  : r.includes("rarely") ? "نوع ملف نادراً ما يكون سليماً" : r;

/* [kind, icon, title, text, button] for the protection state, worst first. */
function protectState() {
  const y = S.system, bad = y.items.filter((i) => i.bad).length, sus = y.items.length - bad;
  return y.progress.running ? ["off", "scan", "جاري فحص الجهاز", y.progress.stage === 1 ? "فحص Defender السريع للذاكرة وبرامج بدء التشغيل." : `فحصنا ${y.progress.files.toLocaleString("ar")} ملف…`, null]
    : bad ? ["bad", "shieldbad", `${bad} ملف خبيث لم يُحجر`, "انقله إلى الحجر من صفحة الحماية.", page === "protect" ? null : btn("p", null, "عرض", () => go("protect"))]
    : def === false ? ["warn", "shieldbad", "حماية Windows مطفأة", "شغّل الحماية اللحظية في Defender، فحصن لا يعوّضها.", btn("p", null, "فتح أمان Windows", () => call("open_security"))]
    : defAge != null && defAge > 3 ? ["warn", "shieldbad", `تعريفات Defender عمرها ${defAge} أيام`, "التعريفات القديمة لا تعرف الفيروسات الجديدة. حدّثها الآن.", btn("p", "sync", "تحديث الآن", async () => { toast("جاري تحديث التعريفات…"); await call("defender_update", {}, "حُدّثت تعريفات Defender"); checkDefender(); })]
    : !y.sig_count && !y.sig_busy ? ["warn", "shieldbad", "قاعدة بصمات الفيروسات غير منزّلة", "حصن يتعرف بها على ملايين الفيروسات المعروفة حتى بدون Defender. التنزيل مرة واحدة (حوالي 200 ميجا) ثم تحديث يومي صغير.", btn("p", "down", "تنزيل الآن", sigUpdate)]
    : !y.last ? ["warn", "shieldbad", "لم يُفحص الجهاز بعد", "افحصه مرة، وبعدها نراقب كل برنامج جديد تلقائياً.", btn("p", "scan", "افحص الآن", () => call("sys_scan"))]
    : !S.watching ? ["warn", "shieldbad", "المراقبة متوقفة", "البرامج الجديدة لا تُفحص تلقائياً.", btn("p", null, "الإعدادات", () => go("set"))]
    : sus ? ["warn", "shield", `${sus} ملف مشبوه`, "لم نوقفها. شغّلها معزولة من حصن أو من قائمة الزر الأيمن.", page === "protect" ? null : btn("p", null, "عرض", () => go("protect"))]
    : allowed.length ? ["warn", "shieldbad", "تهديدات مسموحة في Defender", "سمحت سابقاً بـ: " + allowed.join("، ") + ". لن يكشفها الفحص.", btn("p", null, "مراجعة", () => call("open_security"))]
    : ["ok", "shield", "جهازك تحت المراقبة", "كل برنامج جديد يصل لأقراصك يُفحص تلقائياً.", null];
}
async function sigUpdate() {
  toast("جاري تنزيل قاعدة البصمات… قد يأخذ بضع دقائق.");
  const m = await call("sigdb_update");
  if (m) toast(m);
}
function protectHero() {
  const [k, g, t, s, b] = protectState();
  return el("div", { class: "hero " + k }, el("div", { class: "disc" }, ic(g, "", true)), el("div", { class: "grow" }, el("h1", {}, t), el("div", { class: "sub big" }, s)), b);
}
async function enter(r) {
  if (await ask("الانتقال لشاشة البرنامج؟", "للرجوع: Ctrl+Alt+Home أو الزر أعلى الشاشة.\n\nسترجع تلقائياً بعد 15 ثانية إن لم تضغط «ابقَ هنا».\n\nلا تكتب فيها كلمة مرور مهمة: البرنامج يرى ما تكتبه داخل شاشته.", "انتقال")) call("enter_screen", { id: r.id });
}
const runningBox = (r) => el("div", { class: "card row" }, ic("shield", "ic", true), el("div", { class: "grow" }, el("div", { class: "t1" }, base(r.path)), el("div", { class: "sub" }, (r.private ? "شاشة منفصلة" : "على شاشتك") + " · " + (r.net ? "الإنترنت مسموح" : "بلا إنترنت"))),
  r.private && btn("p", "desk", "انتقال", () => enter(r)), btn("b", "stop", "إيقاف", () => call("stop", { id: r.id })));
const ruleText = {
  "injects code into other programs": "يحقن كوداً في برامج أخرى",
  "hollows out another program": "يتنكر داخل برنامج آخر",
  "records the keyboard": "يسجّل ما تكتبه",
  "downloads and runs files": "ينزّل ملفات ويشغّلها",
  "hides from analysis": "يتهرب من الفحص",
  "encrypts files in bulk": "يشفّر الملفات بالجملة",
  "hides which functions it uses": "يخفي ما يفعله",
  "packed with a tool that hides its contents": "مضغوط بأداة تخفي محتواه",
  "code that rewrites itself": "كود يعدّل نفسه",
  "encrypted code": "كود مشفّر",
  "deletes Windows restore copies (ransomware)": "يحذف نسخ الاسترجاع (فدية)",
  "disables Windows recovery (ransomware)": "يعطّل استرجاع Windows (فدية)",
  "deletes backups (ransomware)": "يحذف النسخ الاحتياطية (فدية)",
  "writes to the raw disk": "يكتب على القرص مباشرة",
  "turns off Defender": "يطفي Defender",
  "hides itself from Defender": "يستثني نفسه من Defender",
  "turns off the firewall": "يطفي الجدار الناري",
  "reads saved browser passwords": "يقرأ كلمات المرور المحفوظة",
  "looks for crypto wallets": "يبحث عن محافظ العملات",
  "steals Discord sessions": "يسرق جلسة Discord",
  "steals Telegram sessions": "يسرق جلسة Telegram",
  "adds itself to startup": "يضيف نفسه لبدء التشغيل",
  "creates scheduled tasks": "ينشئ مهام مجدولة",
  "runs hidden PowerShell": "يشغّل PowerShell مخفي",
  "deletes itself after running": "يحذف نفسه بعد التشغيل",
  "sends data to a Telegram bot": "يرسل بيانات لبوت Telegram",
  "sends data to a Discord webhook": "يرسل بيانات لـ Discord",
  "downloads commands from Pastebin": "ينزّل أوامر من Pastebin",
};
const shortReason = (r) => r.startsWith("rules: ") ? ruleText[r.slice(7)] || r.slice(7)
  : r === "locked" ? "مقفل: من الإنترنت بلا توقيع"
  : r.startsWith("loads ") ? "يحمّل مكتبة مشبوهة: " + r.slice(6)
  : r.startsWith("startup: hidden") ? "PowerShell مخفي عند الإقلاع"
  : r === "startup: mshta" ? "mshta عند الإقلاع"
  : r.includes("runs a file from a user folder") ? "يشغّل ملفاً من مجلد المستخدم"
  : r.includes("from a temporary folder") ? "يبدأ من مجلد مؤقت"
  : r.includes("unsigned program in a user folder") ? "بلا توقيع ويبدأ مع Windows"
  : r.startsWith("running:") ? "يعمل من مجلد مؤقت بلا توقيع"
  : r.startsWith("hosts: blocks") ? "يحجب " + r.slice(14)
  : r.startsWith("hosts: redirects") ? "يحوّل " + r.slice(17).replace(" to ", " إلى ")
  : r.includes("Windows library") ? "ينتحل مكتبة Windows" : r.includes("double extension") ? "امتداد مزدوج" : r.includes("modified after") ? "معدّل بعد توقيعه" : r.includes("text-direction") ? "اسم فيه رموز خفية" : r.includes("rarely") ? "نوع ملف نادر" : r.startsWith("Defender") ? r.replace("Defender: ", "") : tr(r);
async function unstart(i) {
  if (!(await ask("إزالته من بدء التشغيل؟", i.name + "\nلن يبدأ مع Windows بعد الآن. البرنامج نفسه يبقى في مكانه.", "إزالة"))) return;
  const m = await call("sys_disable_startup", { id: i.key });
  if (m) toast(m);
}
function itemMenu(i, anchor) {
  menu(anchor, el("div", { class: "mh" }, el("div", { class: "t1", dir: "auto" }, i.name), el("span", { class: "sub path", title: i.detail || i.path }, i.detail || i.path)), [
    i.kind === "startup" && ["power", "إزالة من بدء التشغيل", () => unstart(i)],
    ["open", "عرض في المجلد", () => call("reveal", { path: i.path })],
    i.exe && !i.bad && i.running && ["play", "تشغيل نسخة معزولة بجانبه", () => call("launch", { path: i.path })],
    ["box", "نقل إلى الحجر", async () => { if (await ask("نقل إلى الحجر؟", i.name + "\nقد يتوقف البرنامج عن العمل. تقدر تسترجعه من «الحجر والسجل».", "حجر")) call("q_add", { path: i.path }, "نُقل إلى الحجر"); }, i.bad],
    !i.bad && ["ok", "أثق به", async () => { if (await ask("تثق به؟", i.name + "\nلن ننبهك عنه مرة أخرى.", "أثق به")) call("sys_trust", { path: i.key }); }],
  ]);
}
function sysItem(i) {
  const dir = i.path.split("\\").slice(0, -1).join("\\");
  const more = icon("more", "خيارات " + i.name, (e) => itemMenu(i, e.currentTarget));
  const main = i.bad && i.kind !== "hosts" ? btn("p", "box", "حجر", () => call("q_add", { path: i.path }, "نُقل إلى الحجر"))
    : i.kind === "startup" ? btn("p", "power", "إزالة من بدء التشغيل", () => unstart(i))
    : i.kind === "hosts" ? btn("b", "open", "عرض الملف", () => call("reveal", { path: i.path }))
    : !i.exe ? null
    : i.running ? btn("p", "play", "أوقفه وأعد تشغيله معزولاً", async () => { if (await ask("إيقافه وتشغيله معزولاً؟", i.name + "\nسيُغلق الآن وقد تضيع أي بيانات غير محفوظة فيه، ثم يعود داخل الحاوية بلا وصول لملفاتك أو الإنترنت.", "إيقاف وإعادة")) { toast("جاري الإيقاف ثم التشغيل المعزول…"); call("sys_restart_isolated", { path: i.path }); } })
    : btn("b", "play", "تشغيل معزول", async () => { toast("جاري الفحص ثم التشغيل…"); await call("launch", { path: i.path }); });
  return el("div", { class: "row item finding", oncontextmenu: (e) => { e.preventDefault(); itemMenu(i, more); } },
    el("div", { class: "fic " + (i.bad ? "bad" : "warn") }, ic(i.kind === "startup" ? "power" : i.kind === "hosts" ? "globe" : i.bad ? "bad" : i.exe ? "app" : "file", "", true)),
    el("div", { class: "grow" },
      el("div", { class: "row tight tags" }, el("span", { class: "t1", dir: "auto" }, i.name), ...i.reasons.slice(0, 2).map((r) => badge(i.bad ? "bad" : "warn", shortReason(r))), i.reasons.length > 2 && el("span", { class: "badge", title: i.reasons.slice(2).map(shortReason).join("، ") }, "+" + (i.reasons.length - 2)), i.running && badge("off", "يعمل الآن")),
      el("span", { class: "sub path", title: i.detail || dir }, i.kind === "startup" ? "يبدأ مع Windows · " + (i.detail || dir) : i.kind === "hosts" ? "ملف hosts: يتحكم في وجهة المواقع" : dir)),
    main, more);
}
function stat(g, k, v, s) {
  return el("div", { class: "stat" }, el("div", { class: "row tight", style: "gap:8px" }, ic(g, "ic " + (k === "bad" ? "cbad" : k === "warn" ? "cwarn" : k === "ok" ? "cok" : "cdim"), k !== "off"), el("span", { class: "sub" }, s)), el("div", { class: "v" }, v));
}
function protectPage() {
  const y = S.system, p = y.progress;
  const fact = (k, t, s) => row(k === "ok" ? "ok" : k === "warn" ? "warn" : "bad", t, s, badge(k, k === "ok" ? "محمي" : k === "warn" ? "جزئي" : "غير محمي"));
  const ago = (t) => { const m = Math.round((Date.now() / 1000 - t) / 60); return m < 1 ? "الآن" : m < 60 ? `قبل ${m} دقيقة` : m < 1440 ? `قبل ${Math.round(m / 60)} ساعة` : `قبل ${Math.round(m / 1440)} يوم`; };
  const bad = y.items.filter((i) => i.bad), sus = y.items.filter((i) => !i.bad);
  const [k, g, t, sub, act] = protectState();
  const scanBtn = btn(act ? "b" : "p", "scan", p.running ? "جاري الفحص…" : "فحص شامل", () => call("sys_scan"), { disabled: p.running });
  return [S.update && updateCard(),
    el("div", { class: "hero " + k }, el("div", { class: "disc" }, ic(g, "", true)), el("div", { class: "grow" }, el("h1", {}, t), el("div", { class: "sub big" }, sub)),
      el("div", { class: "row", style: "gap:8px" }, act && !y.last ? null : act, scanBtn)),
    p.running && el("div", { class: "card" }, el("div", { class: "row tight" }, el("span", { class: "grow t1" }, p.stage === 1 ? "فحص Defender السريع" : `فحص الأقراص · ${p.files.toLocaleString("ar")} ملف`), el("span", { class: "sub" }, p.stage === 1 ? "1 من 2" : "2 من 2")), p.at && el("span", { class: "sub path" }, p.at), el("div", { class: "prog" })),
    el("div", { class: "stats" },
      stat("scan", y.last ? "ok" : "warn", y.last ? ago(y.last) : "لم يُفحص", "آخر فحص"),
      stat("lock", y.sig_busy ? "off" : y.sig_count ? "ok" : "warn", y.sig_busy ? "يُحدَّث…" : y.sig_count ? (y.sig_count / 1e6).toFixed(1) + " مليون" : "غير منزّلة", "بصمات فيروسات معروفة"),
      stat("eye", S.watching ? "ok" : "warn", S.watching ? "تعمل" : "متوقفة", "المراقبة التلقائية"),
      stat("shield", def === false ? "bad" : defAge > 3 ? "warn" : def ? "ok" : "off", def === false ? "مطفأ" : defAge == null ? "—" : defAge === 0 ? "محدّث اليوم" : `قبل ${defAge} يوم`, "تعريفات Defender")),
    S.running.length > 0 && el("h2", {}, "يعمل الآن معزولاً"), ...S.running.map(runningBox),
    bad.length > 0 && el("h2", {}, `خبيث (${bad.length})`), bad.length > 0 && el("div", { class: "card group" }, ...bad.map(sysItem)),
    sus.length > 0 && el("div", { class: "h2" }, el("h2", {}, `للمراجعة (${sus.length})`), el("span", { class: "sub" }, "مشبوه لا يعني خبيث. لم نوقف شيئاً.")),
    ...[["startup", "يبدأ مع Windows"], ["process", "يعمل الآن"], ["hosts", "ملف hosts"], ["", "ملفات"]].flatMap(([k, t]) => {
      const list = sus.filter((i) => i.kind === k);
      return list.length && sus.length > list.length ? [el("div", { class: "sub", style: "margin:10px 0 4px" }, t), el("div", { class: "card group" }, ...list.map(sysItem))] : list.length ? [el("div", { class: "card group" }, ...list.map(sysItem))] : [];
    }),
    !bad.length && !sus.length && y.last && el("div", { class: "card" }, empty("shield", "لا شيء يحتاج انتباهك", "حصن يفحص كل برنامج جديد يصل لمجلدك الشخصي وأقراصك الأخرى.")),
    el("div", { class: "card only", style: "margin-top:12px" }, exp("watch", "ماذا يراقب حصن؟",
      row(ic("ok", "ic cok", true), "كل برنامج جديد", "في مجلدك الشخصي وأقراصك الأخرى: يُقارن بقاعدة البصمات ويفحصه Defender لحظة وصوله."),
      row(ic("ok", "ic cok", true), "الفيروسات الجديدة", "محرك قواعد حصن يقرأ البرنامج بدون تشغيله: هل يحقن كوداً، يسجّل الكيبورد، يسرق كلمات المرور، يحذف نسخ الاسترجاع… والخطير يُقفل ويعمل معزولاً."),
      row(ic("ok", "ic cok", true), "حتى بدون Defender", "قاعدة بصمات حصن الخاصة (VirusShare) تتحدّث يومياً، وعلامات الخطر والقفل والعزل تعمل وحدها."),
      row(ic("ok", "ic cok", true), "البرامج الغريبة", "برنامج جديد من الإنترنت بلا توقيع يُقفل ويعمل معزولاً دائماً، حتى من Explorer."),
      row(ic("ok", "ic cok", true), "بدء التشغيل", "أي برنامج يضيف نفسه للتشغيل مع Windows أو كمهمة مجدولة، خلال دقيقة."),
      row(ic("ok", "ic cok", true), "العمليات الغريبة", "برامج بلا توقيع تعمل من مجلد مؤقت أو التنزيلات."),
      row(ic("ok", "ic cok", true), "ملف hosts", "إذا حجب تحديثات الحماية أو حوّل مواقع معروفة لعنوان آخر."),
      row(ic("ok", "ic cok", true), "فحص شامل أسبوعي", "يتوقف أثناء اللعب، وفحص الملفات الجديدة ينتظر حتى تنتهي.")),
      exp("facts", "ماذا تحمي العزلة؟",
      fact("ok", "ملفاتك الشخصية", "البرنامج المعزول لا يرى إلا مجلده."),
      fact("ok", "الإنترنت", "مقطوع إلا إذا سمحت."),
      fact("ok", "التشغيل التلقائي والمهام المجدولة", "ممنوعان."),
      fact("warn", "الكيبورد والشاشة والماوس", "مع «شاشة منفصلة» فقط."),
      fact("warn", "الفتح من Explorer", "الضغط المزدوج لا يعزل. استخدم «تشغيل معزول في حصن» من قائمة الزر الأيمن."))),
    el("div", { class: "sub", style: "margin-top:12px" }, "مجلدات الألعاب لا تُفحص ولا تُعزل، حتى لا يتعارض حصن مع أنظمة Anti-cheat.")];
}
function progMenu(p, anchor) {
  menu(anchor, el("div", { class: "mh" }, el("div", { class: "t1", dir: "auto" }, p.name), el("span", { class: "sub path", title: p.path }, p.path)), [
    ["open", "عرض في المجلد", () => call("reveal", { path: p.path })],
    ["shield", p.strict ? "إلغاء العزل الأشد" : "عزل أشد (قد يمنع البرنامج من العمل)", () => savePerm(p, { strict: !p.strict })],
    p.added && ["del", "إزالة من القائمة", () => call("prog_remove", { path: p.path }), true],
    p.locked && ["ok", "إلغاء القفل (أثق به)", async () => { if (await ask("إلغاء القفل؟", p.name + "\nسيعمل بعدها بشكل عادي خارج العزل، بكامل الوصول لملفاتك والإنترنت.", "إلغاء القفل", true)) call("sys_unlock", { path: p.path }, "أُلغي القفل"); }],
  ]);
}
async function savePerm(p, c) {
  const n = { path: p.path, net: p.net, write: p.write, strict: p.strict, screen: p.screen, ...c };
  if (c.net && !(await ask("السماح بالإنترنت؟", `سيقدر ${p.name} على إرسال أي شيء يراه.\n\nيُلغى السماح إذا تغيّر الملف.`, "السماح"))) return;
  if (c.write && !(await ask("السماح بالحفظ في مجلده؟", `سيقدر ${p.name} على تعديل كل الملفات في مجلده.`, "السماح"))) return;
  if (c.screen === false && !(await ask("إلغاء الشاشة المنفصلة؟", `قد يقدر ${p.name} على مراقبة ما تكتبه وتصوير شاشتك.`, "إلغاء الحماية", true))) return;
  call("set_perm", n, "تُطبّق عند التشغيل القادم");
}
/* A permission as a small square toggle: lit when allowed, so the card reads as what the program can do. */
const perm = (g, t, on, f) => el("button", { class: "perm" + (on ? " on" : ""), "aria-pressed": String(on), title: t, "aria-label": t, onclick: f }, ic(g));
const progIcons = new Map();
function progIcon(p) {
  const box = el("div", { class: "picon " + (p.bad ? "bad" : p.reasons.length ? "warn" : "") }, ic("app", "", true));
  const put = (src) => { if (src) box.replaceChildren(el("img", { src, alt: "" })); };
  if (progIcons.has(p.path)) put(progIcons.get(p.path));
  else invoke("prog_icon", { path: p.path }).then((x) => { progIcons.set(p.path, x); put(x); }).catch(() => progIcons.set(p.path, null));
  return box;
}
function program(p) {
  const why = p.bad ? "ملف خبيث" : "";
  const live = S.running.find((r) => r.path.toLowerCase() === p.path.toLowerCase());
  const start = async () => {
    toast("جاري الفحص ثم التشغيل…");
    const changed = await call("launch", { path: p.path });
    if (changed) toast("تغيّر الملف منذ آخر مرة، فأُلغيت صلاحياته المحفوظة.");
    else if (changed === false && p.screen) toast("يعمل في شاشة منفصلة. اضغط «انتقال» لرؤيته.");
  };
  const more = icon("more", "خيارات " + p.name, (e) => progMenu(p, e.currentTarget));
  const tag = p.bad ? badge("bad", "خبيث") : p.reasons.length ? badge("warn", shortReason(p.reasons[0])) : badge("off", "أضفته");
  const status = live ? (live.private ? "يعمل في شاشة منفصلة" : "يعمل الآن") : [p.net ? "إنترنت" : "بلا إنترنت", p.screen ? "شاشة منفصلة" : null, p.write ? "يحفظ" : "قراءة فقط"].filter(Boolean).join(" · ");
  return el("div", { class: "pcard" + (live ? " live" : ""), title: p.path, oncontextmenu: (e) => { e.preventDefault(); progMenu(p, more); } },
    el("div", { class: "top" }, progIcon(p), el("div", { class: "grow" }), more),
    el("div", { class: "name", dir: "auto" }, p.name),
    el("div", { class: "row tight", style: "gap:6px; min-height:20px" }, tag),
    el("div", { class: "sub st" }, status),
    el("div", { class: "perms" },
      perm("net", p.net ? "الإنترنت مسموح، اضغط للمنع" : "الإنترنت ممنوع، اضغط للسماح", p.net, () => savePerm(p, { net: !p.net })),
      perm("desk", p.screen ? "شاشة منفصلة، اضغط للإلغاء" : "على شاشتك، اضغط لتشغيله في شاشة منفصلة", p.screen, () => savePerm(p, { screen: !p.screen })),
      perm("edit", p.write ? "يقدر يحفظ في مجلده، اضغط للمنع" : "للقراءة فقط، اضغط للسماح بالحفظ", p.write, () => savePerm(p, { write: !p.write }))),
    el("div", { class: "acts" },
      why ? badge(p.bad ? "bad" : "warn", why)
        : live ? [live.private && btn("b", "desk", "انتقال", () => enter(live)), btn("b", "stop", "إيقاف", () => call("stop", { id: live.id }))]
        : btn("p", "play", "تشغيل معزول", start)));
}
/* Installers and crash reporters are rarely what the user wants to start. */
const helperExe = (p) => /\\_?(commonredist|redist|_redist|support)\\/i.test(p.path) || /(crash|handler|redist|unins|setup|dxweb|vc_|prereq|helper|ffmpeg|browser)/i.test(p.name);
let ptab = "all";
function appsPage() {
  const kinds = { all: ["الكل", () => true], locked: ["مقفلة", (p) => p.locked], flag: ["مشبوهة", (p) => !p.locked && (p.bad || p.reasons.length > 0)], added: ["أضفتها", (p) => p.added] };
  const avail = Object.entries(kinds).filter(([k, [, f]]) => k === "all" || progs.some(f));
  if (!avail.some(([k]) => k === ptab)) ptab = "all";
  const shown = progs.filter(kinds[ptab][1]).filter((p) => ptab !== "all" || !helperExe(p) || p.reasons.length);
  const hidden = ptab === "all" ? progs.filter((p) => helperExe(p) && !p.reasons.length) : [];
  const order = (a, b) => (b.bad - a.bad) || (b.reasons.length > 0) - (a.reasons.length > 0) || a.name.localeCompare(b.name);
  return [
    el("div", { class: "hero" }, el("div", { class: "disc" }, ic("app", "", true)), el("div", { class: "grow" }, el("h1", {}, "البرامج المعزولة"), el("div", { class: "sub big" }, "تعمل داخل حاوية: لا ترى ملفاتك ولا الإنترنت إلا بإذنك.")),
      el("div", { class: "row tight" },
        btn("b", "add", "عزل مجلد", async () => { if (await call("zone_add")) toast("تم عزل المجلد وقفل برامجه"); }),
        btn("p", "add", "إضافة برنامج", () => call("prog_add")))),
    zones.length > 0 && [
      el("div", { class: "sec" }, "المجلدات المعزولة"),
      group(...zones.map((z) => row("shield", base(z) || z, z,
        el("div", { class: "row tight" },
          btn("b", null, "فتح", () => call("reveal", { path: z })),
          btn("b", null, "إزالة العزل", async () => { if (await ask("إزالة العزل عن المجلد؟", "سيُفك قفل البرامج داخل:\n" + z, "إزالة العزل")) await call("zone_remove", { path: z }, "أُزيل العزل عن المجلد"); }))))),
    ],
    S.running.length > 0 && el("div", { class: "sub", style: "margin-bottom:8px" }, `${S.running.length} يعمل الآن معزولاً`),
    progs.length === 0 ? el("div", { class: "card" }, empty("app", "لا توجد برامج بعد", "البرامج المشبوهة تظهر هنا تلقائياً، وتقدر تضيف أي برنامج لا تثق به.\nأو اضغط عليه بالزر الأيمن في Explorer واختر «تشغيل معزول في حصن»."))
    : [avail.length > 2 && el("div", { class: "tabs" }, ...avail.map(([k, [t, f]]) => el("button", { class: "tab", "aria-selected": String(k === ptab), onclick: () => { ptab = k; refresh(); } }, t, el("span", { class: "count" }, String(progs.filter(f).length))))),
      el("div", { class: "pgrid" }, ...shown.sort(order).map(program)),
      hidden.length > 0 && el("div", { class: "card only tightcard", style: "margin-top:12px" }, exp("helpers", `أدوات مساعدة (${hidden.length})`, el("div", { class: "pgrid", style: "padding:12px" }, ...hidden.map(program)))),
      el("div", { class: "sub", style: "margin-top:12px" }, "الأزرار الصغيرة: الإنترنت، الشاشة المنفصلة، الحفظ. المضيئة مسموحة. الصلاحيات تُلغى تلقائياً إذا تغيّر الملف.")]];
}
async function checkDefender() { try { const d = await invoke("defender"); def = d.rtp; defAge = d.age; } catch { def = null; } try { allowed = await invoke("allowed_threats"); } catch {} if (page === "home" || page === "protect") refresh(); }

/* ---------- home ---------- */
function updateCard() {
  const u = S.update;
  return el("div", { class: "card" }, row(ic("sync", "ic cacc", true), "يتوفر تحديث: حصن " + u.version, u.notes.split("\n")[0] || null,
    btn("p", "sync", "تحديث", async () => { if (await ask("تحديث حصن؟", "سيُغلق حصن ويعود بعد التثبيت.\n\n" + u.notes, "تحديث")) call("update_install"); }, { disabled: u.busy })), u.busy && el("div", { class: "prog" }));
}
function hero() {
  const a = S.active;
  const who = S.games.length ? S.games.map((g) => g.name).join("، ") : "تفعيل يدوي";
  const sub = a ? `${who} · ${mins(S.since)}`
    : S.settings.auto ? "شغّل أي لعبة وسيبدأ وضع اللعب وحده، ثم يعيد كل شيء كما كان حين تخرج."
    : "التفعيل التلقائي مطفأ. فعّل وضع اللعب قبل أن تبدأ.";
  const b = a ? btn("b", "stop", "إيقاف", () => call("boost", { on: false }, "أعدنا كل شيء كما كان"))
    : btn("p", "flash", "تفعيل الآن", () => call("boost", { on: true }));
  return el("div", { class: "hero " + (a ? "on" : "") }, el("div", { class: "disc" }, ic(a ? "flash" : "game", "", true)),
    el("div", { class: "grow" }, el("h1", {}, a ? "وضع اللعب يعمل" : "جاهز للعب"), el("div", { class: "sub big" }, sub)), b);
}
const catName = { browsers: "المتصفحات", sync: "مزامنة الملفات", updaters: "المحدّثات وأدوات الخلفية", chat: "تطبيقات المراسلة", work: "تطبيقات العمل" };
const catIcon = { browsers: "globe", sync: "cloud", updaters: "sync", chat: "bell", work: "work" };
/* What holds the game back, measured every two seconds while playing. */
const limitText = {
  gpu: ["gpu", "warn", "كرت الشاشة هو الحد", "يعمل بكامل طاقته، والمعالج فيه مجال. لفريمات أكثر خفّف من إعدادات اللعبة: الدقة أو Render Resolution، الظلال، الجسيمات، والإضاءة. لا يوجد برنامج يقدر يزيد قوة الكرت."],
  cpu: ["speed", "warn", "المعالج هو الحد", "أنشط نواة شبه ممتلئة. حصن يخفف برامج الخلفية؛ ومن اللعبة خفّف ما يعتمد على المعالج: مدى الرؤية، الحشود، والفيزياء."],
  vram: ["gpu", "warn", "ذاكرة كرت الشاشة ممتلئة", "قد تسبب تقطيعاً مفاجئاً. خفّف جودة الخامات (Texture Resolution) أو الدقة."],
  ram: ["gauge", "warn", "ذاكرة الجهاز ممتلئة", "أغلق البرامج الثقيلة قبل اللعب."],
  throttle: ["speed", "bad", "المعالج يسخن أو مقيّد بالطاقة", "يعمل أبطأ من سرعته الأساسية وهو مشغول، وهذا سبب شائع لهبوط الفريمات المفاجئ. نظّف المراوح وفتحات التهوية، وفي اللابتوب وصّل الشاحن واختر وضع الأداء من برنامج الشركة. لا يوجد برنامج يقدر يتجاوز الحرارة."],
  none: ["ok", "ok", "توازن جيد", "الكرت مشغول بشكل صحي ولا شيء ممتلئ. لو صار فوق 90% وقت الاشتباك، خفّف المؤثرات مثل الجسيمات والظلال."],
  headroom: ["sparkle", "ok", "عندك مجال لجودة أعلى", "الكرت يعمل بأقل من طاقته والمعالج مرتاح. ارفع أولاً ما يحسّن الصورة مثل Render Resolution أو جودة الخامات، وأبقِ الكرت تحت 85% وقت الاشتباك حتى لا تطيح الفريمات. ولو الفريمات منخفضة رغم هذا، فاللعبة غالباً تحدّها: راجع Framerate Limit."],
  idle: ["info", "", "اللعبة لا ترسم الآن", "مصغّرة أو في شاشة تحميل. نكمل القياس حين ترجع لها."],
};
const gb = (b) => (b / 1073741824).toFixed(1);
function meter(t, pct, txt) {
  return el("div", { class: "meter" + (pct >= 90 ? " hot" : "") },
    el("div", { class: "row tight" }, el("span", { class: "grow sub" }, t), el("span", { class: "t1" }, txt)),
    el("div", { class: "bar" }, el("span", { style: "width:" + Math.max(2, Math.min(100, pct)).toFixed(0) + "%" })));
}
function perfCard() {
  const p = S.perf;
  if (!p) return el("div", { class: "card", id: "perf" }, row("gauge", "نقيس أداء جهازك أثناء اللعب…", "تظهر النتيجة بعد ثوانٍ."), el("div", { class: "prog" }));
  const [g, k, t, d] = limitText[p.limit] || limitText.none;
  const vramPct = p.vram_total ? (p.vram_game / p.vram_total) * 100 : 0;
  return el("div", { class: "card group", id: "perf" },
    row(ic(g, "ic " + (k === "bad" ? "cbad" : k === "warn" ? "cwarn" : k === "ok" ? "cok" : "cdim"), true), t, d),
    el("div", { class: "meters" },
      meter("كرت الشاشة", p.gpu_all, p.gpu_all.toFixed(0) + "%"),
      meter("أنشط نواة", p.core_max, p.core_max.toFixed(0) + "%"),
      p.vram_total > 0 && meter("ذاكرة الكرت", vramPct, gb(p.vram_game) + " / " + gb(p.vram_total) + " GB"),
      meter("ذاكرة الجهاز", p.ram, p.ram + "%"),
      p.cpu_speed > 0 && meter("سرعة المعالج من الأساسية", Math.min(100, p.cpu_speed), p.cpu_speed.toFixed(0) + "%")),
    p.top.length > 0 && el("div", { class: "item sub" }, "أكثر برامج الخلفية استهلاكاً للمعالج: ", ...p.top.map(([n, v]) => {
      const exe = n.toLowerCase() + ".exe", on = S.settings.extra.includes(exe);
      return el("span", { class: "chip", style: "margin-inline-start:4px" }, n + " " + v + "%",
        !on && el("button", { class: "chipbtn", title: "خفّفه أثناء اللعب من الآن", onclick: () => call("save_settings", { value: { ...S.settings, extra: [...S.settings.extra, exe] }, autostart: S.autostart }, "سيُخفَّف " + n + " أثناء اللعب. يُطبّق خلال ثوانٍ.") }, "خفّفه"));
    })));
}
window.__TAURI__.event.listen("perf", (e) => {
  if (!S) return;
  S.perf = e.payload;
  const old = $("perf");
  if (old && S.active && page === "home") old.replaceWith(perfCard());
});

function live() {
  const n = S.eased.reduce((a, x) => a + x.count, 0);
  return [el("h2", {}, "ما الذي يحدّ الأداء"), perfCard(), el("h2", {}, "ما يفعله حصن الآن"), group(
    row("power", "وضع الطاقة", S.power ? "على «الأداء الأفضل» حتى تنتهي الجلسة." : !S.settings.power ? "مطفأ من الإعدادات." : "لم يحتج تغييراً: خطتك عالية أصلاً، أو الجهاز على البطارية.", badge(S.power ? "ok" : "", S.power ? "مرفوع" : "كما هو")),
    row("leaf", "تطبيقات الخلفية", n ? `${n} عملية بأولوية أقل للمعالج والقرص والذاكرة وبوضع توفير الطاقة. لا شيء أُغلق.` : S.settings.throttle ? "لا توجد تطبيقات خلفية من القائمة تعمل الآن." : "التخفيف مطفأ من الإعدادات.", badge(n ? "ok" : "", n ? String(n) : "0"))),
    S.eased.length > 0 && el("div", { class: "card only tightcard" }, exp("eased", "التطبيقات المخففة",
      el("div", { class: "chips" }, ...S.eased.map((x) => el("span", { class: "chip" }, x.count > 1 ? `${x.name} ×${x.count}` : x.name)))))];
}
function plan() {
  const s = S.settings, onoff = (v) => badge(v ? "ok" : "", v ? "مفعّل" : "مطفأ");
  const list = s.cats.map((c) => catName[c]).filter(Boolean).join("، ") || "لا شيء";
  return [el("h2", {}, "عند تشغيل لعبة"), group(
    row("game", "يبدأ وحده", "نعرف ألعاب Steam وEpic وGOG وXbox وEA وUbisoft وBattle.net وRiot، وما تضيفه أنت.", onoff(s.auto)),
    row("power", "يرفع وضع الطاقة", s.battery ? "حتى على البطارية." : "على الشاحن فقط.", onoff(s.power)),
    row("leaf", "يخفف تطبيقات الخلفية", list, onoff(s.throttle)),
    row("undo", "يعيد كل شيء بعد الخروج", "حتى لو أُغلق حصن أو انطفأ الجهاز فجأة.", onoff(true)))];
}
function suggestions() {
  return S.suggested.map((x) => el("div", { class: "card" }, row("sparkle", `هل ${x.name} لعبة؟`, null,
    btn("p", null, "نعم، أضفها", () => call("suggestion", { path: x.path, accept: true }, "أُضيفت. سيعمل وضع اللعب معها تلقائياً.")),
    icon("close", "ليست لعبة", () => call("suggestion", { path: x.path, accept: false }))), el("div", { style: "padding-inline-start:36px" }, path(x.path))));
}
function checks() {
  if (!facts) return [];
  const out = [];
  for (const d of facts.displays) {
    const n = facts.displays.length > 1 ? ` (${d.width}×${d.height})` : "";
    if (d.max_hz > d.hz) out.push(["warn", "monitor", `الشاشة على ${d.hz}Hz وهي تدعم ${d.max_hz}Hz${n}`, "ارفع معدل التحديث من الإعدادات: حركة أنعم فوراً وبلا أي كلفة على الأداء.", ["فتح إعدادات الشاشة", () => call("open_page", { id: "display" })]]);
    else out.push(["ok", "monitor", `الشاشة على أعلى تردد تدعمه: ${d.hz}Hz${n}`, null]);
  }
  if (!facts.game_mode) out.push(["warn", "game", "وضع اللعب في Windows مطفأ", "يعطي الأولوية للعبة ويؤجل أعمال الخلفية.", ["تفعيل", () => call("tweak_set", { id: "game_mode", on: true }, "فُعّل وضع اللعب في Windows")]]);
  else out.push(["ok", "game", "وضع اللعب في Windows مفعّل", null]);
  if (facts.bg_record) out.push(["warn", "record", "Game Bar يسجّل اللعب في الخلفية باستمرار", "يستهلك من كرت الشاشة والقرص طوال الوقت. يبقى التصوير اليدوي يعمل بعد إيقافه.", ["إيقاف", () => call("tweak_set", { id: "no_bg_record", on: true }, "أُوقف التسجيل في الخلفية")]]);
  if (facts.battery && !facts.ac) out.push(["warn", "battery", "الجهاز على البطارية", "أغلب اللابتوبات تخفض أداء المعالج والكرت بشدة على البطارية. وصّل الشاحن للعب.", null]);
  if (facts.plan === "saver") out.push(["warn", "power", "خطة الطاقة على «توفير الطاقة»", "حصن يرفعها أثناء اللعب، لكنها تبطئ الجهاز في باقي الوقت.", ["إعدادات الطاقة", () => call("open_page", { id: "power" })]]);
  else if (facts.plan === "high" || facts.plan === "ultimate") out.push(["ok", "power", "خطة الطاقة عالية الأداء", "تركناها كما اخترتها.", null]);
  if (facts.hags === false) out.push(["info", "gpu", "جدولة كرت الشاشة (HAGS) مطفأة", "تفيد بعض الألعاب وتلزم لميزة توليد الإطارات (Frame Generation). جرّبها، وتحتاج إعادة تشغيل.", ["فتح الإعدادات", () => call("open_page", { id: "graphics" })]]);
  else if (facts.hags) out.push(["ok", "gpu", "جدولة كرت الشاشة (HAGS) مفعّلة", null]);
  if (facts.hvci) out.push(["info", "shield", "حماية الذاكرة (Memory Integrity) مفعّلة", "قد تكلّف بضعة بالمئة من الأداء، لكن Valorant وFACEIT وغيرها تشترطها. لا ننصح بإطفائها، ولن يطفئها حصن.", null]);
  if (facts.ram_load >= 85) out.push(["warn", "gauge", `الذاكرة ممتلئة ${facts.ram_load}%`, `من أصل ${facts.ram_gb} GB. أغلق ما لا تحتاجه قبل اللعب.`, null]);
  else out.push(["ok", "gauge", `الذاكرة ${facts.ram_gb} GB · مستخدم ${facts.ram_load}%`, null]);
  if (facts.disk_free_pct < 10) out.push(["warn", "storage", `قرص النظام شبه ممتلئ (${facts.disk_free_gb} GB متاحة)`, "امتلاء القرص يبطئ Windows والتحديثات وملفات الكاش للألعاب.", ["فتح التخزين", () => call("open_page", { id: "storage" })]]);
  return out;
}
const lvl = (k) => k === "warn" ? "cwarn" : k === "ok" ? "cok" : "cdim";
const checkRow = ([k, g, t, d, a]) => row(ic(g, "ic " + lvl(k), k !== "info"), t, d, k === "warn" && !a && badge("warn", "تنبيه"), a && btn(k === "warn" ? "p" : "b", null, a[0], a[1]));
function telemetryCard() {
  if (!tele) return null;
  const hw = tele.hardware, s = tele.sensors, b = tele.bench;
  const cpuParts = [`${Math.round(s.cpu.usage_pct)}% (أعلى نواة ${Math.round(s.cpu.core_max_pct)}%)`];
  if (s.cpu.clock_mhz) cpuParts.push(`${s.cpu.clock_mhz} MHz`);
  if (s.cpu.temp_c != null) cpuParts.push(`${Math.round(s.cpu.temp_c)}°C`);
  if (s.cpu.power_w != null) cpuParts.push(`${s.cpu.power_w.toFixed(0)}W`);

  const gpuParts = [];
  if (s.gpu.usage_pct != null) gpuParts.push(`${s.gpu.usage_pct}%`);
  if (s.gpu.temp_c != null) gpuParts.push(`${s.gpu.temp_c}°C`);
  if (s.gpu.power_w != null) gpuParts.push(`${s.gpu.power_w.toFixed(0)}W`);
  if (s.gpu.core_clock_mhz != null) gpuParts.push(`${s.gpu.core_clock_mhz} MHz`);
  if (s.gpu.vram_used_mb != null && s.gpu.vram_total_mb != null) gpuParts.push(`VRAM ${(s.gpu.vram_used_mb / 1024).toFixed(1)}/${(s.gpu.vram_total_mb / 1024).toFixed(1)} GB`);
  if (s.gpu.fan_pct != null) gpuParts.push(`المروحة ${s.gpu.fan_pct}%`);

  const rows = [
    row("gauge", hw.cpu_name || "المعالج", cpuParts.join(" · ")),
    row("gpu", s.gpu.name || hw.gpu_name || "كرت الشاشة", gpuParts.length ? gpuParts.join(" · ") : (s.gpu.vram_total_mb ? `VRAM ${(s.gpu.vram_total_mb / 1024).toFixed(0)} GB` : "قراءة غير مدعومة على هذا الكرت")),
    row("storage", "الذاكرة والقرص", `RAM ${(s.ram.used_mb / 1024).toFixed(1)}/${(s.ram.total_mb / 1024).toFixed(0)} GB (${s.ram.load_pct}%) · القرص ${Math.round(s.disk.busy_pct)}% (${s.disk.throughput_mb_s.toFixed(1)} MB/s)`),
  ];
  if (s.fans.length > 0) {
    rows.push(row("speed", "المراوح", s.fans.map((f) => `${f.name}: ${f.value} ${f.unit}`).join(" · ")));
  }
  if (b && b.stats) {
    const st = b.stats;
    rows.push(row("game", `قياس الإطارات (PresentMon)`, `المتوسط ${st.avg_fps.toFixed(0)} FPS · 1% Low: ${st.low_1_pct_fps.toFixed(0)} FPS · زمن الإطار ${st.avg_frametime_ms.toFixed(1)} ms`));
  } else if (b && b.state === "needs_admin") {
    rows.push(row("info", "قياس الإطارات (PresentMon)", "يتطلب PresentMon صلاحية سجل الأداء (Performance Log Users) أو مدير للقياس."));
  }
  if (tele.conflicts.length > 0) {
    rows.push(row(ic("warn", "ic cwarn", true), "أدوات ضبط تعمل حالياً", tele.conflicts.map((c) => c.name).join("، ") + " — سيتم التنبيه قبل أي تحكم بالعتاد لمنع التعارض."));
  }
  const board = [hw.board_vendor, hw.board_product].filter(Boolean).join(" ");
  return [
    el("div", { class: "row tight", style: "justify-content:space-between; margin:16px 0 8px" },
      el("h2", { style: "margin:0" }, "مراقبة العتاد والأداء الحية"),
      btn("b", "sync", "أرجع كل شيء", async () => {
        if (await ask("إرجاع كل شيء؟", "سيُوقف وضع اللعب وتُعاد أولوية العمليات وخطة الطاقة والتحسينات الدائمة إلى وضعها الأصلي.", "أرجع كل شيء")) {
          await call("revert_all", {}, "تم إرجاع كل الإعدادات إلى وضعها الأصلي");
        }
      })),
    el("div", { class: "card group", id: "tele-card" }, ...rows, board && el("div", { class: "sub", style: "padding:8px 16px" }, `اللوحة الأم: ${board}`)),
  ];
}
function home() {
  const warns = checks().filter((c) => c[0] === "warn");
  const [pk, , pt, ps] = protectState();
  return [S.update && updateCard(), pk === "bad" && el("div", { class: "card" }, row(ic("shieldbad", "ic cbad", true), pt, ps, btn("p", null, "عرض", () => go("protect")))), hero(), ...suggestions(),
    !S.autostart && el("div", { class: "card" }, row("power", "شغّل التطبيق مع Windows", "حتى يكتشف ألعابك دون أن تفتحه. يعمل بهدوء وبلا صلاحيات مسؤول.", btn("p", null, "تفعيل", () => call("save_settings", { value: S.settings, autostart: true }, "سيبدأ مع Windows")))),
    ...(S.active ? live() : plan()),
    ...(telemetryCard() || []),
    advice.length > 0 && el("div", { class: "card only", style: "margin-top:12px" }, exp("advisor", "مستشار إعدادات اللعبة (اقتراحات بدون تعديل ملفاتك)",
      ...advice.map((a) => row(ic("gpu", "ic cacc", true), a.title, a.detail, badge("ok", a.impact))))),
    warns.length > 0 && el("h2", {}, "يستحق النظر"), ...warns.slice(0, 3).map((c) => el("div", { class: "card group" }, checkRow(c))),
    warns.length > 3 && el("div", { class: "foot" }, btn("b", null, "كل الملاحظات", () => go("tune"))),
    el("div", { class: "card only" }, exp("safe", "كيف يحمي حصن حسابك من Anti-cheat؟",
      row(ic("ok", "ic cok", true), "لا يلمس اللعبة أبداً", "لا يفتح عملية اللعبة ولا يقرأ ذاكرتها ولا يحقن فيها شيئاً. يعرف أنها تعمل من قائمة العمليات فقط."),
      row(ic("ok", "ic cok", true), "لا يقترب من Anti-cheat والمشغّلات", "EAC وBattlEye وVanguard وFACEIT وSteam وDiscord وبرامج الصوت والكرت في قائمة ممنوعة."),
      row(ic("ok", "ic cok", true), "بلا Driver وبلا صلاحيات مسؤول", "كل ما يفعله متاح في إعدادات Windows ومدير المهام."),
      row(ic("warn", "ic cwarn", true), "لا أحد يقدر يضمن 100%", "قواعد أنظمة Anti-cheat سرية وتتغير. صممنا حصن ليبقى بعيداً عن كل ما يشبه الغش.")))];
}

/* ---------- games ---------- */
const srcName = { steam: "Steam", epic: "Epic Games", gog: "GOG", xbox: "Xbox", "battle.net": "Battle.net", riot: "Riot Games", ea: "EA", ubisoft: "Ubisoft", rockstar: "Rockstar", custom: "أضفتها بنفسك", folder: "مجلد ألعاب" };
const arts = new Map();
/* Cover or icon, fetched once per game and kept for the session. */
function cover(g) {
  const pic = el("div", { class: "pic" });
  const box = el("div", { class: "cover" }, pic);
  const fill = (url) => {
    const box = pic;
    const first = g.name.trim().charAt(0).toUpperCase() || "?";
    if (!url) return box.replaceChildren(el("span", { class: "ph" }, first));
    if (url.startsWith("data:image/jpeg")) return box.replaceChildren(el("img", { class: "full", src: url, alt: "" }));
    box.replaceChildren(el("img", { class: "bg", src: url, alt: "" }), el("img", { class: "icon", src: url, alt: "" }));
  };
  if (arts.has(g.id)) fill(arts.get(g.id));
  else { invoke("game_art", { id: g.id }).catch(() => null).then((u) => { arts.set(g.id, u || null); fill(u); }); }
  if (g.running || g.starting) box.append(el("span", { class: "state badge " + (g.running ? "ok" : "") }, g.running ? "تعمل الآن" : "يبدأ…"));
  return box;
}
async function play(g) {
  try { await invoke("game_play", { id: g.id }); toast("شغّلنا " + g.name + " وفعّلنا وضع اللعب."); }
  catch (e) { toast(String(e)); }
  refresh();
}
/* Fluent menu flyout; closes on outside click, Esc, scroll or blur. */
let menuEl = null;
function closeMenu() { if (menuEl) { menuEl.remove(); menuEl = null; } }
function menu(anchor, header, items) {
  closeMenu();
  const m = el("div", { class: "menu", role: "menu" }, header, el("div", { class: "sep" }),
    ...items.filter(Boolean).map(([g, t, f, danger]) => el("button", { class: "mi" + (danger ? " danger" : ""), role: "menuitem", onclick: () => { closeMenu(); f(); } }, ic(g), el("span", {}, t))));
  document.body.append(m);
  const r = anchor.getBoundingClientRect(), mw = m.offsetWidth, mh = m.offsetHeight;
  const x = Math.min(Math.max(8, r.right - mw), innerWidth - mw - 8);
  const y = r.bottom + 4 + mh > innerHeight - 8 ? r.top - mh - 4 : r.bottom + 4;
  m.style.left = x + "px"; m.style.top = Math.max(8, y) + "px";
  menuEl = m;
  m.querySelector(".mi").focus();
}
document.addEventListener("pointerdown", (e) => { if (menuEl && !menuEl.contains(e.target)) closeMenu(); }, true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenu(); });
document.querySelector("main").addEventListener("scroll", closeMenu);
window.addEventListener("blur", closeMenu);

async function openProfileDialog(g) {
  let p;
  try { p = await invoke("game_profile_get", { exe: g.path }); }
  catch (e) { toast(String(e)); return; }
  const dlg = el("dialog", { class: "dlg", style: "max-width:480px;width:92%" });
  const sel = (opts, val, disabled = false) => {
    const s = el("select", { style: "padding:6px 10px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--line)", disabled },
      ...opts.map(([v, t]) => { const o = el("option", { value: v }, t); if (String(v) === String(val)) o.selected = true; return o; }));
    return s;
  };
  const sPower = sel([["high_performance", "High Performance (أثناء اللعب)"], ["overlay_best", "Best Performance Overlay"], ["none", "بدون تغيير"]], p.power);
  const sPrio = sel([["default", "افتراضي"], ["above_normal", "أعلى من العادي (Above Normal)"], ["high", "عالية (High)"]], p.priority, p.monitor_only);
  const sGpu = sel([["stock", "افتراضي (Stock)"], ["quiet", "هادئ (Quiet -80%)"], ["balanced", "متوازن (Balanced)"], ["max_perf", "أقصى أداء ضمن المصنع (MaxPerf)"]], p.gpu_mode || "stock", p.monitor_only);
  const sAb = sel([["", "بدون"], ["1", "Profile 1"], ["2", "Profile 2"], ["3", "Profile 3"], ["4", "Profile 4"], ["5", "Profile 5"]], p.gpu_profile ?? "", p.monitor_only);
  const sAbRes = sel([["1", "Profile 1"], ["2", "Profile 2"], ["3", "Profile 3"], ["4", "Profile 4"], ["5", "Profile 5"]], p.afterburner_restore_slot || 1, p.monitor_only);
  const iFan = el("input", { type: "text", value: p.fan_profile || "", placeholder: "مثلاً: Gaming.json", style: "padding:6px 10px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--line);width:150px" });
  let throttleBg = p.throttle_bg !== false;
  const r = p.last_report;
  const repLine = r ? [
    `المدة ${Math.round((r.duration_s || 0) / 60)} د`,
    r.avg_fps != null && `متوسط ${r.avg_fps.toFixed(0)} FPS`,
    r.low_1_pct_fps != null && `1% Low: ${r.low_1_pct_fps.toFixed(0)}`,
    r.max_gpu_temp_c != null && `أعلى حرارة كرت ${r.max_gpu_temp_c}°C`,
  ].filter(Boolean).join(" · ") : null;

  dlg.append(
    el("div", { class: "t1", dir: "auto", style: "margin-bottom:4px" }, "بروفايل اللعبة: " + g.name),
    p.monitor_only && el("div", { class: "sub", style: "color:var(--warn);margin-bottom:8px" }, "تم اكتشاف Anti-Cheat — وضع المراقبة فقط مفعّل تلقائياً لحماية حسابك."),
    repLine && el("div", { class: "sub", style: "margin-bottom:10px" }, "آخر جلسة: " + repLine),
    group(
      row("power", "خطة الطاقة أثناء اللعب", null, sPower),
      row("gauge", "أولوية اللعبة", p.monitor_only ? "مغلق لحماية Anti-Cheat" : "للألعاب الأوفلاين فقط (لا يستخدم Realtime)", sPrio),
      row("speed", "تخفيف برامج الخلفية", "EcoQoS + أولوية منخفضة للقرص والذاكرة", sw("تخفيف الخلفية", throttleBg, (v) => { throttleBg = v; })),
      row("gpu", "وضع كرت الشاشة (NVML)", "ضمن حدود الطاقة المصنعية فقط", sGpu),
      row("gpu", "بروفايل MSI Afterburner", "يُطبّق عند التشغيل ويُرجع بعد اللعب", el("div", { class: "row tight" }, sAb, el("span", { class: "sub" }, "رجوع:"), sAbRes)),
      row("speed", "بروفايل FanControl", "اسم ملف الإعداد في FanControl", iFan),
    ),
    el("div", { class: "row", style: "justify-content:flex-end;margin-top:14px;gap:8px" },
      btn("b", null, "إلغاء", () => { dlg.close(); dlg.remove(); }),
      btn("p", null, "حفظ البروفايل", async () => {
        const next = {
          monitor_only: p.monitor_only,
          priority: sPrio.value,
          power: sPower.value,
          throttle_bg: throttleBg,
          gpu_profile: sAb.value ? Number(sAb.value) : null,
          afterburner_restore_slot: Number(sAbRes.value) || 1,
          gpu_mode: sGpu.value,
          fan_profile: iFan.value.trim() || null,
          last_report: p.last_report || null,
        };
        try {
          await invoke("game_profile_set", { exe: g.path, profile: next });
          toast("حُفظ بروفايل " + g.name);
          dlg.close(); dlg.remove();
        } catch (e) { toast(String(e)); }
      })),
  );
  document.body.append(dlg);
  dlg.showModal();
}

function gameMenu(g, anchor) {
  const where = srcName[g.source] || "مجلد ألعاب";
  menu(anchor, el("div", { class: "mh" }, el("div", { class: "t1", dir: "auto" }, g.name), el("div", { class: "sub" }, where), el("span", { class: "sub path", title: g.path }, g.path)), [
    ["set", "بروفايل وإعدادات اللعبة", () => openProfileDialog(g)],
    ["open", "فتح مجلد اللعبة", () => call("game_reveal", { id: g.id })],
    !g.custom && ["eyeoff", "إخفاء من القائمة", () => call("game_hide", { id: g.id, hidden: true }, "أُخفيت " + g.name + ". لن يتفعّل وضع اللعب معها تلقائياً.")],
    g.custom && ["del", "إزالة من القائمة", async () => { if (await ask("إزالة اللعبة؟", g.name + "\nتُزال من القائمة فقط، ولا يُحذف شيء من جهازك.", "إزالة")) call("game_remove", { path: g.id }); }, true],
  ]);
}
function tile(g) {
  const busy = g.running || g.starting;
  const more = icon("more", "خيارات " + g.name, (e) => gameMenu(g, e.currentTarget));
  const prof = icon("set", "بروفايل " + g.name, () => openProfileDialog(g));
  return el("div", { class: "tile" + (g.running ? " live" : ""), oncontextmenu: (e) => { e.preventDefault(); gameMenu(g, more); } }, cover(g),
    el("div", { class: "meta" }, el("div", { class: "name", dir: "auto", title: g.name }, g.name), el("div", { class: "sub" }, srcName[g.source] || "مجلد ألعاب"),
      el("div", { class: "acts" },
        btn("p", busy ? null : "play", g.running ? "تعمل" : g.starting ? "يبدأ…" : "تشغيل", () => play(g), { disabled: busy || !g.playable }), prof, more)));
}
/* Launchers get their own tab; folders and added games share "أخرى". */
const tabOf = (g) => (g.source === "folder" || g.source === "custom" ? "other" : g.source);
const tabOrder = ["steam", "epic", "battle.net", "xbox", "riot", "ea", "ubisoft", "gog", "rockstar", "other"];
let gtab = "all";
function gamesPage() {
  const add = btn("b", "add", "إضافة لعبة", async () => { if (await call("game_add")) toast("أُضيفت. شغّلها من هنا أو من أي مكان، وسيعمل وضع اللعب معها."); });
  const rescan = icon("scan", "بحث من جديد", async () => { await invoke("games", { rescan: true }).catch(() => {}); refresh(); });
  const head = el("div", { class: "h2", style: "margin-top:0;margin-bottom:12px" }, el("h1", {}, "الألعاب"), el("div", { class: "row" }, rescan, add));
  if (!gamesList) return [head, el("div", { class: "prog" })];
  const all = gamesList.games, visible = all.filter((g) => !g.hidden), hidden = all.filter((g) => g.hidden);
  const tabs = tabOrder.filter((t) => visible.some((g) => tabOf(g) === t));
  if (gtab !== "all" && !tabs.includes(gtab)) gtab = "all";
  const shown = visible.filter((g) => gtab === "all" || tabOf(g) === gtab);
  shown.sort((a, b) => (b.running || b.starting) - (a.running || a.starting));
  const tab = (id, t, n) => el("button", { class: "tab", role: "tab", "aria-selected": String(gtab === id), onclick: () => { gtab = id; refresh(); } }, el("span", {}, t), el("span", { class: "n" }, String(n)));
  return [head,
    tabs.length > 1 && el("div", { class: "tabs", role: "tablist" }, tab("all", "الكل", visible.length), ...tabs.map((t) => tab(t, t === "other" ? "أخرى" : srcName[t] || t, visible.filter((g) => tabOf(g) === t).length))),
    gamesList.scanning && el("div", { class: "prog", style: "margin:0 0 16px" }), ...suggestions(),
    shown.length === 0 && el("div", { class: "card" }, gamesList.scanning ? empty("game", "نبحث عن ألعابك…", "نقرأ مكتبات المشغّلات ومجلدات الألعاب في كل الأقراص.")
      : empty("game", "لم نجد ألعاباً بعد", "أضف لعبتك يدوياً، أو شغّلها بملء الشاشة وسنقترح إضافتها.")),
    shown.length > 0 && el("div", { class: "gamegrid" }, ...shown.map(tile)),
    el("div", { class: "sub", style: "margin-top:16px" }, "التشغيل من هنا يفعّل وضع اللعب فوراً. ولو شغّلت اللعبة من مكان آخر، يتفعّل وحده عند ظهورها."),
    hidden.length > 0 && el("div", { class: "card only", style: "margin-top:16px" }, exp("hidden", "ألعاب مخفية (" + hidden.length + ")",
      ...hidden.map((g) => row("eyeoff", g.name, srcName[g.source] || "مجلد ألعاب", btn("b", null, "إظهار", () => call("game_hide", { id: g.id, hidden: false }))))))];
}

/* ---------- tune ---------- */
const tweakText = {
  game_mode: ["game", "وضع اللعب في Windows", "يعطي الأولوية للعبة ويؤجل أعمال الخلفية وتحديثات Windows أثناء اللعب."],
  no_bg_record: ["record", "إيقاف التسجيل في الخلفية", "Game Bar لا يسجّل آخر دقائق اللعب باستمرار. التصوير اليدوي يبقى يعمل."],
  windowed_opt: ["window", "تحسينات الألعاب في نافذة", "استجابة أسرع للألعاب بنافذة أو بلا حدود (Borderless)."],
  mouse_raw: ["cursor", "إيقاف تسريع الماوس", "حركة ثابتة ودقيقة للتصويب. هذا خيار «Enhance pointer precision»."],
  no_hotkeys: ["keyboard", "إيقاف اختصار Sticky Keys", "لا تقطع نافذة Sticky Keys لعبك عند ضغط Shift عدة مرات."],
  gpu_high: ["gpu", "كرت الشاشة الأقوى للألعاب", "للأجهزة بكرتين: تعمل كل لعبة على الكرت المنفصل. لا يغيّر ما اخترته بنفسك لأي لعبة."],
};
/* Disk cleanup: sizes come from clean_status; nothing is deleted until a button is pressed. */
/* Left-to-right isolate so "155 KB" keeps its order inside Arabic text. */
const size = (b) => "⁦" + sizeRaw(b) + "⁩";
const sizeRaw = (b) => b >= 1073741824 ? (b / 1073741824).toFixed(1) + " GB" : b >= 1048576 ? (b / 1048576).toFixed(0) + " MB" : b >= 1024 ? (b / 1024).toFixed(0) + " KB" : b + " B";
async function runClean(kind, label) {
  try { const s = await invoke("clean_run", { kind }); toast(s.files ? `نظّفنا ${label}: ${s.files} ملف، ${size(s.bytes)}` : "لا يوجد ما يُنظَّف الآن."); }
  catch (e) { toast(String(e)); }
  cleanInfo = null; refresh();
}
function cleanSection() {
  const c = cleanInfo, s = S.settings;
  if (!c) return [el("h2", {}, "تنظيف القرص"), el("div", { class: "card" }, el("div", { class: "prog" }))];
  const when = c.last ? new Date(c.last * 1000).toLocaleString("ar", { dateStyle: "medium", timeStyle: "short" }) : null;
  return [el("h2", {}, "تنظيف القرص"),
    group(
      row("file", "الملفات المؤقتة", (c.temp.files ? `${c.temp.files} ملف · ${size(c.temp.bytes)}` : "نظيفة") + " · الأقدم من يوم فقط، والملفات المستخدمة تبقى.",
        btn("b", null, "تنظيف", () => runClean("temp", "الملفات المؤقتة"), { disabled: !c.temp.files })),
      row("warn", "تقارير الأعطال", (c.crash.files ? `${c.crash.files} ملف · ${size(c.crash.bytes)}` : "لا يوجد") + " · ملفات تحفظها البرامج حين تنهار.",
        btn("b", null, "تنظيف", () => runClean("crash", "تقارير الأعطال"), { disabled: !c.crash.files })),
      row("del", "سلة المهملات", c.bin.files ? `${c.bin.files} عنصر · ${size(c.bin.bytes)}` : "فارغة",
        btn("b", null, "تفريغ", async () => { if (await ask("تفريغ سلة المهملات؟", `${c.bin.files} عنصر (${size(c.bin.bytes)}) تُحذف نهائياً ولا يمكن استرجاعها.`, "تفريغ", true)) runClean("bin", "سلة المهملات"); }, { disabled: !c.bin.files })),
      row("sync", "تنظيف تلقائي يومياً", "المؤقتات وتقارير الأعطال، وما بقي في سلة المهملات أكثر من 30 يوماً. لا يعمل أثناء اللعب.",
        sw("تنظيف تلقائي يومياً", s.clean_auto, (v) => call("save_settings", { value: { ...s, clean_auto: v }, autostart: S.autostart })))),
    when && el("div", { class: "sub", style: "margin-top:8px" }, `آخر تنظيف: ${when} · وفّرنا حتى الآن ${size(c.freed)}`)
  ];
}

function boostToolsSection() {
  if (!boostTools) return [];
  const g = boostTools.gpu;
  const nvmlDesc = g.nvml_available
    ? `${g.gpu_name || "NVIDIA"} · حدود المصنع: ${g.min_power_w ? Math.round(g.min_power_w) : "?"}–${g.max_power_w ? Math.round(g.max_power_w) : "?"}W (الافتراضي ${g.default_power_w ? Math.round(g.default_power_w) : "?"}W)`
    : "غير متاح (يتطلب كرت NVIDIA)";
  const abDesc = g.afterburner_path ? "مثبّت وجاهز للتبديل التلقائي من بروفايل كل لعبة" : "غير مثبّت (اختياري)";
  const fanDesc = boostTools.fancontrol_found
    ? "FanControl مثبّت · المنحنى الافتراضي: 50°→40%، 65°→70%، 75°→100% والمضخة 100%"
    : "FanControl غير مثبّت · يمكنك تثبيته للتحكم بالبروفايلات من صفحة الألعاب";
  const pmDesc = boostTools.presentmon_found
    ? "مثبّت وجاهز لقياس FPS و 1% Low بدون أي حقن"
    : "ضع PresentMon.exe داخل مجلد الأدوات لتفعيل قياس FPS و 1% Low تلقائياً";

  const mkNum = (ph) => el("input", { type: "number", step: "0.1", placeholder: ph, style: "width:78px;padding:5px 8px;border-radius:6px;background:var(--card);color:var(--fg);border:1px solid var(--line)" });
  const bInputs = [0, 1, 2].map(() => [mkNum("FPS"), mkNum("1% Low")]);
  const cInputs = [0, 1, 2].map(() => [mkNum("FPS"), mkNum("1% Low")]);
  const runAb = async () => {
    const parse = (arr) => arr.map(([a, b]) => ({ avg_fps: Number(a.value), low_1_pct_fps: Number(b.value) })).filter((x) => x.avg_fps > 0 && x.low_1_pct_fps > 0);
    try {
      abResult = await invoke("ab_evaluate", { input: { baseline: parse(bInputs), candidate: parse(cInputs) } });
      refresh();
    } catch (e) { toast(String(e)); }
  };

  return [
    el("h2", {}, "أدوات Game Boost المتقدمة"),
    group(
      row("gpu", "كرت الشاشة (NVML)", nvmlDesc, g.nvml_available ? badge("ok", "مدعوم") : badge("off", "غير متاح")),
      row("gpu", "MSI Afterburner", abDesc, g.afterburner_path ? badge("ok", "متصل") : badge("off", "غير مثبّت")),
      row("speed", "التبريد والمراوح", fanDesc, boostTools.fancontrol_found ? badge("ok", "متصل") : badge("off", "BIOS Auto")),
      row("game", "قياس الإطارات (PresentMon)", pmDesc,
        boostTools.presentmon_found ? badge("ok", "جاهز") : btn("b", "open", "فتح مجلد الأدوات", () => call("reveal", { path: boostTools.tools_dir }))),
    ),
    el("div", { class: "card only", style: "margin-top:12px" }, exp("ablab", "مختبر A/B (تحقق إحصائي قبل وبعد — 3 قياسات)",
      el("div", { style: "padding:12px 16px;display:grid;gap:8px" },
        el("div", { class: "sub" }, "أدخل 3 قياسات قبل التعديل و3 بعد التعديل؛ يُبقي حصن الخيار فقط إذا كان التحسّن أكبر من تذبذب القياس."),
        el("div", { class: "row tight", style: "gap:6px;flex-wrap:wrap" }, el("strong", { style: "min-width:52px" }, "قبل:"), ...bInputs.flatMap(([a, b], i) => [el("span", { class: "sub" }, `#${i + 1}`), a, b])),
        el("div", { class: "row tight", style: "gap:6px;flex-wrap:wrap" }, el("strong", { style: "min-width:52px" }, "بعد:"), ...cInputs.flatMap(([a, b], i) => [el("span", { class: "sub" }, `#${i + 1}`), a, b])),
        el("div", { class: "row", style: "margin-top:4px;gap:10px;align-items:center" },
          btn("p", "scan", "تحليل النتيجة", runAb),
          abResult && badge(abResult.keep ? "ok" : "warn", abResult.keep ? "موصى بالإبقاء" : "لا يُفعّل")),
        abResult && el("div", { class: "sub" }, abResult.reason)))),
  ];
}

function tune() {
  const head = el("h1", { class: "top" }, "التحسينات");
  if (!facts || !tw) return [head, el("div", { class: "prog" })];
  const [list, changed] = tw;
  return [head, ...boostToolsSection(),
    el("div", { class: "h2" }, el("h2", {}, "فحص الجهاز"), icon("scan", "فحص من جديد", async () => { facts = await invoke("diagnose"); boostTools = await invoke("boost_tools_status").catch(() => boostTools); refresh(); })),
    group(...checks().sort((a, b) => ["warn", "info", "ok"].indexOf(a[0]) - ["warn", "info", "ok"].indexOf(b[0])).map(checkRow)),
    ...cleanSection(),
    el("h2", {}, "إعدادات دائمة"),
    el("div", { class: "sub", style: "margin:-4px 0 8px" }, "كلها من إعدادات Windows نفسها ولحسابك فقط. نحفظ القيمة الأصلية قبل أي تغيير."),
    group(...list.map((t) => { const [g, n, d] = tweakText[t.id]; return row(g, n, d, sw(n, t.on, (v) => call("tweak_set", { id: t.id, on: v }))); })),
    el("div", { class: "foot" }, btn("b", "undo", "استرجاع القيم الأصلية", async () => { if (await ask("استرجاع القيم الأصلية؟", "نعيد كل إعداد غيّره حصن إلى ما كان عليه قبله.", "استرجاع")) call("tweaks_restore", {}, "أُعيدت القيم الأصلية"); }, { disabled: !changed })),
    el("div", { class: "card only" }, exp("not", "ما لا يفعله حصن، ولماذا",
      row(ic("bad", "ic cdim"), "لا يغلق برامجك ولا يوقفها", "يخففها فقط، فلا تضيع رسالة أو ملف لم يُحفظ."),
      row(ic("bad", "ic cdim"), "لا يعطّل الحماية أو التحديثات", "Defender وMemory Integrity وSecure Boot تبقى كما هي، وبعض الألعاب تشترطها."),
      row(ic("bad", "ic cdim"), "لا «منظف رام» ولا تعديلات شبكة وخدمات بالجملة", "أغلبها بلا فائدة مثبتة، وبعضها يضر الثبات."),
      row(ic("bad", "ic cdim"), "لا يعد بأرقام FPS", "المكسب الحقيقي في ثبات الإطارات، وأوضح على الأجهزة المزدحمة بالبرامج.")))];
}

/* ---------- activity ---------- */
function activity() {
  const when = (t) => new Date(t * 1000).toLocaleString("ar", { dateStyle: "short", timeStyle: "short" });
  const look = (l) => l === "bad" ? ["bad", "cbad", true] : l === "warn" ? ["warn", "cwarn", true] : l === "ok" ? ["flash", "cacc", true] : ["info", "cdim", false];
  return [el("h1", { class: "top" }, "الحجر والسجل"), el("h2", {}, "الحجر"),
    S.quarantine.length === 0 && el("div", { class: "card" }, empty("box", "الحجر فارغ", "الملفات الخبيثة تُنقل إلى هنا مشفّرة ولا يمكن تشغيلها.")),
    S.quarantine.length > 0 && group(...S.quarantine.map((q) => el("div", { class: "row item" }, ic("box", "ic"), el("div", { class: "grow" }, el("div", { class: "t1" }, base(q.original)), el("div", { class: "sub" }, tr(q.reason))),
      btn("b", "back", "استرجاع", async () => { if (await ask("استرجاع الملف؟", "يعود إلى مجلده ولن يُحجر تلقائياً مرة أخرى، وتشغيله المعزول من حصن يبقى ممنوعاً إن كان خبيثاً.\n\nانتبه: فتحه من Explorer ليس معزولاً.", "استرجاع", true)) call("q_restore", { id: q.id }, "استُرجع الملف"); }),
      icon("del", "حذف نهائي", async () => { if (await ask("حذف نهائي؟", base(q.original) + "\nلا يمكن التراجع.", "حذف", true)) call("q_delete", { id: q.id }, "حُذف نهائياً"); })))),
    el("h2", {}, "السجل"), evs.length === 0 && el("div", { class: "card" }, empty("record", "لا توجد أحداث", "كل ما يفعله التطبيق يظهر هنا.")),
    evs.length > 0 && group(...evs.slice(0, 150).map((e) => { const [g, c, f] = look(e.level); return el("div", { class: "row item" }, ic(g, "ic " + c, f),
      el("div", { class: "grow" }, el("div", { class: "t1" }, e.text), e.path && el("div", { class: "sub path", title: e.path }, base(e.path))), el("span", { class: "sub", style: "white-space:nowrap" }, when(e.time))); }))];
}
function settings() {
  const s = S.settings;
  const save = (c, auto = S.autostart) => call("save_settings", { value: { ...s, ...c }, autostart: auto });
  const tog = (t, k, dis) => sw(t, s[k], (v) => save({ [k]: v }), dis);
  const cat = (c) => {
    const on = s.cats.includes(c.id);
    return el("div", { class: "sect" + (s.throttle ? "" : " dim") }, exp("cat" + c.id,
      el("span", { class: "row tight" }, ic(catIcon[c.id] || "leaf", "ic"), el("span", { class: "grow t1" }, catName[c.id] || c.id),
        el("span", { onclick: (e) => e.stopPropagation() }, sw(catName[c.id], on, (v) => save({ cats: v ? [...s.cats, c.id] : s.cats.filter((x) => x !== c.id) })))),
      el("div", { class: "chips" }, ...c.names.map((n) => el("span", { class: "chip" }, n)))));
  };
  const general = group(row("power", "التشغيل مع Windows", "يبدأ بهدوء بجانب الساعة: يراقب البرامج الجديدة ويكتشف ألعابك.", sw("التشغيل مع Windows", S.autostart, (v) => save({}, v))),
    row("bell", "الإشعارات", "عند ملف خبيث أو مشبوه.", tog("الإشعارات", "notify")),
    row("theme", "المظهر", null, el("select", { "aria-label": "المظهر", onchange: (e) => save({ theme: e.target.value }) }, ...[["system", "حسب Windows"], ["light", "فاتح"], ["dark", "داكن"]].map(([v, t]) => el("option", { value: v, selected: s.theme === v }, t)))),
    row("bg", "البقاء في الخلفية عند الإغلاق", "للإنهاء: زر يمين على الأيقونة قرب الساعة.", tog("البقاء في الخلفية", "background")));
  const foot = [el("h2", {}, "التحديثات"), S.update && updateCard(),
    group(row("sync", "الإصدار " + S.version, "يبحث في GitHub مرتين يومياً. التحديثات موقّعة، ولا يُثبّت إلا ما وقّعناه.", btn("b", null, "بحث عن تحديث", async () => { const r = await call("update_check"); if (r === false) toast("عندك أحدث إصدار."); })),
      row("power", "التحديث التلقائي", "يثبّت حين تكون النافذة مغلقة، ولا تلعب، ولا يعمل برنامج معزول.", tog("التحديث التلقائي", "auto_update")))];
  if (section === "protect") return [el("h1", { class: "top" }, "إعدادات الحماية"),
    group(row("eye", "مراقبة البرامج الجديدة", "يفحص كل برنامج يصل إلى مجلدك الشخصي وأقراصك الأخرى، وفحص شامل كل أسبوع. يتوقف أثناء اللعب.", tog("المراقبة", "watch")),
      row("box", "حجر الخبيث تلقائياً", "ما يؤكده Defender فقط. المشبوه يُعرض عليك ولا يُوقف.", tog("الحجر التلقائي", "auto_quarantine")),
      row("lock", "قفل البرامج الغريبة", "أي برنامج جديد من الإنترنت بلا توقيع يعمل معزولاً حتى لو فتحته بالضغط المزدوج. تقدر تلغي القفل متى وثقت به.", tog("قفل البرامج الغريبة", "auto_isolate")),
      row("del", "حذف بيانات البرامج المعزولة", "إعداداتها وحفظها داخل العزل.", btn("b", null, "حذف", async () => { if (await ask("حذف بيانات البرامج المعزولة؟", "تُحذف إعداداتها وحفظها داخل العزل نهائياً. ملفاتك تبقى.", "حذف", true)) call("containers_clean", {}, "حُذفت البيانات"); }))),
    el("h2", {}, "عام"), general, foot];
  return [el("h1", { class: "top" }, "إعدادات الألعاب"),
    group(row("game", "التفعيل التلقائي", "يبدأ عند تشغيل لعبة وينتهي بعد إغلاقها بربع دقيقة.", tog("التفعيل التلقائي", "auto")),
      row("power", "رفع وضع الطاقة", "«الأداء الأفضل» أثناء اللعب. لا نغيّر خطة اخترتها بنفسك.", tog("رفع وضع الطاقة", "power")),
      row("battery", "على البطارية أيضاً", "يستنزف البطارية ويرفع الحرارة.", tog("على البطارية أيضاً", "battery", !s.power)),
      row("leaf", "تخفيف تطبيقات الخلفية", "أولوية أقل للمعالج والقرص والذاكرة، ووضع الكفاءة مثل مدير المهام. لا يُغلق شيء.", tog("تخفيف تطبيقات الخلفية", "throttle")),
      row("sparkle", "اقتراح ألعاب جديدة", "إذا عمل برنامج بملء الشاشة ولم نعرفه، نسألك إن كان لعبة.", tog("اقتراح ألعاب جديدة", "suggest"))),
    el("h2", {}, "ما يُخفَّف أثناء اللعب"),
    el("div", { class: "card group" }, ...cats.map(cat),
      s.extra.length > 0 && el("div", { class: "row item" }, ic("add", "ic"), el("div", { class: "grow" }, el("div", { class: "t1" }, "أضفتها بنفسك"),
        el("div", { class: "chips" }, ...s.extra.map((x) => el("span", { class: "chip" }, x, el("button", { class: "chipbtn", title: "إزالة", onclick: () => save({ extra: s.extra.filter((y) => y !== x) }) }, "×"))))))),
    el("div", { class: "sub", style: "margin-top:8px" }, "تقدر تضيف أي برنامج ثقيل من بطاقة الأداء أثناء اللعب. لا نلمس أبداً: اللعبة، Anti-cheat، المشغّلات، Discord والصوت، التسجيل والبث، وبرامج كرت الشاشة."),
    el("h2", {}, "عام"), general, foot];
}

/* ---------- plumbing ---------- */
const media = matchMedia("(prefers-color-scheme: dark)");
function theme() {
  const t = S ? S.settings.theme : "system";
  document.documentElement.dataset.theme = t === "system" ? (media.matches ? "dark" : "light") : t;
  win.setTheme(t === "system" ? null : t).catch(() => {});
}
media.addEventListener("change", theme);

/* First run: one scan of the whole PC and the game libraries, then the app as usual. */
let setupGames = null, setupStarted = false;
async function setupGamesPoll() {
  try { const g = await invoke("games", { rescan: !setupGames }); setupGames = g; if (g.scanning) return setTimeout(setupGamesPoll, 2000); } catch { setupGames = { games: [], scanning: false }; }
  refresh();
}
function setupPage() {
  const y = S.system, p = y.progress, started = setupStarted || p.running;
  const finish = () => call("save_settings", { value: { ...S.settings, setup: true }, autostart: S.autostart }).then(() => go("home"));
  if (!started) return [el("div", { class: "hero ok" }, el("div", { class: "disc" }, ic("shield", "", true)), el("div", { class: "grow" }, el("h1", {}, "أهلاً بك في حصن"), el("div", { class: "sub big" }, "نفحص جهازك مرة واحدة ونرتّب ألعابك، وبعدها يبقى حصن بجانب الساعة يراقب ويجهّز وضع اللعب متى احتجته."))),
    el("div", { class: "card" },
      row("shield", "فحص Defender السريع", "الذاكرة وبرامج بدء التشغيل وأماكن الاختباء المعتادة."),
      row("storage", "فحص كل الأقراص", "نبحث عن برامج فيها علامات خطر، بما فيها الأقراص المخفية في Explorer. لا نحذف شيئاً مشبوهاً، نعرضه عليك فقط."),
      row("game", "البحث عن ألعابك", "Steam وEpic وXbox وغيرها، ومجلدات الألعاب في كل قرص. مجلدات الألعاب لا تُفحص حمايةً لحسابك من Anti-cheat.")),
    el("div", { class: "row", style: "margin-top:16px; gap:8px" }, btn("p", "scan", "ابدأ الفحص", () => { setupStarted = true; call("sys_scan"); setupGamesPoll(); }), btn("s", null, "لاحقاً", finish)),
    el("div", { class: "sub", style: "margin-top:8px" }, "يأخذ بضع دقائق حسب حجم أقراصك، وتقدر تستخدم جهازك خلاله.")];
  if (setupGames == null && !setupStarted) { setupStarted = true; setupGamesPoll(); }
  const st = (done, now) => done ? ic("ok", "ic cok", true) : now ? ic("scan", "ic cacc") : ic("file", "ic cdim");
  const s1 = !p.running || p.stage > 1, s2 = !p.running, s3 = !!setupGames && !setupGames.scanning;
  const nGames = setupGames ? setupGames.games.length : 0, bad = y.items.filter((i) => i.bad).length, sus = y.items.length - bad;
  return [el("h1", { class: "top" }, s2 && s3 ? "انتهى الفحص" : "جاري فحص جهازك…"),
    el("div", { class: "card" },
      el("div", { class: "row" }, st(s1, !s1), el("div", { class: "grow" }, el("div", { class: "t1" }, "فحص Defender السريع"), el("div", { class: "sub" }, s1 ? (y.defender_scan === false ? "تعذّر تشغيله، أكملنا بفحص الملفات" : "تم") : "الذاكرة وبرامج بدء التشغيل…"))),
      el("div", { class: "row" }, st(s2, s1 && !s2), el("div", { class: "grow" }, el("div", { class: "t1" }, "فحص الأقراص"), el("div", { class: "sub" }, s2 ? `${y.files.toLocaleString("ar")} ملف في ${y.drives.join("، ")}` : s1 ? `${p.files.toLocaleString("ar")} ملف…` : "ينتظر"), !s2 && s1 && el("div", { class: "sub path" }, p.at))),
      el("div", { class: "row" }, st(s3, !s3), el("div", { class: "grow" }, el("div", { class: "t1" }, "البحث عن الألعاب"), el("div", { class: "sub" }, s3 ? `وجدنا ${nGames} لعبة` : "Steam وEpic وXbox والأقراص…"))),
      !(s2 && s3) && el("div", { class: "prog" })),
    s2 && s3 && el("div", { class: "card" },
      row(bad ? "bad" : "ok", bad ? `${bad} ملف خبيث` : "لا ملفات خبيثة", y.moved ? `نقلنا ${y.moved} إلى الحجر` : "Defender لم يجد تهديداً."),
      row(sus ? "warn" : "ok", sus ? `${sus} ملف مشبوه` : "لا ملفات مشبوهة", sus ? "لم نوقفها. راجعها في صفحة الحماية وشغّل ما تحتاجه معزولاً." : null),
      row("game", `${nGames} لعبة جاهزة`, "مرتّبة حسب المنصة في صفحة الألعاب، ووضع اللعب يتفعّل وحده عند تشغيلها.")),
    s2 && s3 && el("div", { class: "row", style: "margin-top:16px" }, btn("p", null, "ادخل إلى حصن", finish))];
}

let seq = 0;
async function refresh(full) {
  const n = ++seq;
  try {
    const s = await invoke("snapshot");
    const loads = [];
    if (page === "games") loads.push(invoke("games", { rescan: false }).then((x) => (gamesList = x)));
    if (page === "tune" || (page === "home" && (full || !facts))) loads.push(invoke("diagnose").then((x) => (facts = x)));
    if (page === "tune") loads.push(invoke("tweaks_list").then((x) => (tw = x)));
    if (page === "tune" && (full || !cleanInfo)) loads.push(invoke("clean_status").then((x) => (cleanInfo = x)), invoke("boost_tools_status").then((x) => (boostTools = x)).catch(() => {}));
    if (page === "act") loads.push(invoke("events").then((x) => (evs = x)));
    if (page === "home") loads.push(invoke("live_telemetry").then((x) => (tele = x)).catch(() => {}), invoke("settings_advice").then((x) => (advice = x)).catch(() => {}));
    if (page === "apps") loads.push(invoke("programs").then((x) => (progs = x)), invoke("zones").then((x) => (zones = x)));
    if (page === "set" && !cats.length) loads.push(invoke("categories").then((x) => (cats = x)));
    await Promise.all(loads);
    if (n !== seq) return;
    const old = S && S.settings.theme;
    S = s;
    if (old !== S.settings.theme) theme();
  } catch (e) {
    if (n === seq) $("page").replaceChildren(el("div", { class: "card row" }, ic("bad", "ic cbad", true), el("div", { class: "grow" }, "تعذّر قراءة البيانات: " + e)));
    return;
  }
  nav();
  $("page").replaceChildren(...(S.settings.setup ? pages[page][2]() : setupPage()).flat().filter(Boolean));
}

const cap = (g, t, f, c = "") => el("button", { class: "cap " + c, title: t, "aria-label": t, tabIndex: -1, onclick: f }, ic(g));
$("caps").append(cap("close", "إغلاق", () => win.close(), "x"), cap("max", "تكبير", () => win.toggleMaximize()), cap("min", "تصغير", () => win.minimize()));
window.addEventListener("blur", () => document.body.classList.add("inactive"));
window.addEventListener("focus", () => { document.body.classList.remove("inactive"); refresh(page === "home"); checkDefender(); });
theme();
let pending = null;
window.__TAURI__.event.listen("changed", () => { if (!pending) pending = setTimeout(() => { pending = null; refresh(false); }, 400); });
setInterval(() => { if (S && page === "home" && !document.hidden && !document.querySelector("dialog[open]")) invoke("live_telemetry").then((x) => { tele = x; if (page === "home") render(); }).catch(() => {}); }, 2500);
setInterval(() => { if (S && S.active && page === "home" && !document.querySelector("dialog[open]")) refresh(false); }, 30000);
go(section === "protect" ? "protect" : "home");
checkDefender();
